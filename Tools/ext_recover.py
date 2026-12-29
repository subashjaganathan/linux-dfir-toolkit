#!/usr/bin/env python3
"""Lists files deleted from an ext2, ext3 or ext4 file system and recovers what is still there.

usage: ext_recover.py DEVICE_OR_IMAGE OUTPUT_FOLDER [--files N] [--file-mb N] [--max-mb N] [--list-only]

ext4 erases the block list of a file when it is deleted, so the file entry alone is useless. The
journal still holds older copies of the entries it changed lately. A copy from before the deletion
gives size, times and block list, and folder blocks give the name. Blocks that are still free are read.
Only files whose entry is still in the journal can be found: recent ones, and more on a quiet disk.

Reads the device only. Prints one JSON object. No packages needed.
"""
import argparse
import csv
import hashlib
import json
import mmap
import os
import struct
import sys
import time

JBD = 0xC03B3998
FIRST = set("sh py pl rb php jsp aspx js ps1 elf so ko bin run out deb rpm jar war c service timer conf cron key pub zip tar gz tgz bz2 xz 7z rar sql db sqlite csv".split())
MAGIC = {"gz": b"\x1f\x8b", "tgz": b"\x1f\x8b", "zip": b"PK", "jar": b"PK", "war": b"PK", "docx": b"PK", "xlsx": b"PK", "pdf": b"%PDF",
         "png": b"\x89PNG", "jpg": b"\xff\xd8", "xz": b"\xfd7zXZ", "bz2": b"BZh", "7z": b"7z\xbc\xaf", "rar": b"Rar!", "so": b"\x7fELF",
         "ko": b"\x7fELF", "elf": b"\x7fELF", "rpm": b"\xed\xab\xee\xdb", "deb": b"!<arch>", "sqlite": b"SQLite"}


class Fs:
    def __init__(self, path):
        self.f = open(path, "rb", buffering=0)
        self.windows = {}
        try:
            self.direct = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECT", 0))
        except OSError:
            self.direct = None
        self.f.seek(1024)
        s = self.f.read(1024)
        u32 = lambda o: struct.unpack_from("<I", s, o)[0]
        u16 = lambda o: struct.unpack_from("<H", s, o)[0]
        if u16(56) != 0xEF53:
            raise ValueError("not an ext2, ext3 or ext4 file system")
        if u32(24) > 6:
            raise ValueError("damaged superblock")
        self.bs = 1024 << u32(24)
        compat, incompat, ro = u32(92), u32(96), u32(100)
        self.big = bool(incompat & 0x80)
        self.blocks = u32(4) | (u32(0x150) << 32 if self.big else 0)
        self.inodes, self.first = u32(0), u32(20)
        self.bpg, self.ipg = u32(32), u32(40)
        self.isize = u16(88) if u32(76) else 128
        self.ds = max(32, u16(254)) if self.big else 32
        if not self.bpg or not self.ipg or not 128 <= self.isize <= self.bs or self.ds > self.bs:
            raise ValueError("damaged superblock")
        self.cluster = 1 << (u32(28) - u32(24)) if ro & 0x200 else 1
        self.cpg = u32(36) if ro & 0x200 else self.bpg
        self.csum = bool(ro & 0x410)
        self.journal = u32(224) if compat & 4 else 0
        self.outside = bool(incompat & 8)
        self.now = time.time()
        self.groups = (self.blocks - self.first + self.bpg - 1) // self.bpg
        per = self.bs // self.ds
        meta, start = bool(incompat & 0x10), u32(260)
        self.gd = []
        for i in range((self.groups + per - 1) // per):
            if meta and i >= start:
                g = i * per
                at = self.first + g * self.bpg + (1 if self._super(g, ro) else 0)
            else:
                at = self.first + 1 + i
            b = self.block(at)
            for k in range(per):
                if len(self.gd) == self.groups:
                    break
                d = b[k * self.ds:(k + 1) * self.ds]
                bb, ib, it = struct.unpack_from("<III", d)
                fl = struct.unpack_from("<H", d, 18)[0] if self.csum else 0
                if self.big and self.ds >= 64:
                    h = struct.unpack_from("<III", d, 32)
                    bb, ib, it = bb | h[0] << 32, ib | h[1] << 32, it | h[2] << 32
                self.gd.append((bb, ib, it, fl))
        self.maps = {}
        self.tables = sorted((g[2], i) for i, g in enumerate(self.gd))
        self.tlen = (self.ipg * self.isize + self.bs - 1) // self.bs

    @staticmethod
    def _super(g, ro):
        if not ro & 1 or g < 2:
            return True
        for p in 3, 5, 7:
            n = p
            while n < g:
                n *= p
            if n == g:
                return True
        return False

    def block(self, n, count=1):
        if n < 0 or n + count > self.blocks:
            raise ValueError("block outside the file system")
        self.f.seek(n * self.bs)
        out = self.f.read(count * self.bs)
        while len(out) < count * self.bs:
            more = self.f.read(count * self.bs - len(out))
            if not more:
                raise ValueError("short read")
            out += more
        return out

    def raw(self, n):
        """One block from the disk itself. On a mounted disk the memory copy of the journal and of
        free space can be old, because the file system writes there without updating it."""
        if self.direct is None:
            return self.block(n)
        if n < 0 or n >= self.blocks:
            raise ValueError("block outside the file system")
        size = 1 << 20
        w, off = divmod(n * self.bs, size)
        d = self.windows.get(w)
        if d is None:
            buf = mmap.mmap(-1, size)            # aligned, as direct reading needs
            try:
                got = os.preadv(self.direct, [buf], w * size)
                d = buf[:got]
            except (OSError, AttributeError):
                self.direct = None
                return self.block(n)
            finally:
                buf.close()
            if len(self.windows) > 63:
                self.windows.pop(next(iter(self.windows)))
            self.windows[w] = d
        b = d[off:off + self.bs]
        return b if len(b) == self.bs else self.block(n)

    def used(self, n):
        if n < self.first or n >= self.blocks:
            return True
        g, off = divmod(n - self.first, self.bpg)
        if self.gd[g][3] & 2:            # never used: only its own tables are in use
            bb, ib, it, _ = self.gd[g]
            return n in (bb, ib) or it <= n < it + self.tlen
        if g not in self.maps:
            self.maps[g] = self.block(self.gd[g][0])
        off //= self.cluster
        return bool(self.maps[g][off >> 3] & 1 << (off & 7))

    def inode(self, n):
        g, i = divmod(n - 1, self.ipg)
        off = i * self.isize
        return self.block(self.gd[g][2] + off // self.bs)[off % self.bs:][:self.isize]

    def table_inode(self, blk):
        """First inode number kept in this block, or None when it is not part of an inode table."""
        lo, hi = 0, len(self.tables)
        while lo < hi:
            mid = (lo + hi) // 2
            if self.tables[mid][0] <= blk:
                lo = mid + 1
            else:
                hi = mid
        if lo == 0:
            return None
        start, g = self.tables[lo - 1]
        return g * self.ipg + (blk - start) * (self.bs // self.isize) + 1 if blk < start + self.tlen else None


def parse(raw):
    mode, uid, size, at, ct, mt, dt, gid, links = struct.unpack_from("<HHIIIIIHH", raw)
    size |= struct.unpack_from("<I", raw, 108)[0] << 32 if mode >> 12 == 8 else 0
    cr = struct.unpack_from("<I", raw, 144)[0] if len(raw) >= 160 else 0
    return {"mode": mode, "uid": uid | struct.unpack_from("<H", raw, 120)[0] << 16, "size": size, "atime": at, "ctime": ct, "mtime": mt,
            "dtime": dt, "links": links, "crtime": cr, "flags": struct.unpack_from("<I", raw, 32)[0], "gen": struct.unpack_from("<I", raw, 100)[0], "map": raw[40:100]}


def extents(fs, node, get, budget):
    """[(first block of the file, block on disk, count, written)]"""
    magic, n, _, depth = struct.unpack_from("<HHHH", node)
    if magic != 0xF30A or depth > 5 or 12 + n * 12 > len(node):
        raise ValueError("no usable block list")
    out = []
    for i in range(n):
        if budget[0] <= 0:
            raise ValueError("block list too long")
        budget[0] -= 1
        if depth:
            _, lo, hi = struct.unpack_from("<IIH", node, 12 + i * 12)
            out += extents(fs, get(lo | hi << 32), get, budget)
        else:
            lb, cnt, hi, lo = struct.unpack_from("<IHHI", node, 12 + i * 12)
            out.append((lb, lo | hi << 32, cnt if cnt <= 32768 else cnt - 32768, cnt <= 32768))
    return out


def old_map(fs, ino, get):
    """Block list of ext2 and ext3."""
    want = (ino["size"] + fs.bs - 1) // fs.bs
    if want > 1 << 21:
        raise ValueError("block list too long")
    ptr, out = struct.unpack("<15I", ino["map"]), []

    def walk(b, level):
        if len(out) >= want:
            return
        if level == 0:
            out.append(b)
        elif b == 0:
            out.extend([0] * min(want - len(out), (fs.bs // 4) ** level))
        else:
            for x in struct.unpack("<%dI" % (fs.bs // 4), get(b)):
                walk(x, level - 1)
    for i, p in enumerate(ptr):
        walk(p, max(0, i - 11))
    return [(i, b, 1, True) for i, b in enumerate(out) if b]


def dirents(b):
    """Live and removed names of a folder block: (inode, name, type)."""
    out, off, n = [], 0, len(b)
    while off + 8 <= n:
        ino, rl, nl, ft = struct.unpack_from("<IHBB", b, off)
        if rl < 8 or rl % 4 or off + rl > n:
            break
        if ino and nl and 8 + nl <= rl:
            out.append((ino, b[off + 8:off + 8 + nl], ft))
        p = off + ((8 + nl + 3) & ~3)            # what the removed names left behind
        while p + 12 <= off + rl:
            i2, r2, n2, f2 = struct.unpack_from("<IHBB", b, p)
            name = b[p + 8:p + 8 + n2]
            if i2 and n2 and 1 <= f2 <= 7 and r2 >= 8 + n2 and p + 8 + n2 <= off + rl and b"/" not in name and b"\0" not in name:
                out.append((i2, name, f2))
                p += (8 + n2 + 3) & ~3
            else:
                p += 4
        off += rl
    return out


class Finder:
    def __init__(self, fs):
        self.fs, self.nodes, self.names, self.owner = fs, {}, {}, {}
        self.copies, self.paths, self.scanned = {}, {2: ""}, 0

    def get(self, blk):
        """Newest copy in the journal, else the disk."""
        c = self.copies.get(blk)
        return self.jread(c[-1]) if c else self.fs.block(blk)

    def jread(self, ref):
        jb, esc = ref
        d = self.fs.raw(self.jmap[jb])
        return struct.pack(">I", JBD) + d[4:] if esc else d

    def journal(self):
        fs = self.fs
        ino = parse(fs.inode(fs.journal))
        ext = extents(fs, ino["map"], fs.block, [100000]) if ino["flags"] & 0x80000 else old_map(fs, ino, fs.block)
        self.jmap = {}
        for lb, pb, n, _ in ext:
            for i in range(n):
                self.jmap[lb + i] = pb + i
        s = fs.raw(self.jmap[0])
        magic, _, _, bs, maxlen, first = struct.unpack_from(">6I", s)
        if magic != JBD or bs != fs.bs:
            raise ValueError("the journal cannot be read")
        inc = struct.unpack_from(">I", s, 40)[0]
        v3, v2, b64 = bool(inc & 0x10), bool(inc & 8), bool(inc & 2)
        tag = 16 if v3 else 8 + (4 if b64 else 0) + (2 if v2 else 0)
        end = min(maxlen, max(self.jmap) + 1)
        found, j = [], first
        while j < end:
            b = fs.raw(self.jmap[j]) if j in self.jmap else b""
            if len(b) < 12 or struct.unpack_from(">II", b) != (JBD, 1):
                j += 1
                continue
            seq, p, k = struct.unpack_from(">I", b, 8)[0], 12, j
            limit = fs.bs - (4 if v2 or v3 else 0)
            while p + tag <= limit:
                if v3:
                    lo, fl, hi = struct.unpack_from(">III", b, p)
                else:
                    lo, _, fl = struct.unpack_from(">IHH", b, p)
                    hi = struct.unpack_from(">I", b, p + 8)[0] if b64 else 0
                p += tag + (0 if fl & 2 else 16)
                k += 1
                if k >= end:
                    k = first + (k - end)
                found.append((seq, lo | (hi << 32 if b64 else 0), k, bool(fl & 1)))
                if fl & 8:
                    break
            j += 1        # not beyond the data: an older, partly overwritten list can follow
        found.sort(key=lambda x: x[0])
        for seq, blk, k, esc in found:
            if k in self.jmap and blk < fs.blocks:
                self.copies.setdefault(blk, []).append((k, esc))
        self.scanned = len(found)

    def collect(self):
        fs = self.fs
        per = fs.bs // fs.isize
        folder_blocks = []
        for blk, refs in self.copies.items():
            base = fs.table_inode(blk)
            if base is None:
                folder_blocks.append(blk)
                continue
            for ref in refs:                 # oldest first
                b = self.jread(ref)
                for i in range(per):
                    raw = b[i * fs.isize:(i + 1) * fs.isize]
                    t = parse(raw)
                    kind = t["mode"] >> 12
                    if kind not in (4, 8) or not t["links"] or t["dtime"]:
                        continue
                    if base + i > 10 or base + i == 2:
                        self.nodes.setdefault(base + i, {})[t["gen"]] = t    # the last copy of each life
        for n, lives in self.nodes.items():
            for t in lives.values():
                if t["mode"] >> 12 == 4:
                    try:
                        for lb, pb, c, _ in self.blocks(t):
                            for i in range(min(c, 4096)):
                                self.owner.setdefault(pb + i, n)
                    except ValueError:
                        pass
        for blk in folder_blocks:
            for ref in self.copies[blk]:
                b = self.jread(ref)
                e = dirents(b)
                if not e:
                    continue
                parent = e[0][0] if e[0][1] == b"." else self.owner.get(blk)
                for ino, name, ft in e:
                    if name not in (b".", b"..") and ino <= fs.inodes:
                        if parent or ino not in self.names:
                            self.names[ino] = (parent, name)
                    elif name == b".." and parent and parent != 2:
                        self.paths.setdefault(("up", parent), ino)

    def blocks(self, t):
        if t["flags"] & 0x80000:
            return extents(self.fs, t["map"], self.get, [200000])
        return old_map(self.fs, t, self.get)

    def folder(self, n, depth=0):
        if n in self.paths:
            return self.paths[n]
        if depth > 64:
            return "[folder unknown]"
        out = "[folder unknown]"
        try:
            up = None
            t = parse(self.fs.inode(n))
            if t["mode"] >> 12 == 4 and t["links"]:
                b = self.fs.block(sorted(self.blocks_now(t))[0][1])
                up = next((i for i, nm, _ in dirents(b) if nm == b".."), None)
            up = up or self.paths.get(("up", n)) or (self.names.get(n) or (None,))[0]
            if up:
                name = None
                try:
                    p = parse(self.fs.inode(up))
                    if p["mode"] >> 12 == 4:
                        for _, pb, c, _ in self.blocks_now(p):
                            for i in range(min(c, 4096)):
                                name = name or next((nm for i2, nm, _ in dirents(self.fs.block(pb + i)) if i2 == n and nm not in (b".", b"..")), None)
                            if name:
                                break
                except (ValueError, IndexError):
                    pass
                name = name or (self.names.get(n) or (None, None))[1]
                if name:
                    out = self.folder(up, depth + 1) + "/" + text(name)
        except (ValueError, IndexError, struct.error):
            pass
        self.paths[n] = out
        return out

    def blocks_now(self, t):
        return extents(self.fs, t["map"], self.fs.block, [20000]) if t["flags"] & 0x80000 else old_map(self.fs, t, self.fs.block)


def text(b):
    s = b.decode("utf-8", "backslashreplace")
    return "".join(c if c.isprintable() else "\\x%02x" % ord(c) for c in s)


def utc(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t)) if t else ""


def main():
    a = argparse.ArgumentParser()
    a.add_argument("device")
    a.add_argument("out")
    a.add_argument("--files", type=int, default=5000)
    a.add_argument("--file-mb", type=int, default=100)
    a.add_argument("--max-mb", type=int, default=2048)
    a.add_argument("--list-only", action="store_true")
    a = a.parse_args()
    fs = Fs(a.device)
    if fs.outside or not fs.journal:
        raise ValueError("the file system has no journal of its own: take a disk image and use a carving tool")
    x = Finder(fs)
    x.journal()
    x.collect()
    rows = []
    for n, lives in x.nodes.items():
        if n < 11:
            continue
        try:
            now = parse(fs.inode(n))
        except (ValueError, IndexError, struct.error):
            continue
        live = now["links"] and not now["dtime"] and now["mode"]
        for gen, t in lives.items():
            if t["mode"] >> 12 != 8 or (live and now["gen"] == gen):
                continue
            parent, name = x.names.get(n, (None, None))
            # A number that was used again: the name can belong to either file.
            unsure = len(lives) > 1 or live
            path = (x.folder(parent) + "/" if parent else "[folder unknown]/") + (text(name) if name else "inode_%d" % n)
            rows.append({"inode": n, "path": path, "name_unsure": bool(unsure and name), "size": t["size"], "owner": t["uid"], "mode": "%o" % (t["mode"] & 0o7777),
                         "created": utc(t["crtime"]), "modified": utc(t["mtime"]),
                         "deleted": utc(now["dtime"]) if not live and now["dtime"] < fs.now + 86400 else "", "state": "", "note": "", "saved_as": "", "sha256": "", "_t": t})
    ext = lambda r: r["path"].rsplit("/", 1)[-1].rsplit(".", 1)[-1].lower() if "." in r["path"].rsplit("/", 1)[-1] else ""
    noise = ("/.cache/", "/var/cache/", "/var/lib/apt/", "/node_modules/", "/var/log/journal/")
    rows.sort(key=lambda r: (any(s in r["path"] for s in noise), not (ext(r) in FIRST or int(r["mode"], 8) & 0o111 or "/tmp/" in r["path"] or "/shm/" in r["path"]), [-ord(c) for c in r["deleted"] or r["modified"]]))
    left, tried = a.max_mb << 20, 0
    for r in rows:
        t = r.pop("_t")
        if a.list_only or tried >= a.files:
            r["state"], r["note"] = "not tried", "listed only" if a.list_only else "limit reached"
            continue
        tried += 1
        try:
            left -= recover(fs, x, r, t, a, left, ext(r))
        except (ValueError, IndexError, struct.error, OSError) as e:
            r["state"], r["note"] = "not recovered", str(e)
    keys = ["inode", "path", "name_unsure", "size", "owner", "mode", "created", "modified", "deleted", "state", "note", "saved_as", "sha256"]
    with open(os.path.join(a.out, "deleted_files.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, keys)
        w.writeheader()
        for r in rows:
            w.writerow(dict(r, path="'" + r["path"] if r["path"][:1] in "=+-@" else r["path"]))
    count = lambda *s: sum(r["state"] in s for r in rows)
    saved = [r for r in rows if r["saved_as"]]
    json.dump({"journal_copies": x.scanned, "deleted": len(rows), "whole": count("whole"), "part": count("part"), "gone": count("overwritten", "not recovered", "empty"),
               "not_tried": count("not tried"), "saved_mb": round(((a.max_mb << 20) - left) / 1048576.0, 1), "files": saved[:300] + [r for r in rows if not r["saved_as"]][:200]}, sys.stdout)


def recover(fs, x, r, t, a, left, ext):
    size = t["size"]
    if not size:
        r["state"], r["note"] = "empty", "the file had no content"
        return 0
    if t["flags"] & 0x800:
        raise ValueError("encrypted by the file system")
    if t["flags"] & 0x10000000:
        parts, data = None, t["map"][:size]
        if size > 60:
            raise ValueError("small file kept inside its entry, only in part")
    else:
        parts = sorted(x.blocks(t))
        total = sum(c for _, _, c, _ in parts)
        if any(c > fs.blocks for _, _, c, _ in parts) or total * fs.bs > size + (1 << 30):
            raise ValueError("no usable block list")
        gone = sum(fs.used(b + i) for _, b, c, _ in parts for i in range(c))
        if not total:
            raise ValueError("no usable block list")
        if gone == total:
            r["state"], r["note"] = "overwritten", "all of its space now belongs to other files"
            return 0
    if size > a.file_mb << 20 or size > left:
        r["state"], r["note"] = "not tried", "larger than the limit"
        return 0
    base = "".join(c if c.isalnum() or c in "._-" else "_" for c in r["path"].rsplit("/", 1)[-1])[:80]
    name = "%d_%d_%s.deleted" % (r["inode"], t["gen"] & 0xFFFF, base)
    dest = os.path.join(a.out, name)
    sha, some, head = hashlib.sha256(), False, b""
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        def put(d):
            sha.update(d)
            fh.write(d)
        if parts is None:
            put(data)
            some, gone, total, head = True, 0, 1, data
        else:
            pos = 0
            for lb, b, c, written in parts:
                while pos < lb * fs.bs and pos < size:            # a hole
                    n = min(1 << 20, lb * fs.bs - pos, size - pos)
                    put(b"\0" * n)
                    pos += n
                for i in range(c):
                    if pos >= size:
                        break
                    d = fs.raw(b + i) if written and not fs.used(b + i) else b"\0" * fs.bs
                    d = d[:size - pos]
                    if pos == 0 and written and not fs.used(b):
                        head = d
                    some = some or d.count(0) != len(d)
                    put(d)
                    pos += len(d)
            while pos < size:
                n = min(1 << 20, size - pos)
                put(b"\0" * n)
                pos += n
    want = MAGIC.get(ext)
    if not some or (head and want and not head.startswith(want)):
        os.unlink(dest)
        r["state"], r["note"] = "overwritten", "other data is there now" if some else "its space is empty (an SSD erases deleted files)"
        return 0
    r["state"] = "part" if gone else "whole"
    r["note"] = ("%d%% now belongs to other files and is filled with zeros. " % (100 * gone // total) if gone else "") + ("start of the file fits its type" if want and head else "content could not be checked: it may hold later data")
    r["saved_as"], r["sha256"] = name, sha.hexdigest()
    return size


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, struct.error, IndexError, KeyError) as e:
        sys.stderr.write("%s\n" % e)
        sys.exit(1)
