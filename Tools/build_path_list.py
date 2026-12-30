#!/usr/bin/env python3
"""Turn the "Collector Paths" sheet of a forensic workbook into the lists the collectors read.

    python3 Tools/build_path_list.py workbook.xlsx OUTPUT_FOLDER

Writes windows.tsv, linux.tsv and other.tsv (ESXi, cloud, network devices). Needs openpyxl on the
analyst's computer. The collectors themselves read the plain text lists and need nothing.
The workbook is only read. See Paths/README.md for the columns.
"""
import os
import re
import sys

COLUMNS = ["id", "priority", "how", "flags", "covered_by", "path", "what", "attack"]
METHODS = [  # first match wins
    ("export with wevtutil", "log"), ("raw copy or shadow", "copy"), ("raw ntfs", "ntfs"),
    ("registry export", "registry"), ("locate the install", "locate"), ("recursive search", "copy"),
    ("mount the efi", "efi"), ("read live", "read"), ("copy live", "copy"), ("hash and list", "compare"),
    ("manual", "manual"), ("do not copy", "never"), ("copy", "copy"),
]


def clean(value):
    return re.sub(r"[\t\r\n]+", " ", "" if value is None else str(value)).strip()


def convert(rows):
    """rows: dicts keyed by the sheet's headings. Returns {platform: [line, ...]}; raises on a bad row."""
    out, seen = {}, set()
    for r in rows:
        rid = clean(r.get("ID"))
        if not rid:
            continue
        if rid in seen:
            raise ValueError("the ID %s is used twice" % rid)
        seen.add(rid)
        method, caution = clean(r.get("Method")).lower(), clean(r.get("Caution")).lower()
        how = next((code for text, code in METHODS if text in method), None)
        if how is None:
            raise ValueError("%s: unknown method '%s'" % (rid, clean(r.get("Method"))))
        priority = clean(r.get("Priority"))
        if priority not in ("0", "1", "2", "3"):
            raise ValueError("%s: priority must be 0, 1, 2 or 3" % rid)
        if priority == "0":
            how = "never"
        path = clean(r.get("Glob")) or clean(r.get("Path"))
        if how == "efi" or path.upper().startswith("\\EFI\\"):
            how = "efi"
        # F folder, S sensitive, L can be very large, V server role
        flags = "".join(f for f, on in (
            ("F", clean(r.get("Type")).lower() == "folder"),
            ("S", clean(r.get("Sensitive")).lower() == "yes"),
            ("L", "very large" in caution),
            ("V", "server" in clean(r.get("Applies To")).lower())) if on)
        attack = " ".join(dict.fromkeys(re.findall(r"T\d{4}(?:\.\d{3})?", clean(r.get("MITRE ATT&CK (suggested)")))))
        line = [rid, priority, how, flags or "-", clean(r.get("Covered By")) or "-", path or "-",
                clean(r.get("Source")) or "-", attack or "-"]
        out.setdefault(clean(r.get("Platform")), []).append("\t".join(line))
    return out


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    import openpyxl
    book = openpyxl.load_workbook(sys.argv[1], read_only=True, data_only=True)
    if "Collector Paths" not in book.sheetnames:
        sys.exit("The workbook has no sheet named 'Collector Paths'.")
    it = book["Collector Paths"].iter_rows(values_only=True)
    head = None
    for row in it:                      # headings may stand below a title
        if row and "ID" in row and "Platform" in row:
            head = [clean(c) for c in row]
            break
    if not head:
        sys.exit("No row with the headings ID and Platform was found.")
    lists = convert(dict(zip(head, row)) for row in it)
    os.makedirs(sys.argv[2], exist_ok=True)
    files = {"windows.tsv": lists.pop("Windows", []), "linux.tsv": lists.pop("Linux", [])}
    files["other.tsv"] = [line for name in sorted(lists) for line in lists[name]]
    for name, lines in files.items():
        with open(os.path.join(sys.argv[2], name), "w", encoding="utf-8", newline="\n") as f:
            f.write("#" + "\t".join(COLUMNS) + "\n" + "".join(line + "\n" for line in lines))
        print("%-12s %5d paths" % (name, len(lines)))


if __name__ == "__main__":
    main()
