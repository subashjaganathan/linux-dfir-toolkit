#!/usr/bin/env bash
# Collectors 23, 24 and 25: a program that was deleted while it runs, original files with the
# secrets left out, and files deleted from an ext4 disk. Runs as any user; as root it also
# mounts a disk of its own and deletes real files on it.
set -eu
cd "$(dirname "$0")/.."
T=$(mktemp -d); P1=; P2=; M=
trap '[ -n "$P1" ] && kill $P1 $P2 2>/dev/null; [ -n "$M" ] && umount "$M" 2>/dev/null; rm -rf "$T"' EXIT
check() { if eval "$2"; then echo "  ok: $1"; else echo "  FAILED: $1"; exit 1; fi; }
one() { ls "$1"/$2_*.json; }
valid() { python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$1"; }

# -- 25: an image with known deleted files (made on a real ext4 mount) --
gzip -dc test/fixtures/deleted_ext4.img.gz > "$T/i.img"; mkdir "$T/r"
before=$(sha256sum "$T/i.img")
python3 -I Tools/ext_recover.py "$T/i.img" "$T/r" > "$T/r.json"
while read -r h p; do check "recovered with the right content: $p" 'grep -q "/$p,.*,whole,.*$h" "$T/r/deleted_files.csv"'; done < test/fixtures/deleted_ext4.sha256
check "a file that is still there is not listed" '! grep -q keep.txt "$T/r/deleted_files.csv"'
check "the disk was not changed" '[ "$before" = "$(sha256sum "$T/i.img")" ]'
head -c 300000 /dev/urandom > "$T/bad.img"
check "a disk of another kind is refused" '! python3 -I Tools/ext_recover.py "$T/bad.img" "$T/r" 2>/dev/null'
python3 - "$T" <<'PY'
# Damaged disks must end in a message, never in a crash or an endless run.
import random, subprocess, sys
d = open(sys.argv[1] + "/i.img", "rb").read(); random.seed(7)
import os
for k in range(12):
    b = bytearray(d)
    for _ in range(400):
        b[random.choice((random.randrange(1024, 200000), random.randrange(len(b))))] = random.randrange(256)
    open(sys.argv[1] + "/f.img", "wb").write(b); o = sys.argv[1] + "/f%d" % k; os.mkdir(o)
    p = subprocess.run([sys.executable, "-I", "Tools/ext_recover.py", sys.argv[1] + "/f.img", o], capture_output=True, timeout=60)
    assert b"Traceback" not in p.stderr, p.stderr.decode()
print("  ok: 12 damaged disks without a crash")
PY

# -- 23: programs and files that exist only while they are used --
mkfifo "$T/hold"; cp "$(command -v bash)" "$T/.hidden"; H=$(sha256sum < "$T/.hidden" | cut -d' ' -f1)
export HAWK_TEST_TOKEN=must-not-appear HAWK_TEST_PLAIN=may-appear
"$T/.hidden" -c 'read -r -t 300 _ <> "$0"' "$T/hold" & P1=$!
bash -c 'exec 9<>"$0/open.dat"; echo hawk-open-file >&9; rm "$0/open.dat"; exec sleep 300' "$T" & P2=$!
sleep 1; rm "$T/.hidden"
bash Scripts/23_live_files.sh --case T --investigator ci --output "$T/o" > /dev/null 2> "$T/log" || { cat "$T/log"; exit 1; }
J=$(one "$T/o" live_files); valid "$J"
check "deleted running program saved with the same content" 'grep -q "\"sha256\":\"$H\"" "$J" && [ "$(sha256sum < "$(ls "$T"/o/LiveFiles_T/deleted/${P1}_program_*)" | cut -d" " -f1)" = "$H" ]'
check "saved program cannot be started" '[ ! -x "$(ls "$T"/o/LiveFiles_T/deleted/${P1}_program_*)" ]'
check "deleted open file saved" 'grep -rq hawk-open-file "$T/o/LiveFiles_T/deleted"'
mkdir "$T/p"; tar -xzf "$T/o/LiveFiles_T/processes.tar.gz" -C "$T/p"
check "process data saved, secrets masked" 'grep -q "HAWK_TEST_PLAIN=may-appear" "$T/p/processes/$P1.txt" && grep -q "HAWK_TEST_TOKEN=\[masked\]" "$T/p/processes/$P1.txt" && ! grep -rq must-not-appear "$T/p"'
check "command output saved" '[ "$(ls "$T/o/LiveFiles_T/commands" | wc -l)" -gt 10 ]'

# -- 24: original files, without secrets --
R="$T/root"; mkdir -p "$R"/etc/ssh "$R"/etc/app "$R/var/spool/cron/crontabs" "$R/home/bob smith/.ssh" "$R/home/bob smith/.local/share/Trash/files" "$R/tmp" "$R/var/www"
printf 'root:x:0:0::/root:/bin/sh\nbob:x:1000:1000::/home/bob smith:/bin/sh\n' > "$R/etc/passwd"
echo 'root:HASH-SECRET:1::::::' > "$R/etc/shadow"; echo 'HOSTKEY-SECRET' > "$R/etc/ssh/ssh_host_rsa_key"
printf -- '-----BEGIN RSA PRIVATE KEY-----\nPEM-SECRET\n' > "$R/etc/app/server.txt"
echo 'ID-SECRET' > "$R/home/bob smith/.ssh/id_rsa"; echo 'ssh-rsa AAAA bob' > "$R/home/bob smith/.ssh/authorized_keys"
echo '* * * * * /tmp/x' > "$R/var/spool/cron/crontabs/root"; echo 'wget x' > "$R/home/bob smith/.bash_history"
echo trashed > "$R/home/bob smith/.local/share/Trash/files/plan b.txt"; echo payload > "$R/tmp/we ird \$(id).sh"; echo '<?php' > "$R/var/www/s.php"
head -c 3000000 /dev/zero > "$R/tmp/large.bin"; mkfifo "$R/tmp/pipe"; ln -s /etc/shadow "$R/tmp/link"
DFIR_ROOT="$R" DFIR_RAW_FILEMB=2 timeout 100 bash Scripts/24_raw_files.sh --case T --investigator ci --output "$T/w" > /dev/null 2> "$T/log" || { cat "$T/log"; exit 1; }
J=$(one "$T/w" raw_files); valid "$J"; mkdir "$T/x"; tar -xzf "$T"/w/RawFiles_T/raw_files_T.tar.gz -C "$T/x"
for f in etc/passwd var/spool/cron/crontabs/root 'home/bob smith/.bash_history' 'home/bob smith/.ssh/authorized_keys' 'home/bob smith/.local/share/Trash/files/plan b.txt' 'tmp/we ird $(id).sh' var/www/s.php; do
    check "copied: $f" 'cmp -s "$R/$f" "$T/x/$f"'; done
check "no password hash or private key was copied" '! grep -rqE "(HASH|HOSTKEY|PEM|ID)-SECRET" "$T/x"'
check "what was left out is listed" '[ "$(sort "$T/w/RawFiles_T/left_out_secrets.txt" | tr "\n" ";")" = "etc/app/server.txt;etc/shadow;etc/ssh/ssh_host_rsa_key;" ] || { cat "$T/w/RawFiles_T/left_out_secrets.txt"; false; }'
check "a file over the limit is named" 'grep -q "/tmp/large.bin" "$J"'
check "no link was followed" '[ -L "$T/x/tmp/link" ]'

# -- 25 on a real disk --
if [ "$(id -u)" = 0 ] && command -v mkfs.ext4 > /dev/null && truncate -s 64M "$T/d.img" && mkfs.ext4 -q -F "$T/d.img" && mkdir "$T/m" && mount -o loop "$T/d.img" "$T/m" 2>/dev/null; then
    M="$T/m"; mkdir -p "$M/home/eve"; head -c 700000 /dev/urandom > "$M/home/eve/tool.bin"; echo harmless > "$M/home/eve/note.sh"; sync -f "$M"; sleep 1
    H=$(sha256sum < "$M/home/eve/tool.bin" | cut -d' ' -f1); rm "$M"/home/eve/*; sync -f "$M"
    DFIR_ROOT="$M" bash Scripts/25_deleted_files.sh --case T --investigator ci --output "$T/d" > /dev/null 2> "$T/log" || { cat "$T/log"; exit 1; }
    J=$(one "$T/d" deleted_files); valid "$J"
    check "mounted disk: deleted file recovered" 'grep -q "$H" "$J" && grep -q "/home/eve/tool.bin" "$J" && grep -q "2 recovered whole" "$J"'
else
    DFIR_ROOT="$R" bash Scripts/25_deleted_files.sh --case T --investigator ci --output "$T/d" > /dev/null 2>&1; valid "$(one "$T/d" deleted_files)"
    echo "  note: not root, the test on a mounted disk was left out"
fi
echo "raw evidence: OK"
