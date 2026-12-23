#!/usr/bin/env bash
# Runs collector 19 against a small made-up disk image and checks what it reports.
set -eu
cd "$(dirname "$0")/.."
R=$(mktemp -d); O=$(mktemp -d); trap 'rm -rf "$R" "$O"' EXIT
mkdir -p "$R"/etc/{modprobe.d,systemd/system-generators,polkit-1/rules.d,wireguard,NetworkManager/dispatcher.d,ssh} \
    "$R/home/al ice" "$R"/home/bob/.local/share/Trash/info "$R/var/log"
printf 'root:x:0:0::/root:/bin/sh\nbob:x:1000:1000::/home/bob:/bin/sh\n' > "$R/etc/passwd"
echo 'install dccp /bin/true'                        > "$R/etc/modprobe.d/ok.conf"
echo 'install usb_helper /usr/local/sbin/helper'     > "$R/etc/modprobe.d/bad.conf"
echo '#!/bin/sh'                                     > "$R/etc/systemd/system-generators/gen"
chmod 777 "$R/etc/systemd/system-generators/gen"
echo 'x = polkit.Result.YES;'                        > "$R/etc/polkit-1/rules.d/10.rules"
echo '/tmp/.cache/run.sh &'                          > "$R/etc/NetworkManager/dispatcher.d/99 odd \$(id) \"name"
echo 'ALL: ALL: spawn /bin/true'                     > "$R/etc/hosts.allow"
printf '[Interface]\nPrivateKey = NOT-A-REAL-KEY\n'  > "$R/etc/wireguard/wg0.conf"
echo 'AuthorizedKeysCommand /opt/keys'               > "$R/etc/ssh/sshd_config"
printf '[Trash Info]\nPath=/home/bob/plan.txt\nDeletionDate=2026-12-01T10:00:00\n' > "$R/home/bob/.local/share/Trash/info/plan.txt.trashinfo"
echo '<bookmark href="file:///home/bob/a%20b.pdf" added="x" modified="2026-12-02T10:00:00Z">' > "$R/home/bob/.local/share/recently-used.xbel"
echo 'Dec  1 host kernel: usb 1-1: SerialNumber: ABC123' > "$R/var/log/syslog"
mkfifo "$R/etc/modprobe.d/pipe.conf"                 # must not block the collection
ln -s /dev/zero "$R/etc/modprobe.d/endless.conf"     # must not be read forever

DFIR_ROOT="$R" timeout 60 bash Scripts/19_forensic_paths.sh --case T --investigator t --output "$O" >/dev/null 2>"$O/log"
OUT=$(ls "$O"/forensic_paths_*.json)
ok()  { grep -qF -- "$1" "$OUT" || { echo "MISSING: $1"; exit 1; }; }
not() { if grep -qF -- "$1" "$OUT"; then echo "UNEXPECTED: $1"; exit 1; fi; }
ok 'A module rule runs a command: /etc/modprobe.d/bad.conf'
not 'A module rule runs a command: /etc/modprobe.d/ok.conf'
ok '/etc/systemd/system-generators/gen starts by itself and anyone can change it'
ok 'A local polkit rule grants rights without asking'
ok 'suspicious command in /etc/NetworkManager/dispatcher.d/99 odd $(id)'
ok 'A host access rule starts a program'
ok 'WireGuard tunnel traces found'
not 'NOT-A-REAL-KEY'
ok 'The SSH server looks up keys with a command'
ok '/home/bob/plan.txt'
ok 'a%20b.pdf'
ok 'SerialNumber: ABC123'
not "$R"
if command -v python3 >/dev/null; then python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$OUT"; fi
echo "forensic paths: OK"
