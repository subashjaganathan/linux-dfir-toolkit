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
# start-up files of the shell: two ordinary homes stay quiet, three changed ones are found
mkdir -p "$R"/etc/skel "$R"/home/{dev,rc1,rc2,rc3}/ "$R"/home/{dev,rc3}/venv/lib/python3.12/site-packages
printf 'case $- in *i*) ;; *) return;; esac\n[ -x /usr/bin/lesspipe ] && eval "$(SHELL=/bin/sh lesspipe)"\n' > "$R/etc/skel/.bashrc"
for u in dev rc1 rc2 rc3; do echo "$u:x:1001:1001::/home/$u:/bin/bash" >> "$R/etc/passwd"; cp "$R/etc/skel/.bashrc" "$R/home/$u/"; done
cat >> "$R/home/dev/.bashrc" <<'X'
[ -s "$HOME/.nvm/nvm.sh" ] && \. "$HOME/.nvm/nvm.sh"; eval "$(direnv hook bash)"
alias sudo='sudo '; alias top=htop; alias ssh='TERM=xterm ssh'; alias myip='curl -s ifconfig.me'
cheat() { curl "cheat.sh/$1"; }
export HISTSIZE=10000 TMPDIR=/tmp
X
echo 'alias sudo="/home/rc1/.x/sudo"'     >> "$R/home/rc1/.bashrc"
echo 'nohup /dev/shm/.k/run &'            >> "$R/home/rc2/.bashrc"
echo 'export HISTFILE=/dev/null'          >> "$R/home/rc3/.bashrc"
echo "import os; os.system('id')"          > "$R/home/rc3/venv/lib/python3.12/site-packages/hook.pth"
echo "import os; os.environ.get('A') and __import__('_distutils_hack').add_shim();" > "$R/home/dev/venv/lib/python3.12/site-packages/distutils-precedence.pth"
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
for u in rc1 rc2 rc3; do ok "Every new shell runs an unusual command from /home/$u/.bashrc"; done
not 'unusual command from /home/dev/'
ok 'Python runs commands from a start-up file: /home/rc3/venv/lib/python3.12/site-packages/hook.pth'
not 'start-up file: /home/dev/'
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
