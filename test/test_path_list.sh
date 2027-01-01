#!/usr/bin/env bash
# Works through a small path list on a folder that plays the disk, and checks the result of every line.
set -u
cd "$(dirname "$0")/.." || exit 2
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fail=0
check() { if eval "$2"; then echo "  [PASS] $1"; else echo "  [FAIL] $1"; fail=1; fi; }
unset DFIR_SECRETS_PASSWORD DFIR_PATHS_AGAIN DFIR_ROOT DFIR_PRIORITY

R="$T/disk"; mkdir -p "$R"/{etc/app,etc/rsyslog.d,home/anna/docs,srv/people/ben,var/log,opt/big,usr/bin,var/empty,var/lib/dpkg/info,data/logs}
printf 'root:x:0:0::/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\nben:x:1001:1001::/srv/people/ben:/bin/bash\n' > "$R/etc/passwd"
echo hash > "$R/etc/shadow"; echo setting > "$R/etc/app/app.conf"; echo 'a b' > "$R/etc/app/two words.conf"
{ echo '-----BEGIN RSA PRIVATE KEY-----'; head -c 80 /dev/zero | tr '\0' A; } > "$R/etc/app/server.txt"
echo ls > "$R/home/anna/.bash_history"; echo id > "$R/srv/people/ben/.bash_history"
echo line > "$R/var/log/app.log"; head -c 3000000 /dev/zero > "$R/opt/big/dump.bin"; echo small > "$R/opt/big/note"
echo elsewhere > "$R/data/logs/own.log"; echo '*.* /data/logs/own.log' > "$R/etc/rsyslog.d/own.conf"; echo unlisted > "$R/data/other.log"
echo packaged > "$R/usr/bin/good"; echo added > "$R/usr/bin/extra"; echo /usr/bin/good > "$R/var/lib/dpkg/info/base.list"
touch -d '2020-02-03 04:05:06' "$R/etc/app/app.conf"
mkdir -p "$R/etc/app/.claude" "$R/etc/app/.codex"; echo '{}' > "$R/etc/app/.claude/.credentials.json"; echo '{}' > "$R/etc/app/.codex/auth.json"; echo '{}' > "$R/etc/app/.claude/history.jsonl"
row() { printf '%s\t%s\t%s\t%s\t-\t%s\t%s\t-\n' "$@"; }
{ echo '#id	priority	how	flags	covered_by	path	what	attack'
  row T01 1 copy F /etc/app/ settings; row T02 1 copy - /etc/app/app.conf one; row T03 1 copy S /etc/shadow hashes
  row T04 1 copy - '/home/*/.bash_history' history; row T05 1 copy F /opt/big/ large; row T06 2 copy - /var/log/app.log log
  row T07 3 copy F /srv/ rest; row T08 1 copy F /var/empty/ empty; row T09 1 copy - /etc/none nothing
  row T10 0 never - /dev/kmsg blocks; row T11 2 compare F /usr/bin/ programs; row T12 1 read - /proc/uptime uptime
  row T13 1 read F '/proc/self/fd/' names; row T14 1 read - /proc/none none; } | sed 's/$/\r/' > "$T/list.tsv"
export DFIR_PATH_LIST="$T/list.tsv" DFIR_PATHS_FILEMB=1
run() { local o="$1"; shift; env "$@" bash Scripts/28_path_list.sh --case P --investigator ci --output "$o" > "$o.log" 2>&1; }
st() { awk -F '\t' -v i="$2" '$1 == i { print $3 }' "$T/$1"/PATHS_P_*.tsv; }
why() { awk -F '\t' -v i="$2" '$1 == i { print $9 }' "$T/$1"/PATHS_P_*.tsv; }

run "$T/a" DFIR_ROOT="$R" DFIR_PRIORITY=2; code=$?
check "the collector ends well" '[ $code -eq 0 ]'
check "every line has exactly one result" '[ "$(grep -c "^T" "$T/a/PATHS_P_files.tsv")" = 11 ] && [ -z "$(cut -f1 "$T/a/PATHS_P_files.tsv" | sort | uniq -d)" ]'
check "a folder and a file in it: both collected, copied once" '[ "$(st a T01)" = Collected ] && [ "$(st a T02)" = Collected ] && [ "$(tar -tzf "$T"/a/PathFiles_P/path_files_P.tar.gz | grep -c app/app.conf)" = 1 ]'
check "names with a space are copied" 'tar -tzf "$T"/a/PathFiles_P/path_files_P.tar.gz | grep -q "two words.conf"'
check "a password file is only listed" '[ "$(st a T03)" = LeftOut ] && grep -qx etc/shadow "$T/a/PathFiles_P/left_out_secrets.txt"'
check "a private key is found by what is in it" 'grep -qx etc/app/server.txt "$T/a/PathFiles_P/left_out_secrets.txt"'
check "sign-in files of AI assistants are only listed" 'grep -qx etc/app/.claude/.credentials.json "$T/a/PathFiles_P/left_out_secrets.txt" && grep -qx etc/app/.codex/auth.json "$T/a/PathFiles_P/left_out_secrets.txt" && tar -tzf "$T"/a/PathFiles_P/path_files_P.tar.gz | grep -q .claude/history.jsonl && ! tar -tzf "$T"/a/PathFiles_P/path_files_P.tar.gz | grep -qE "credentials.json|auth.json"'
check "no secret is in the archive" '! tar -tzf "$T"/a/PathFiles_P/path_files_P.tar.gz | grep -qE "shadow|server.txt"'
check "home folders outside /home are found" 'tar -tzf "$T"/a/PathFiles_P/path_files_P.tar.gz | grep -q srv/people/ben/.bash_history'
check "a file over the limit is named" '[ "$(st a T05)" = Partly ] && why a T05 | grep -q "size limits" && grep -q dump.bin "$T/a/PathFiles_P/too_large.tsv"'
check "not chosen, empty, not here, never read" '[ "$(st a T07) $(st a T08) $(st a T09) $(st a T10)" = "NotAsked Empty NotHere Never" ]'
check "of program folders only what no package owns" 'tar -tzf "$T"/a/PathFiles_P/path_files_P.tar.gz | grep -q usr/bin/extra && ! tar -tzf "$T"/a/PathFiles_P/path_files_P.tar.gz | grep -q usr/bin/good'
check "a log folder from the settings is found" 'tar -tzf "$T"/a/PathFiles_P/path_files_P.tar.gz | grep -q data/logs/own.log'
check "logs that are on no list are named" 'grep -q /data/other.log "$T/a/OTHER_LOGS_P.tsv" && ! grep -q own.log "$T/a/OTHER_LOGS_P.tsv"'
want=$(sha256sum "$R/etc/app/app.conf" | cut -d" " -f1)
check "the inventory has the real SHA-256 and the old time" 'grep app/app.conf "$T/a/PathFiles_P/path_files_inventory.tsv" | grep "$want" | grep -q "2020-02-03 04:05:06"'
mkdir "$T/x"; tar -xzf "$T"/a/PathFiles_P/path_files_P.tar.gz -C "$T/x"
check "the saved file keeps its time" '[ "$(stat -c %Y "$T/x/etc/app/app.conf")" = "$(stat -c %Y "$R/etc/app/app.conf")" ]'

if openssl enc -aes-256-cbc -pbkdf2 -iter 1 -k x -in /dev/null > /dev/null 2>&1; then
    run "$T/b" DFIR_ROOT="$R" DFIR_PRIORITY=1 DFIR_SECRETS_PASSWORD='only for this test'
    check "sealed: the encrypted file opens with the password" '[ "$(openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 -k "only for this test" -in "$T/b/Sensitive_Files_P.tar.enc" 2>/dev/null | tar -xO etc/shadow 2>/dev/null)" = hash ]'
    check "sealed: not with another one" '! openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 -k "wrong" -in "$T/b/Sensitive_Files_P.tar.enc" 2>/dev/null | tar -t > /dev/null 2>&1'
    check "sealed: the password is nowhere in the evidence" '! grep -rqa "only for this test" "$T/b" "$T/b.log"'
fi
for i in 1 2 3; do head -c 900000 /dev/zero > "$R/opt/big/z$i"; done; head -c 1500000 /dev/zero > "$R/etc/app/a_large"
run "$T/s" DFIR_ROOT="$R" DFIR_PRIORITY=1 DFIR_PATHS_FILEMB=10 DFIR_PATHS_MAXMB=3
check "little room: small files are saved before large ones" '[ "$(st s T04) $(st s T01) $(st s T05)" = "Collected Partly Partly" ] && tar -tzf "$T"/s/PathFiles_P/path_files_P.tar.gz | grep -q z3 && ! tar -tzf "$T"/s/PathFiles_P/path_files_P.tar.gz | grep -q a_large'
rm -f "$R"/opt/big/z? "$R/etc/app/a_large"
run "$T/c" DFIR_ROOT="$R" DFIR_PRIORITY=2 DFIR_PATHS_FILEMB=10 DFIR_PATHS_AGAIN="$T/a/PATHS_P_files.tsv" DFIR_PATHS_BEFORE="$T/a"
check "collecting again takes only the line with a gap" '[ "$(cut -f1 "$T/c/PATHS_P_files.tsv")" = T05 ] && [ "$(st c T05)" = Collected ]'
check "... and does not copy twice what is unchanged" 'tar -tzf "$T"/c/PathFiles_P/path_files_P.tar.gz | grep -q big/dump.bin && ! tar -tzf "$T"/c/PathFiles_P/path_files_P.tar.gz | grep -q big/note && grep -q big/note "$T/c/PathFiles_P/earlier_files.tsv"'
DFIR_PATH_PART=live run "$T/d"
check "live paths: read, names only, not here" '[ "$(st d T12) $(st d T13) $(st d T14)" = "Collected Collected NotHere" ] && grep -q "===== /proc/uptime" "$T"/d/PathFiles_P/live/T12*'
run "$T/e" DFIR_PATH_LIST="$T/none.tsv"; code=$?
check "without a list there is nothing to do" '[ $code -eq 0 ] && [ ! -e "$T/e/PATHS_P_files.tsv" ]'
# On a real, large disk the search and the package check take many minutes.
timeout 1500 bash collect.sh --case Q --investigator ci --output "$T/q" --collectors 27,28 > "$T/q.log" 2>&1
check "the report has a page with every line" 'grep -q "Every path on the list" "$T/q/COLLECTION_PATHS_Q.html" && grep -q COLLECTION_PATHS_Q.html "$T/q/COLLECTION_REPORT_Q.html" && [ "$(grep -c "<tr><td>T" "$T/q/COLLECTION_PATHS_Q.html")" = 14 ]'
[ "$fail" = 0 ] || { cat "$T/a/PATHS_P_files.tsv"; tail -n 15 "$T/a.log" "$T/q.log"; }
exit "$fail"
