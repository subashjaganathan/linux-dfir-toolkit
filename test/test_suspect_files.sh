#!/usr/bin/env bash
# 29_suspect_files.sh: running programs and scripts are saved, files of packages are not, nothing can be started.
set -u
cd "$(dirname "$0")/.." || exit 1
W=$(mktemp -d); P="$W/prog"; mkdir -p "$P" "$W/out"; fail=0
ok() { if [ "$2" = 1 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }
has() { grep -q "$1" "$T" && echo 1 || echo 0; }
printf '#!/bin/sh\nwhile :; do sleep 1; done\n' > "$P/counter.sh"; chmod 755 "$P/counter.sh"
cp "$(readlink -f "$(command -v bash)")" "$P/ownshell"
"$P/counter.sh" & a=$!
"$P/ownshell" -c 'while :; do sleep 1; done' & b=$!
trap 'kill $a $b 2>/dev/null; rm -rf "$W"' EXIT
sleep 1
bash Scripts/29_suspect_files.sh --case T --investigator t --output "$W/out" > "$W/log" 2>&1
T="$W/out/SuspectFiles_T/suspect_files.tsv"
ok "a script that runs is saved" "$(has "running.*$P/counter.sh")"
ok "a program that runs is saved" "$(has "running.*$P/ownshell")"
ok "the shell of the system is left out" "$([ "$(has '	/usr/bin/bash$')" = 0 ] && [ "$(has '	/bin/bash$')" = 0 ] && echo 1 || echo 0)"
f=$(awk -F'\t' '$NF ~ /counter\.sh$/ {print $1}' "$T"); s=$(awk -F'\t' '$NF ~ /counter\.sh$/ {print $2}' "$T")
ok "the copy is the same file" "$([ "$(sha256sum < "$W/out/$f" | cut -c1-64)" = "$s" ] && cmp -s "$W/out/$f" "$P/counter.sh" && echo 1 || echo 0)"
ok "no copy can be started" "$([ -z "$(find "$W/out" -name '*.suspect' -perm /111)" ] && echo 1 || echo 0)"
exit $fail
