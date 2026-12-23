#!/usr/bin/env bash
# Files planted on the investigated machine must not run, and evidence must stay private.
set -u
_root="$(cd "$(dirname "$0")/.." && pwd)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -m 777 "$T/open"; chmod 777 "$T/open"
echo "open('$T/ran_python','w')" | tee "$T/open/json.py" "$T/open/re.py" "$T/open/datetime.py" >/dev/null
printf '#!/bin/sh\ntouch "%s/ran_program"\n' "$T" | tee "$T/open/uname" "$T/open/hostname" >/dev/null
chmod +x "$T/open/uname" "$T/open/hostname"
cd "$T/open" || exit 1
PATH=".:$T/open::$PATH" bash "$_root/collect.sh" --case PLANT --investigator t --output "$T/out" \
    --collectors 04 --no-compress > "$T/log" 2>&1
rc=0
[ ! -e "$T/ran_python" ]  || { echo "FAIL: a planted Python module ran"; rc=1; }
[ ! -e "$T/ran_program" ] || { echo "FAIL: a planted program ran"; rc=1; }
_ev=$(ls "$T"/out/users_*.json 2>/dev/null | head -1)
[ -n "$_ev" ] || { echo "FAIL: no evidence written"; tail -5 "$T/log"; rc=1; }
[ -z "$(find "$T/out" -perm /077 2>/dev/null)" ] || { echo "FAIL: others can read evidence:"; find "$T/out" -perm /077 | head -5; rc=1; }
[ "$rc" = 0 ] && echo "hardening: OK"
exit $rc
