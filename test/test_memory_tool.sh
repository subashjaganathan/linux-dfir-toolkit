#!/usr/bin/env bash
# Finding the memory tool in the Tools folder. A small stand-in plays AVML. The full collector
# is run as well when this test has root rights.
set -u
cd "$(dirname "$0")/.."
A=$(mktemp -d); trap 'rm -rf "$A"' EXIT
fail=0
is() { if [ "$2" = "$3" ]; then echo "  [PASS] $1"; else echo "  [FAIL] $1: expected '$2', got '$3'"; fail=1; fi; }
export DFIR_SCRIPT_DIR="$PWD"
. Tools/lib_common.sh; . Tools/lib_detect.sh
left() { find /dev/shm -maxdepth 1 -name 'dfir_avml.*' 2>/dev/null | wc -l | tr -d ' '; }
before=$(left)
fake() { printf '#!/bin/sh\ncase "$1" in --version) exit %s ;; --help) exit 0 ;; esac\n%s\n' "$2" "$3" > "$1"; chmod "$4" "$1"; }

mkdir "$A/t" "$A/p"; fake "$A/p/avml" 0 'echo installed > "$1"' 755
find_avml "$A/t"; is "nothing in Tools and nothing installed" "" "$_AVML"
PATH="$A/p:$PATH" find_avml "$A/t"; is "installed copy is used" "$A/p/avml" "$_AVML"
fake "$A/t/avml" 0 'echo usb > "$1"' 755
PATH="$A/p:$PATH" find_avml "$A/t"; is "Tools folder comes first" "$A/t/avml" "$_AVML"
chmod 644 "$A/t/avml"; find_avml "$A/t"
is "not allowed to run there: started from memory" "/dev/shm $A/t/avml" "$(dirname "$(dirname "$_AVML")") $_AVML_FROM"
is "that copy is private" 700 "$(stat -c %a "$_AVML_TMP")"; rm -rf "$_AVML_TMP"
fake "$A/t/avml" 1 '' 755; find_avml "$A/t"
is "broken tool is refused, with a reason" "|yes" "$_AVML|$(printf '%s' "$_AVML_NOTE" | grep -q 'cannot be started' && echo yes)"
rm "$A/t/avml"; ln -s "$A/p/avml" "$A/t/avml"; find_avml "$A/t"; is "links are not followed" "" "$_AVML"
is "nothing left in memory" "$before" "$(left)"

printf '#!/bin/sh\ncase "$1" in --version) ;; --help) echo "  acquire  Acquire" ;; acquire) echo new > "$2" ;; *) exit 9 ;; esac\n' > "$A/t/new"
chmod 755 "$A/t/new"; _AVML="$A/t/new"; run_avml "$A/i"; is "newer version: avml acquire FILE" "0 new" "$? $(cat "$A/i")"
fake "$A/t/old" 0 'echo old > "$1"' 755; _AVML="$A/t/old"; run_avml "$A/i"; is "older version: avml FILE" "0 old" "$? $(cat "$A/i")"
fake "$A/t/no" 0 'echo "no access" >&2; exit 1' 755; _AVML="$A/t/no"; run_avml "$A/i2"; is "failure keeps the reason" "1 no access" "$? $_AVML_ERR"

if [ "$(id -u)" = 0 ]; then
    mkdir "$A/kit"; cp -r Scripts Tools "$A/kit/"
    fake "$A/kit/Tools/avml" 0 'echo picture > "$1"' 644
    bash "$A/kit/Scripts/00_memory.sh" --case T --investigator t --output "$A/o" --full-memory > "$A/log" 2>&1
    j=$(cat "$A"/o/memory_*.json)
    is "collector saved the image with AVML" 1 "$(printf '%s' "$j" | grep -c '"method":"avml"')"
    is "tool and its hash are recorded" 1 "$(printf '%s' "$j" | grep -c "kit/Tools/avml\",\"tool_sha256\":\"$(sha256sum < "$A/kit/Tools/avml" | cut -c1-64)")"
    is "image has the tool's output" picture "$(cat "$A"/o/RAM_*/memory.lime)"
    is "nothing left in memory after the run" "$before" "$(left)"
else
    echo "  [SKIP] full collector: needs root"
fi
[ "$fail" = 0 ] && echo "memory tool: OK"
exit "$fail"
