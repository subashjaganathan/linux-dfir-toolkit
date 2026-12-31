#!/usr/bin/env bash
# The collection report and --recollect, with a copy of the toolkit in which collectors are broken on purpose.
#   sudo bash test/test_collection_report.sh
set -u
[ "$(id -u)" = 0 ] || { echo "Collection report: needs root, skipped"; exit 0; }
SRC="$(cd "$(dirname "$0")/.." && pwd)"; W=$(mktemp -d); fail=0
trap 'rm -rf "$W"' EXIT
is() { if [ "$2" = "$3" ]; then echo "  [PASS] $1"; else echo "  [FAIL] $1: expected '$2', got '$3'"; fail=1; fi; }
st() { awk -F '\t' -v n="$2" '$1 == n { print $2 }' "$1"/COLLECTION_ITEMS_*.tsv; }
mkdir "$W/kit"; cp -r "$SRC"/. "$W/kit/"; rm -rf "$W/kit/.git"; cd "$W/kit" || exit 1

# The order of volatility (NIST SP 800-86 5.2.1.3, RFC 3227 2.1)
order=$(sed -n '/^ALL_COLLECTORS="/,/^"/p' collect.sh | sed -n 's/^\([0-9][0-9]\):.*/\1/p' | head -7 | tr '\n' ' ')
is "what disappears first is taken first" "02 21 00 03 23 27 26 " "$order"
n=$(sed -n '/^ALL_COLLECTORS="/,/^"/p' collect.sh | grep -c '^[0-9][0-9]:')
is "every collector is in the report's list (and memory, traffic, image)" $((n + 3)) "$( (. Tools/collection_report.sh; printf '%s\n' "$CR_CATALOG" | grep -c '|') )"

printf '#!/bin/bash\necho "broken <b>on purpose</b> \\ \\"quoted\\"" >&2\nexit 3\n' > Scripts/04_users.sh
printf '#!/bin/bash\nsleep 60\n' > Scripts/10_containers.sh
bash collect.sh --case 'CASE 1' --investigator 't <i>' --output "$W/one" --collectors 02,00,04,10 --timeout 12 > "$W/log" 2>&1; c=$?
is "a run with broken collectors says so" 2 $c
is "network collected" Collected "$(st "$W/one" 02)"
is "broken collector failed, after a second try" "Failed 2" "$(st "$W/one" 04) $(awk -F '\t' '$1 == "04" { print $6 }' "$W"/one/COLLECTION_ITEMS_*.tsv)"
is "slow collector failed, without a second try" "Failed 1" "$(st "$W/one" 10) $(awk -F '\t' '$1 == "10" { print $6 }' "$W"/one/COLLECTION_ITEMS_*.tsv)"
bash collect.sh --case N --investigator t --output "$W/none" --collectors 02 --no-report > "$W/log" 2>&1
is "memory is skipped, not failed, when its collector was not asked for" "Skipped" "$(st "$W/none" RAM)"
is "what nobody asked for is skipped" "Skipped Skipped Skipped" "$(st "$W/one" 11) $(st "$W/one" RAM) $(st "$W/one" DISK)"
H=$(ls "$W"/one/COLLECTION_REPORT_*.html)
is "the page gives the reason, as text and never as code" "yes no" "$(grep -q 'broken &lt;b&gt;on purpose' "$H" && echo yes || echo no) $(grep -q 'broken <b>\|t <i>' "$H" && echo yes || echo no)"
is "the page tells how to collect it again" yes "$(grep -q -- '--recollect' "$H" && echo yes || echo no)"
if command -v python3 >/dev/null; then
    is "the file for programs is correct JSON" "2 broken" "$(python3 -c '
import json, sys, glob
d = json.load(open(glob.glob(sys.argv[1] + "/Collection_Report_*.json")[0]))
r = [i for i in d["items"] if i["id"] == "04"][0]["reasons"][0]["text"]
print(d["counts"]["Failed"], "broken" if "\"quoted\"" in r and "\\" in r else r)' "$W/one")"
    is "the analysis knows what is missing" yes "$(python3 - "$W/one" <<'P'
import sys; sys.path.insert(0, "Tools")
import hawk_core
notes = " ".join(n for c in hawk_core.load(sys.argv[1]) for n in c["notes"])
print("yes" if "Not collected: Users and logins" in notes else notes)
P
)"
fi
# A program with a borrowed name, and one that is hidden by a mount (only inside this test: unshare gives it its own mounts)
mkdir -p "$W/odd" "$W/empty" "$W/hid"; cp "$(readlink -f "$(command -v bash)")" "$W/odd/crond"
if unshare -m true 2>/dev/null; then       # not allowed inside some containers
    "$W/odd/crond" -c 'for i in $(seq 90); do sleep 1; done' & a=$!; sleep 90 & b=$!
    W="$W" b=$b unshare -m sh -c 'mount --bind "$W/empty" "/proc/$b" && bash Scripts/03_processes.sh --case H --output "$W/hid"' >/dev/null 2>&1
    kill $a $b 2>/dev/null
    is "a borrowed program name is found, once" 1 "$(cat "$W"/hid/*.json | grep -o 'calls itself crond, but the program is [^"]*/odd/crond' | sort -u | wc -l | tr -d ' ')"
    is "a program hidden by a mount is found" yes "$(grep -qs hidden_by_mount "$W"/hid/*.json && echo yes)"
fi

# A computer that did not record its commands: the reader must know it on page one.
rec() { mkdir -p "$W/img/var/log/audit"; rm -f "$W"/img/var/log/audit/*; [ -z "$1" ] || printf '%s\n' "$1" > "$W/img/var/log/audit/audit.log"; (DFIR_ROOT="$W/img"; . Tools/lib_common.sh; . Tools/collection_report.sh; cr_commands | cut -d'|' -f1); }
is "no audit log: said"                          none   "$(rec '')"
is "audit log without program starts: said"      partly "$(rec 'type=USER_AUTH msg=audit(1.1:1): pid=1 msg=type=EXECVE')"
is "audit log with program starts: nothing said" ""     "$(rec 'type=EXECVE msg=audit(1.1:1): argc=1 a0="ls"')"
if command -v python3 >/dev/null; then
    is "the page to look at everything is there, with its data" "yes yes" "$(cmp -s "$W/one/OPEN-RESULT.html" Tools/hawk_view.html && echo yes) $(grep -q '^HAWK_INDEX(' "$W/one/Hawk_View/index.hawk" && echo yes)"
    is "what it holds was read from this collection" "yes yes" "$(python3 - "$W/one" <<'P'
import base64, gzip, json, os, re, sys
d = os.path.join(sys.argv[1], "Hawk_View")
index = json.loads(re.match(r"HAWK_INDEX\((.*)\);\s*$", open(os.path.join(d, "index.hawk"), encoding="utf-8").read(), re.S).group(1))
rows = 0
for t in index["tables"]:
    for n in range(t["parts"]):
        text = open(os.path.join(d, "%s_%d.hawk" % (t["id"], n + 1)), encoding="utf-8").read()
        rows += len(json.loads(gzip.decompress(base64.b64decode(re.match(r'HAWK_PART\("\w+","([^"]*)"\)', text).group(1))).decode()))
print("yes" if index["about"]["case"] == "CASE_1" else index["about"], "yes" if rows and rows == sum(t["rows"] for t in index["tables"]) else rows)
P
)"
    is "the sealed hashes do not count the page" 0 "$(cat "$W"/one/COLLECTION_MANIFEST_* 2>/dev/null | grep -c 'Hawk_View\|OPEN-RESULT')"
fi
bash collect.sh --case V --investigator t --output "$W/plain" --collectors 02 --no-viewer > "$W/log" 2>&1
is "--no-viewer makes no page" "0 no" "$? $([ -e "$W/plain/OPEN-RESULT.html" ] || [ -e "$W/plain/Hawk_View" ] && echo yes || echo no)"
before=$(cd "$W/one" && find . -type f -exec sha256sum {} + | sort | sha256sum)

cp "$SRC/Scripts/04_users.sh" "$SRC/Scripts/10_containers.sh" Scripts/
bash collect.sh --recollect "$W/one" --output "$W/two" > "$W/log" 2>&1; is "collect again works" 0 $?
is "the missing ones are there now" "Collected yes" "$(st "$W/two" 04) $(case "$(st "$W/two" 10)" in Collected|NotHere) echo yes ;; *) echo no ;; esac)"
is "what was fine is not collected again" "first collection 0" "$(awk -F '\t' '$1 == "02" { print $7 }' "$W"/two/COLLECTION_ITEMS_*.tsv) $(ls "$W"/two/network_* 2>/dev/null | wc -l | tr -d ' ')"
is "the case number is kept" "$(awk -F '\t' '$1 == "#case" { print $2 }' "$W"/one/COLLECTION_ITEMS_*.tsv)" "$(awk -F '\t' '$1 == "#case" { print $2 }' "$W"/two/COLLECTION_ITEMS_*.tsv)"
is "the first evidence is unchanged" "$before" "$(cd "$W/one" && find . -type f -exec sha256sum {} + | sort | sha256sum)"
bash collect.sh --recollect "$W/two" > "$W/log" 2>&1; is "nothing missing: nothing to do" "0 1" "$? $(grep -c 'Nothing is missing' "$W/log")"
bash collect.sh --recollect "$W/one" --output "$W/one" > "$W/log" 2>&1; is "the sealed folder is refused" 1 $?
bash collect.sh --recollect "$W/kit" > "$W/log" 2>&1; is "a folder without a report is refused" 1 $?
mkdir "$W/far"; sed "s/^#host	.*/#host	other-pc/" "$W"/one/COLLECTION_ITEMS_*.tsv > "$W/far/COLLECTION_ITEMS_x.tsv"
bash collect.sh --recollect "$W/far" > "$W/log" 2>&1; is "the collection of another computer is refused" 1 $?

# Interrupted in the middle
bash collect.sh --case CUT --investigator t --output "$W/cut" --collectors 02,03,17,11 > "$W/log" 2>&1 & p=$!
for _ in $(seq 60); do [ "$(st "$W/cut" 02 2>/dev/null)" = Collected ] && break; sleep 0.5; done
pkill -KILL -P "$p"; kill -KILL "$p" 2>/dev/null; wait "$p" 2>/dev/null
is "an interrupted run says how far it came" "Collected yes" "$(st "$W/cut" 02) $( (. Tools/collection_report.sh; cr_gaps "$W"/cut/COLLECTION_ITEMS_*.tsv 0) | grep -qx 11 && echo yes || echo no)"

# Without root
if [ "$(id -u)" = 0 ] && id nobody >/dev/null 2>&1 && command -v setpriv >/dev/null; then
    chmod 755 "$W"; chmod -R a+rX "$W/kit"; mkdir "$W/low"; chmod 777 "$W/low"
    setpriv --reuid=nobody --clear-groups bash collect.sh --case LOW --investigator t --output "$W/low/o" --collectors 02,04 > "$W/log" 2>&1
    is "without root: only partly, and it says so" "Partly 1" "$(st "$W/low/o" 04) $(grep -c 'ran without root rights' "$W"/low/o/COLLECTION_REPORT_*.html)"
fi
[ "$fail" = 0 ] && echo "Collection report: ALL PASS"; exit "$fail"
