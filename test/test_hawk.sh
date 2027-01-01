#!/usr/bin/env bash
# The summary, question, comparison, masking and MCP parts, on two tiny collections.
set -eu
cd "$(dirname "$0")/.."
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
unset ANTHROPIC_API_KEY || true
mk() {  # DIR DESCRIPTION
    mkdir -p "$1"
    cat > "$1/persistence_T.json" <<JSON
{"collector":"persistence","tool_version":"1.1.0","collector_start":"2026-12-01T10:00:00Z",
 "chain_of_custody":{"hostname":"ACME-SRV01","case_number":"T"},"summary":{},
 "findings":[{"id":"PERS-001","category":"persistence","subcategory":"cron","timestamp":"","is_suspicious":true,
 "severity":"high","description":"$2","data":{"path":"/home/alice.kumar/.x.sh","peer":"10.20.30.40","password":"Hunter2-Pass"},
 "mitre_techniques":["T1053.003"]}]}
JSON
}
mk "$T/old" "Cron job of alice.kumar runs a script"; mk "$T/new" "A second cron job appeared"
ok()  { grep -qF -- "$1" "$T/out" || { echo "MISSING: $1"; cat "$T/out"; exit 1; }; }
not() { if grep -qF -- "$1" "$T/out"; then echo "UNEXPECTED: $1"; exit 1; fi; }

bash hawk.sh summary "$T/old" > "$T/out";                              ok "What to do next"; ok "PR."
bash hawk.sh ask "What starts after a restart?" "$T/old" > "$T/out";   ok "PERS-001"
bash hawk.sh compare "$T/old" "$T/new" > "$T/out";                     ok "A second cron job appeared"
bash hawk.sh summary "$T/old" --ai-preview > "$T/out" 2>/dev/null;     ok "USER-"
for s in alice.kumar ACME-SRV01 10.20.30.40 Hunter2-Pass; do not "$s"; done
bash hawk.sh summary "$T/old" --ai > "$T/out" 2>"$T/err";              ok "What to do next"
grep -q "ANTHROPIC_API_KEY is not set" "$T/err"
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}' \
    '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"case_summary","arguments":{"path":"../../etc"}}}' \
    '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"case_summary","arguments":{"path":"old"}}}' \
    | bash hawk.sh mcp --root "$T" > "$T/out";                         ok "outside the folder"; ok "next_steps"
not "ACME-SRV01"

# One case from two machines and a firewall log: read, approve, result.
C="$T/case"; mkdir -p "$C"; cp -r "$T/old" "$C/srv"
printf 'Dec  1 09:00:00 fw01 ALLOW TCP 10.20.30.40:44120 -> 203.0.113.50:443 bytes=2147483000\n' > "$C/firewall.log"
before=$(cd "$C" && find . -type f -exec sha256sum {} + | sort)
bash hawk.sh case "$C" --no-rules > "$T/out" 2>/dev/null;             ok "2 GB went from 10.20.30.40"; ok "FLOW-"
bash hawk.sh result "$C" > "$T/out";                                  ok "Nothing has been approved yet"; not "PERS-001  "
if bash hawk.sh review "$C" --approve PERS-001 > "$T/out" 2>&1; then echo "UNEXPECTED: approved without a name"; exit 1; fi
bash hawk.sh review "$C" --approve PERS-001 --by "Test Analyst" > "$T/out"
bash hawk.sh result "$C" > "$T/out";                                  ok "Test Analyst"; ok "PERS-001"
bash hawk.sh result "$C" -o "$T/r.docx" > /dev/null;                  test -s "$T/r.docx"
# Searching, marks, an indicator list, and both reach what they should
bash hawk.sh search "$C" 203.0.113.50 > "$T/out" 2>/dev/null;         ok "ALLOW TCP"; ok "record(s)"
r=$(grep -m1 -o '^R[0-9]*' "$T/out")
bash hawk.sh search "$C" --around "$r" --minutes 5 --fold > "$T/out"; ok "ALLOW TCP"
bash hawk.sh mark "$C" "$r" --as report --note "the way out" --by "Test Analyst" > "$T/out"; ok "Goes into the report"
bash hawk.sh result "$C" > "$T/out";                                  ok "RECORDS MARKED BY THE ANALYST"; ok "the way out"
# Two reports, a version without names, and an approval that ends when a text changes
bash hawk.sh report "$C" --title "Case 7" --approve --by "Test Analyst" > "$T/out"; ok "approved by Test Analyst"
bash hawk.sh report "$C" -o "$T/rep" > "$T/out";                      ok "9 files"; test -s "$T/rep/Final-Report.docx"
cp "$T/rep/Final-Report.html" "$T/out";                               ok "Approved by Test Analyst on"; ok "Case 7"; ok "firewall.log"
cp "$T/rep/Team-Report-Names-Hidden.html" "$T/out";                   not "Test Analyst"; not "Case 7"; not "10.20.30.40"
bash hawk.sh report "$C" --lessons "Test the restore" --by "Test Analyst" -o "$T/rep" > /dev/null
cp "$T/rep/Final-Report.html" "$T/out";                               ok "changed after the last approval"
if bash hawk.sh report "$C" -o "$C/srv" > "$T/out" 2>&1; then echo "UNEXPECTED: a report inside the evidence"; exit 1; fi
printf '203.0.113[.]50\n198.51.100.9\n' > "$T/list.txt"
bash hawk.sh indicators "$C" --add "$T/list.txt" > "$T/out" 2>/dev/null; ok "Found: 1"; ok "Not found: 1"
if bash hawk.sh search "$C" --match '(a+)+$' > "$T/out" 2>&1; then echo "UNEXPECTED: a pattern that never ends"; exit 1; fi
after=$(cd "$C" && find . -type f -not -path './Hawk_*' -exec sha256sum {} + | sort)
[ "$before" = "$after" ] || { echo "The evidence was changed"; exit 1; }
echo "hawk: OK"
