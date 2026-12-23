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
echo "hawk: OK"
