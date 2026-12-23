#!/usr/bin/env bash
# =============================================================================
# selftest_output.sh - Evidence Output Regression Test
# Linux DFIR Toolkit
#
# Proves that whatever a host contains, the evidence written is valid JSON.
# Covers the escaping backends, zero counts, malformed data blocks and the
# classify_entropy globals that collectors read back.
#
# Usage:  bash Tools/selftest_output.sh      (exit 0 = all pass)
# =============================================================================
set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TOOLKIT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
. "${TOOLKIT_ROOT}/Tools/lib_common.sh"
. "${TOOLKIT_ROOT}/Tools/lib_detect.sh"

_SB="$(mktemp -d)" || exit 2
trap 'rm -rf "$_SB"' EXIT
_pass=0; _fail=0
ok() {  # ok NAME RC
    if [ "$2" -eq 0 ]; then _pass=$((_pass+1)); printf '  [PASS] %s\n' "$1"
    else _fail=$((_fail+1)); printf '  [FAIL] %s\n' "$1"; fi
}

_nasty=$'quote " back\\slash \\n literal\ttab\r\nnew line \001\033[31mred\033[0m \177 caf\xc3\xa9 end'

_emit() {  # run one collector with nasty input; prints the evidence path
    DFIR_OUTPUT="$_SB"; DFIR_CASE="SELFTEST"; DFIR_INV='An "Investigator"'
    init_collector "$1"
    add_finding "T-1" "test" "escape" "$_nasty" "false" "info" \
        "$(printf '{"v":"%s","list":%s}' "$(json_escape "$_nasty")" \
            "$(lines_to_json_array $'a\\b\nc"d\ttab')")" "T1082"
    add_finding "T-2" "test" "malformed" "unescaped data block" "false" "info" \
        "$(printf '{"count":%s}' $'0\n0')" "T1082"
    emit_json 2>/dev/null
}

printf '\n[evidence JSON, default escaping backend]\n'
_f=$(_emit st_default); json_file_valid "$_f"; _rc=$?
if [ "$_rc" -eq 2 ]; then printf '  [SKIP] no JSON parser on this host\n'
else
    ok "valid JSON from hostile input" "$_rc"
    grep -q '"malformed_source":true' "$_f"; ok "malformed block kept as raw text" $?

    printf '\n[perl and awk fallbacks (host without python)]\n'
    _real_python=$(python_cmd); _keep_python_cmd=$(declare -f python_cmd)
    _keep_avail=$(declare -f cmd_available)
    if cmd_available perl; then
        python_cmd() { :; }
        _e=$(json_escape "$_nasty"); eval "$_keep_python_cmd"
        printf '{"v":"%s"}' "$_e" > "$_SB/perl.json"; json_file_valid "$_SB/perl.json"; ok "perl escaping" $?
    fi
    python_cmd() { :; }; cmd_available() { [ "$1" != perl ] && command -v "$1" >/dev/null 2>&1; }
    _e=$(json_escape "$_nasty"); eval "$_keep_python_cmd"; eval "$_keep_avail"
    printf '{"v":"%s"}' "$_e" > "$_SB/awk.json"; json_file_valid "$_SB/awk.json"; ok "awk escaping" $?
    printf '{"v":0\n0}' > "$_SB/bad.json"; json_file_valid "$_SB/bad.json"; [ $? -eq 1 ]; ok "validator rejects broken JSON" $?
fi

printf '\n[entropy results reach the caller]\n'
head -c 6000 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$_SB/a.sh"
unset ENTROPY_LAST_VALUE ENTROPY_LAST_LABEL
classify_entropy "$_SB/a.sh" script >/dev/null
[ -n "${ENTROPY_LAST_VALUE:-}" ] && [ -n "${ENTROPY_LAST_LABEL:-}" ]; ok "classify_entropy sets globals" $?

printf '\n[source patterns that caused silent evidence loss]\n'
! grep -rnE '=\$\(classify_entropy' "$TOOLKIT_ROOT/Scripts" "$TOOLKIT_ROOT/Tools/lib_detect.sh"; ok "classify_entropy never runs in a subshell" $?
! grep -rnE 'grep -[a-zA-Z]*c.*\|\| *echo 0\)' "$TOOLKIT_ROOT/Scripts"; ok "no 'grep -c || echo 0' (prints 0 twice)" $?

printf '\n== RESULT: %d passed, %d failed ==\n' "$_pass" "$_fail"
[ "$_fail" -eq 0 ]
