#!/usr/bin/env bash
# =============================================================================
# 14_auditd.sh - Linux Audit Framework Collector
# Linux DFIR Toolkit
#
# Collects the highest-fidelity on-host record when auditd is enabled:
#   - audit daemon status + loaded rules (auditctl -s / -l)
#   - execve events (process execution with full command line)
#   - user/group/account modification events
#   - login / session events
#   - failed file-access and permission events
#   - aureport summaries (auth, exec, failed, account changes)
#   - raw tail of /var/log/audit/audit.log (+ rotated files)
#
# Detects: auditd not installed / not running (visibility gap or anti-forensics),
#          empty/cleared audit log, no audit rules loaded, suspicious execve
#          (interpreters/tmp), audit config tampering
#
# MITRE: T1685 (Impair Defenses), T1070 (Indicator Removal), T1059, T1078
# =============================================================================

set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TOOLKIT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
. "${TOOLKIT_ROOT}/Tools/lib_common.sh"
. "${TOOLKIT_ROOT}/Tools/lib_detect.sh"

_ARG_CASE=""; _ARG_INV=""; _ARG_OUTPUT=""
while [ $# -gt 0 ]; do
    case "$1" in
        --case)           _ARG_CASE="$2";       shift 2 ;;
        --case=*)         _ARG_CASE="${1#*=}";  shift   ;;
        --investigator)   _ARG_INV="$2";        shift 2 ;;
        --investigator=*) _ARG_INV="${1#*=}";   shift   ;;
        --output)         _ARG_OUTPUT="$2";     shift 2 ;;
        --output=*)       _ARG_OUTPUT="${1#*=}"; shift  ;;
        --debug)          export DFIR_DEBUG=1;  shift   ;;
        *) shift ;;
    esac
done

export DFIR_SCRIPT_DIR="$TOOLKIT_ROOT"
DFIR_CASE=$(resolve_case_number "$_ARG_CASE")
DFIR_INV=$(resolve_investigator "$_ARG_INV")
DFIR_OUTPUT=$(resolve_output_dir "$_ARG_OUTPUT")
export DFIR_CASE DFIR_INV DFIR_OUTPUT

detect_distro; check_privilege
init_output_dir "$DFIR_OUTPUT" || exit 1
init_collector "auditd"

CAT="auditd"
_seq=0
_id() { _seq=$((_seq+1)); printf 'AUD-%03d' "$_seq"; }
_run() { eval "$*" 2>/dev/null || true; }

_AUDIT_LOG="/var/log/audit/audit.log"

# -- SECTION 1: AUDITD PRESENCE / STATUS --------------------------------------
log_info "Checking audit framework availability..."

_has_auditd="no"
_has_ausearch="no"
cmd_available auditctl && _has_auditd="yes"
cmd_available ausearch && _has_ausearch="yes"

if [ "$_has_auditd" = "no" ] && [ ! -f "$_AUDIT_LOG" ]; then
    # auditd is not installed by default on Debian/Ubuntu/Kali, so its absence
    # is a visibility-gap NOTE, not attacker activity -- recorded, not scored.
    add_finding "$(_id)" "$CAT" "auditd_absent" \
        "The audit system (auditd) is not installed, so this computer did not record which commands were run. This is the default of many systems." \
        "false" "low" \
        '{"auditctl":false,"audit_log_present":false}' \
        "T1685"
    log_warn "auditd not present -- recording visibility gap and exiting collector"
    _output_file=$(emit_json) || { log_error "emit_json failed"; exit 1; }
    printf '%s\n' "$_output_file"
    exit 0
fi

# Daemon running?
_auditd_running="unknown"
if [ "$IS_SYSTEMD" = "1" ]; then
    systemctl is-active auditd >/dev/null 2>&1 && _auditd_running="yes" || _auditd_running="no"
elif cmd_available pgrep; then
    pgrep -x auditd >/dev/null 2>&1 && _auditd_running="yes" || _auditd_running="no"
fi

_audit_status=""
[ "$_has_auditd" = "yes" ] && [ "$IS_ROOT" = "1" ] && _audit_status=$(_run 'auditctl -s')

# The service can run while the kernel records nothing: "auditctl -e 0" leaves no other trace.
if [ "$_auditd_running" = "yes" ] && printf '%s\n' "$_audit_status" | grep -qE '^enabled 0|enabled=0'; then
    add_finding "$(_id)" "$CAT" "audit_switched_off" \
        "The audit service runs, but recording is switched off in the kernel" "true" "high" \
        "$(json_obj status "$_audit_status" note "Somebody may have switched it off to hide commands. Commands from that time on are not in the audit log.")" \
        "T1685.004"
fi

add_finding "$(_id)" "$CAT" "auditd_status" \
    "auditd present=${_has_auditd}, running=${_auditd_running}" \
    "$([ "$_auditd_running" = "no" ] && echo true || echo false)" \
    "$([ "$_auditd_running" = "no" ] && echo "medium" || echo "info")" \
    "$(printf '{"present":"%s","running":"%s","ausearch":"%s","status":"%s"}' \
        "$_has_auditd" "$_auditd_running" "$_has_ausearch" "$(json_escape "$_audit_status")")" \
    "T1685"

# -- SECTION 2: LOADED AUDIT RULES --------------------------------------------
if [ "$_has_auditd" = "yes" ] && [ "$IS_ROOT" = "1" ]; then
    log_info "Collecting loaded audit rules..."
    _rules=$(_run 'auditctl -l')
    _rule_count=$(printf '%s' "$_rules" | grep -c . 2>/dev/null || true); _rule_count=${_rule_count:-0}
    # "No rules" string means auditing is effectively off
    _no_rules="false"
    printf '%s' "$_rules" | grep -qi 'No rules' && _no_rules="true"
    [ -z "$_rules" ] && _no_rules="true"

    add_finding "$(_id)" "$CAT" "audit_rules" \
        "Loaded audit rules: ${_rule_count}$([ "$_no_rules" = "true" ] && echo " (NO RULES -- auditing effectively disabled)")" \
        "$_no_rules" \
        "$([ "$_no_rules" = "true" ] && echo "high" || echo "info")" \
        "$(printf '{"rule_count":%s,"no_rules":%s,"rules":"%s"}' \
            "${_rule_count:-0}" "$_no_rules" "$(json_escape "$_rules")")" \
        "T1685"
fi

# Audit configuration files (tamper review)
_audit_conf=""
[ -r /etc/audit/auditd.conf ] && _audit_conf=$(cat /etc/audit/auditd.conf 2>/dev/null)
_rules_files=""
[ -d /etc/audit/rules.d ] && _rules_files=$(_run 'cat /etc/audit/rules.d/*.rules')
[ -r /etc/audit/audit.rules ] && _rules_files="${_rules_files}
$(cat /etc/audit/audit.rules 2>/dev/null)"

if [ -n "$_audit_conf" ] || [ -n "$_rules_files" ]; then
    add_finding "$(_id)" "$CAT" "audit_config" \
        "Audit configuration and persistent rules captured" "false" "info" \
        "$(printf '{"auditd_conf":"%s","persistent_rules":"%s"}' \
            "$(json_escape "$_audit_conf")" "$(json_escape "$_rules_files")")" \
        "T1685"
fi

# -- SECTION 3: AUDIT LOG PRESENCE / INTEGRITY --------------------------------
if [ -f "$_AUDIT_LOG" ]; then
    if [ -r "$_AUDIT_LOG" ]; then
        _alog_size=$(stat_size "$_AUDIT_LOG")
        _alog_lines=$(wc -l < "$_AUDIT_LOG" 2>/dev/null | tr -d ' ')
        # Empty/near-empty audit log is suspicious (cleared)
        _alog_susp="false"
        [ "${_alog_size:-0}" -le 64 ] 2>/dev/null && _alog_susp="true"
        add_finding "$(_id)" "$CAT" "audit_log_meta" \
            "audit.log: ${_alog_lines} lines, ${_alog_size} bytes$([ "$_alog_susp" = "true" ] && echo " -- EMPTY/CLEARED")" \
            "$_alog_susp" \
            "$([ "$_alog_susp" = "true" ] && echo "high" || echo "info")" \
            "$(printf '{"path":"%s","size_bytes":%s,"lines":%s}' \
                "$_AUDIT_LOG" "${_alog_size:-0}" "${_alog_lines:-0}")" \
            "T1070"
    else
        log_skip "audit.log present but unreadable (need root)"
    fi
fi

# -- SECTION 4: AUSEARCH EVENT EXTRACTION (root) ------------------------------
if [ "$_has_ausearch" = "yes" ] && [ "$IS_ROOT" = "1" ]; then
    log_info "Extracting audit events via ausearch..."
    # --input-logs: without it ausearch and aureport read standard input instead of the logs.
    # Reading a machine runs commands too, so execution is read up to the start of the collection.
    _end=""
    if [ -n "${DFIR_STARTED:-}" ]; then
        _end=$(LC_ALL=C date -d "@${DFIR_STARTED}" '+--end %m/%d/%y %H:%M:%S' 2>/dev/null) || _end=""
    fi

    # Process execution (the single most valuable audit record)
    _execve=$(_run "LC_ALL=C ausearch --input-logs -m execve -i ${_end}" | tail -1000)
    if [ -n "$_execve" ]; then
        add_finding "$(_id)" "$CAT" "execve_events" \
            "Process execution (execve) events captured from audit log" "false" "info" \
            "$(printf '{"events":"%s"}' "$(json_escape "$_execve")")" \
            "T1059"
        # Flag execve from tmp / interpreters spawning shells
        # Only the command line itself counts. A search for "/dev/tcp" is not a use of it.
        _susp_exec=$(_run "LC_ALL=C ausearch --input-logs -m execve -i ${_end}" | grep -a '^type=PROCTITLE' | sed 's/.* proctitle=//' | \
            grep -iE '^(/tmp/|/dev/shm/|/var/tmp/)|^((/usr)?/bin/)?(ba|da|z|k)?sh +-i( |$)|^([^ ]*/)?(nc|ncat|netcat) .*-(e|c) |^([^ ]*/)?(ba|da|z|k)?sh .*-c .*(>|<)& */dev/(tcp|udp)/|^([^ ]*/)?(python[0-9.]*|perl|ruby|php) .*-(c|e|r) .*(socket|pty\.spawn)' | \
            sort | uniq -c | sort -rn | head -30)
        if [ -n "$_susp_exec" ]; then
            add_finding "$(_id)" "$CAT" "suspicious_execve" \
                "Suspicious execve events (tmp execution / interpreter shells) in audit log" \
                "true" "high" \
                "$(printf '{"events":"%s"}' "$(json_escape "$_susp_exec")")" \
                "T1059,T1204"
        fi
    fi

    # User / group / account modifications
    _acct=$(_run 'ausearch --input-logs -m ADD_USER,ADD_GROUP,USER_MGMT,ROLE_ASSIGN,USER_CHAUTHTOK,DEL_USER,DEL_GROUP -i' | tail -200)
    if [ -n "$_acct" ]; then
        add_finding "$(_id)" "$CAT" "account_events" \
            "Account/group modification events captured" "true" "medium" \
            "$(printf '{"events":"%s"}' "$(json_escape "$_acct")")" \
            "T1136,T1098"
    fi

    # Authentication / login events
    _logins=$(_run 'ausearch --input-logs -m USER_LOGIN,USER_AUTH,CRED_ACQ,USER_START -i' | tail -200)
    if [ -n "$_logins" ]; then
        add_finding "$(_id)" "$CAT" "login_events" \
            "Authentication / login events captured from audit log" "false" "info" \
            "$(printf '{"events":"%s"}' "$(json_escape "$_logins")")" \
            "T1078"
    fi

    # Failed / denied access events
    _denied=$(_run 'ausearch --input-logs -m AVC,USER_AVC --success no -i' | tail -100)
    [ -z "$_denied" ] && _denied=$(_run 'ausearch --input-logs --success no -i' | tail -100)
    if [ -n "$_denied" ]; then
        add_finding "$(_id)" "$CAT" "denied_events" \
            "Failed / denied access events captured" "false" "low" \
            "$(printf '{"events":"%s"}' "$(json_escape "$_denied")")" \
            "T1078"
    fi
fi

# -- SECTION 5: AUREPORT SUMMARIES (root) -------------------------------------
if cmd_available aureport && [ "$IS_ROOT" = "1" ]; then
    log_info "Generating aureport summaries..."
    _rep_auth=$(_run 'aureport --input-logs -au -i --summary')
    _rep_exec=$(_run 'aureport --input-logs -x -i --summary')
    _rep_fail=$(_run 'aureport --input-logs --failed --summary')
    _rep_acct=$(_run 'aureport --input-logs -m -i')

    add_finding "$(_id)" "$CAT" "aureport_summary" \
        "aureport summaries (auth, executables, failures, account mods) captured" \
        "false" "info" \
        "$(printf '{"auth":"%s","executables":"%s","failed":"%s","account_mods":"%s"}' \
            "$(json_escape "$_rep_auth")" "$(json_escape "$_rep_exec")" \
            "$(json_escape "$_rep_fail")" "$(json_escape "$_rep_acct")")" \
        "T1059,T1078"
fi

# -- SECTION 6: RAW AUDIT LOG TAIL (preserved excerpt) ------------------------
if [ -r "$_AUDIT_LOG" ]; then
    log_info "Capturing raw audit.log tail..."
    _raw_tail=$(tail -2000 "$_AUDIT_LOG" 2>/dev/null)
    add_finding "$(_id)" "$CAT" "audit_log_raw" \
        "Raw audit.log tail (last 2000 lines) captured" "false" "info" \
        "$(printf '{"source":"%s","raw_tail":"%s"}' \
            "$_AUDIT_LOG" "$(json_escape "$_raw_tail")")" \
        "T1070"
fi

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
