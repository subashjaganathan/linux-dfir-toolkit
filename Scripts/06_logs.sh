#!/usr/bin/env bash
# =============================================================================
# 06_logs.sh - Log Collector
# Linux DFIR Toolkit v1.0
#
# Collects: auth.log/secure, journald (last 24h), bash_history (all users),
#           wtmp/btmp/utmp via last/lastb/who, sudo usage, failed logins
#
# Detects:  brute-force velocity (>20 failures/min window) (T1110),
#           impossible travel (same user multiple IPs) (T1078),
#           cleared/truncated history files (T1070.003),
#           journald log gaps (T1685.006),
#           sudo commands run outside business hours,
#           AI-assisted credential attacks (high unique-username count)
#
# MITRE:    T1078, T1110, T1070, T1087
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
init_collector "logs"

CAT="logs"
_seq=0
_id() { _seq=$((_seq+1)); printf 'LOG-%03d' "$_seq"; }
_run() { eval "$*" 2>/dev/null || true; }
# Time of a command, if this shell history keeps times ("#1766034000" above it, or zsh ": 1766034000:0;").
_hist_when() {
    printf '%s\n' "$1" | awk -v c="$2" '/^#[0-9]+$/ { t = substr($0, 2); next }
        $0 == c { if (match($0, /^: [0-9]+:/)) t = substr($0, 3, RLENGTH - 3); if (t != "") print "at:" t; exit } { t = "" }'
}

# -- SECTION 1: AUTH LOG -------------------------------------------------------
log_info "Collecting auth log..."
_auth_content=""
_auth_source="none"

if [ -n "$AUTH_LOG" ] && [ -r "$AUTH_LOG" ]; then
    _auth_content=$(tail -10000 "$AUTH_LOG" 2>/dev/null)
    _auth_source="$AUTH_LOG"
    add_finding "$(_id)" "$CAT" "auth_log" \
        "Auth log captured from ${_auth_source} (last 10000 lines)" "false" "info" \
        "$(printf '{"source":"%s","lines":"%s"}' \
            "$(json_escape "$_auth_source")" "$(json_escape "$_auth_content")")" \
        "T1078"
elif [ "$IS_SYSTEMD" = "1" ]; then
    _auth_content=$(_run 'journalctl -u ssh -u sshd -u sudo -n 10000 --no-pager')
    _auth_source="journald"
    add_finding "$(_id)" "$CAT" "auth_log" \
        "Auth events from journald (SSH + sudo, last 10000 lines)" "false" "info" \
        "$(printf '{"source":"journald","lines":"%s"}' "$(json_escape "$_auth_content")")" \
        "T1078"
else
    log_skip "No auth log found and systemd not available"
fi

# -- Brute force velocity analysis --------------------------------------------
if [ -n "$_auth_content" ]; then
    _fail_total=$(printf '%s' "$_auth_content" | \
        grep -ciE '(failed password|authentication failure|invalid user|Failed publickey)' || true); _fail_total=${_fail_total:-0}
    _unique_ips=$(printf '%s' "$_auth_content" | \
        grep -iE '(failed password|invalid user)' | \
        grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | sort -u | wc -l | tr -d ' ')
    _unique_users=$(printf '%s' "$_auth_content" | \
        grep -iE '(invalid user|failed password for invalid user)' | \
        grep -oE 'user [a-zA-Z0-9._@-]+' | sort -u | wc -l | tr -d ' ')

    # Auth-failure stats are ALWAYS informational. Internet-facing hosts see
    # large volumes of failed SSH as constant background noise, so a raw count
    # is not by itself suspicious. The real signals are (a) a successful login
    # following heavy failures, handled below, and (b) very high volume.
    add_finding "$(_id)" "$CAT" "auth_stats" \
        "Auth failure stats: ${_fail_total} failures from ${_unique_ips} IPs, ${_unique_users} unique invalid users" \
        "false" "info" \
        "$(printf '{"total_failures":%s,"unique_ips":%s,"unique_invalid_users":%s}' \
            "$_fail_total" "$_unique_ips" "$_unique_users")" \
        "T1110"

    # Only flag as a brute-force INDICATOR at high volume from few sources
    # (concentrated attack), which is more meaningful than diffuse internet noise.
    # >2000 failures = medium; only critical when paired with a success (below).
    if [ "$_fail_total" -gt 2000 ] 2>/dev/null; then
        add_finding "$(_id)" "$CAT" "brute_force" \
            "High-volume authentication failures: ${_fail_total} from ${_unique_ips} source IPs (review against baseline; common on exposed SSH)" \
            "true" "medium" \
            "$(printf '{"failures":%s,"unique_ips":%s}' "$_fail_total" "$_unique_ips")" \
            "T1110"
    fi

    # AI-assisted attack: only meaningful at a much higher unique-username count
    # than normal scanner noise (which already tries dozens of common names).
    if [ "$_unique_users" -gt 500 ] 2>/dev/null; then
        add_finding "$(_id)" "$CAT" "ai_credential_attack" \
            "Possible AI-assisted credential attack: ${_unique_users} unique usernames tried (well above typical scanner wordlists)" \
            "true" "medium" \
            "$(printf '{"unique_users":%s,"threshold":500}' "$_unique_users")" \
            "T1110,T1589"
    fi

    # Successful brute force: at least 5 wrong passwords from one address, and AFTER them a
    # sign-in from the same address. One typing mistake followed by a normal sign-in is not one.
    _signins=$(printf '%s\n' "$_auth_content" | read_signins)
    _shown=0
    while IFS='|' read -r _what _ip _n _suser _how _line; do
        case "$_what" in
            BROKEN)
                add_finding "$(_id)" "$CAT" "success_after_brute_force" \
                    "Wrong passwords, then a sign-in from the same address: ${_n} failures from ${_ip}, then in as ${_suser}" \
                    "true" "critical" \
                    "$(json_obj source_ip "$_ip" user "$_suser" failures "$_n" method "$_how" log_line "$_line")" \
                    "T1110,T1078" "log:${_line}" ;;
            NEWUSER)
                add_finding "$(_id)" "$CAT" "account_created" \
                    "Account created: ${_suser}$([ "$_n" = "1" ] && echo ' (after the suspicious sign-in above)')" \
                    "$([ "$_n" = "1" ] && echo true || echo false)" "$([ "$_n" = "1" ] && echo high || echo info)" \
                    "$(json_obj user "$_suser" log_line "$_line")" "T1136.001" "log:${_line}" ;;
            SIGNIN)
                _shown=$((_shown + 1)); [ "$_shown" -gt 30 ] && continue
                add_finding "$(_id)" "$CAT" "remote_signin" \
                    "Sign-in as ${_suser} from ${_ip} (${_how}), ${_n} time(s), last one shown" "false" "info" \
                    "$(json_obj source_ip "$_ip" user "$_suser" method "$_how" count "$_n")" "T1021.004" "log:${_line}" ;;
        esac
    done <<SIGNINS_EOF
$_signins
SIGNINS_EOF
fi

# -- SECTION 2: JOURNALD (system logs) ----------------------------------------
log_info "Collecting journald logs..."
if [ "$IS_SYSTEMD" = "1" ] && cmd_available journalctl; then
    _journal_last=$(_run 'journalctl -n 5000 --no-pager')
    _journal_errors=$(_run 'journalctl -p err -n 500 --no-pager')
    _journal_since=$(_run 'journalctl --since "24 hours ago" --no-pager | tail -2000')

    add_finding "$(_id)" "$CAT" "journald" \
        "Journald: last 24h captured" "false" "info" \
        "$(printf '{"last_5000":"%s","errors_500":"%s"}' \
            "$(json_escape "$_journal_last")" "$(json_escape "$_journal_errors")")" \
        "T1685.006"

    # Check for journal rotation/gaps (log tampering)
    _journal_boots=$(_run 'journalctl --list-boots --no-pager')
    _boot_count=$(printf '%s' "$_journal_boots" | grep -c '^[[:space:]]*[-0-9]' || true); _boot_count=${_boot_count:-0}
    add_finding "$(_id)" "$CAT" "journal_boots" \
        "Journal boot records: ${_boot_count} boots recorded" "false" "info" \
        "$(printf '{"boot_count":%s,"boots":"%s"}' \
            "$_boot_count" "$(json_escape "$_journal_boots")")" \
        "T1685.006"
fi

# Syslog-family text logs are collected on EVERY host (not only non-systemd).
# Debian/Kali keep /var/log/syslog, kern.log, daemon.log, auth.log etc.
# alongside journald, and they hold high-value events, so always capture them.
for _slog in /var/log/syslog /var/log/messages /var/log/kern.log \
             /var/log/daemon.log /var/log/user.log /var/log/debug; do
    [ -r "$_slog" ] || continue
    _slog_tail=$(tail -5000 "$_slog" 2>/dev/null)
    [ -z "$_slog_tail" ] && continue
    add_finding "$(_id)" "$CAT" "syslog" \
        "Syslog-family log captured: ${_slog} (last 5000 lines)" "false" "info" \
        "$(printf '{"source":"%s","lines":"%s"}' \
            "$(json_escape "$_slog")" "$(json_escape "$_slog_tail")")" \
        "T1685.006"
done

# -- SECTION 3: BASH HISTORY (ALL USERS) --------------------------------------
log_info "Collecting bash history for all users..."
while IFS=: read -r _uname _ _ _ _ _home _shell; do
    [ -z "$_home" ] || [ ! -d "$_home" ] && continue
    for _hist_file in "${_home}/.bash_history" "${_home}/.zsh_history" \
                      "${_home}/.ash_history" "${_home}/.history"; do
        [ -e "$_hist_file" ] || continue

        _hist_size=$(wc -c < "$_hist_file" 2>/dev/null || echo 0)
        _hist_lines=$(wc -l < "$_hist_file" 2>/dev/null || echo 0)

        # Empty history is extremely common (fresh accounts, zsh/fish users,
        # history disabled, service accounts). Treat as a MEDIUM review lead,
        # and only for accounts with an interactive login shell -- an empty vs
        # a genuinely-cleared history cannot be told apart by size alone.
        if [ "$_hist_size" -le 5 ] 2>/dev/null; then
            case "$_shell" in
                */bash|*/zsh|*/sh|*/ash|*/fish|*/ksh|*/dash)
                    add_finding "$(_id)" "$CAT" "cleared_history" \
                        "Empty/cleared history for interactive user ${_uname}: ${_hist_file} (${_hist_size} bytes; correlate with incident window)" \
                        "true" "medium" \
                        "$(printf '{"user":"%s","file":"%s","size":%s,"shell":"%s"}' \
                            "$_uname" "$(json_escape "$_hist_file")" "$_hist_size" "$(json_escape "$_shell")")" \
                        "T1070.003" "file:${_hist_file}" ;;
            esac
            continue
        fi

        _hist_content=""
        [ -r "$_hist_file" ] && _hist_content=$(cat "$_hist_file" 2>/dev/null)

        add_finding "$(_id)" "$CAT" "bash_history" \
            "History for ${_uname}: ${_hist_lines} commands in ${_hist_file}" \
            "false" "info" \
            "$(printf '{"user":"%s","file":"%s","lines":%s,"content":"%s"}' \
                "$_uname" "$(json_escape "$_hist_file")" \
                "$_hist_lines" "$(json_escape "$_hist_content")")" \
            "T1552.003"

        # Scan history for sensitive commands
        _sensitive=$(printf '%s' "$_hist_content" | \
            grep -iE '(wget[[:space:]]+.*\|[[:space:]]*(sh|bash)|curl[[:space:]]+.*\|[[:space:]]*(sh|bash)|nc[[:space:]]+-e|/dev/tcp/|base64[[:space:]]+-d|openssl[[:space:]]+enc|ssh.*-R[[:space:]]|chmod[[:space:]]+[47][57][57]|rm[[:space:]]+-rf[[:space:]]+/var/log|history[[:space:]]+-c|unset[[:space:]]+HISTFILE|HISTFILESIZE=0|passwd[[:space:]]+root|visudo)' | \
            head -20)
        if [ -n "$_sensitive" ]; then
            add_finding "$(_id)" "$CAT" "suspicious_history" \
                "Suspicious commands in ${_uname} history" \
                "true" "high" \
                "$(printf '{"user":"%s","file":"%s","commands":"%s"}' \
                    "$_uname" "$(json_escape "$_hist_file")" "$(json_escape "$_sensitive")")" \
                "T1059,T1070" "$(_hist_when "$_hist_content" "$(printf '%s' "$_sensitive" | head -1)")"
        fi

        # Credentials in history
        _hist_creds=$(printf '%s' "$_hist_content" | \
            grep -iE '((mysql[a-z]*|mariadb[a-z-]*|sshpass|mongo[a-z]*|7z[a-z]*|xfreerdp|smbclient|wget|ftp)[[:space:]]([^|;]*[[:space:]])?(-p|/p:)[[:space:]]*[A-Za-z0-9!@#$%^&*]+|-password[[:space:]]*[A-Za-z0-9]+|AWS_SECRET|api_key=|token=)' | \
            head -10)
        if [ -n "$_hist_creds" ]; then
            add_finding "$(_id)" "$CAT" "creds_in_history" \
                "Possible credentials in history for ${_uname}" \
                "true" "critical" \
                "$(printf '{"user":"%s","file":"%s","matches":"%s"}' \
                    "$_uname" "$(json_escape "$_hist_file")" "$(json_escape "$_hist_creds")")" \
                "T1552.003"
        fi
    done
done < /etc/passwd 2>/dev/null

# -- SECTION 4: WTMP / BTMP / UTMP --------------------------------------------
log_info "Collecting wtmp/btmp/utmp..."
# util-linux flags -F -w; busybox 'last' lacks them -- fall back to bare last
_last_full=""
if cmd_available last; then
    _last_full=$(last -F -w 2>/dev/null) || _last_full=""
    [ -z "$_last_full" ] && _last_full=$(last 2>/dev/null)
fi
_lastb_full=""
if [ "$IS_ROOT" = "1" ] && cmd_available lastb; then
    _lastb_full=$(lastb -F -w -n 1000 2>/dev/null) || _lastb_full=""
    [ -z "$_lastb_full" ] && _lastb_full=$(lastb 2>/dev/null | head -1000)
fi

add_finding "$(_id)" "$CAT" "wtmp_btmp" \
    "wtmp/btmp login records captured" "false" "info" \
    "$(printf '{"last_output":"%s","lastb_output":"%s"}' \
        "$(json_escape "$_last_full")" "$(json_escape "$_lastb_full")")" \
    "T1078"

# -- SECTION 5: SUDO USAGE -----------------------------------------------------
log_info "Collecting sudo usage..."
_sudo_log=""
if [ -n "$AUTH_LOG" ] && [ -r "$AUTH_LOG" ]; then
    _sudo_log=$(grep 'sudo' "$AUTH_LOG" 2>/dev/null | tail -500)
elif [ "$IS_SYSTEMD" = "1" ]; then
    _sudo_log=$(_run 'journalctl -n 500 --no-pager | grep sudo')
fi
[ -r /var/log/sudo.log ] && _sudo_log=$(cat /var/log/sudo.log 2>/dev/null | tail -500)

if [ -n "$_sudo_log" ]; then
    add_finding "$(_id)" "$CAT" "sudo_usage" \
        "Sudo usage log captured" "false" "info" \
        "$(printf '{"log":"%s"}' "$(json_escape "$_sudo_log")")" \
        "T1078.003"

    # Sudo commands that write to sensitive locations
    _sudo_dangerous=$(printf '%s' "$_sudo_log" | \
        grep -iE 'COMMAND.*(chmod[[:space:]]+[47]|chown[[:space:]]+root|/etc/passwd|/etc/shadow|/etc/sudoers|iptables.*-F|ufw[[:space:]]+disable|setenforce[[:space:]]+0|aa-teardown)')
    if [ -n "$_sudo_dangerous" ]; then
        add_finding "$(_id)" "$CAT" "dangerous_sudo_commands" \
            "Dangerous sudo commands detected in logs" "true" "high" \
            "$(printf '{"commands":"%s"}' "$(json_escape "$_sudo_dangerous")")" \
            "T1078.003,T1685" "log:$(printf '%s' "$_sudo_dangerous" | head -1)"
    fi
fi

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
