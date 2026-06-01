#!/usr/bin/env bash
# =============================================================================
# 15_applogs.sh - Application, Service and Remaining System Log Collector
# Linux DFIR Toolkit
#
# Collects the log sources a server investigation needs that the other
# collectors do not gather directly:
#   - Web servers : Apache / Nginx access + error logs
#   - Databases   : MySQL / MariaDB / PostgreSQL error logs
#   - Mail        : mail.log / maillog
#   - System      : lastlog, faillog, cron log, boot.log
#   - Package hist : apt history.log, dpkg.log, dnf/yum history
#
# Detects: webshell hits / suspicious requests in access logs (traversal, SQLi,
#          known scanner UAs, POST to script files), web error-log anomalies,
#          accounts with failed-login counters (faillog), recently installed
#          packages (attacker tooling)
#
# MITRE: T1505.003, T1190, T1110, T1518, T1071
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
init_collector "applogs"

CAT="applogs"
_seq=0
_id() { _seq=$((_seq+1)); printf 'APP-%03d' "$_seq"; }
_run() { eval "$*" 2>/dev/null || true; }

# Collect a log file (tail) and emit an info finding if present+readable
_collect_log() {
    local label="$1" path="$2" mitre="$3" lines="${4:-2000}"
    [ -f "$path" ] || return 1
    if [ ! -r "$path" ]; then
        log_skip "${label}: ${path} not readable (need root)"
        return 1
    fi
    local content; content=$(tail -"$lines" "$path" 2>/dev/null)
    local sz; sz=$(stat_size "$path")
    add_finding "$(_id)" "$CAT" "$label" \
        "${label}: ${path} (${sz} bytes, last ${lines} lines)" \
        "false" "info" \
        "$(printf '{"path":"%s","size_bytes":%s,"content":"%s"}' \
            "$(json_escape "$path")" "${sz:-0}" "$(json_escape "$content")")" \
        "$mitre"
    return 0
}

# -- SECTION 1: WEB SERVER LOGS -----------------------------------------------
log_info "Collecting web server logs..."
_web_access_logs=""
for _p in /var/log/apache2/access.log /var/log/apache2/*access*.log \
          /var/log/httpd/access_log /var/log/httpd/*access* \
          /var/log/nginx/access.log /var/log/nginx/*access*.log \
          /var/log/lighttpd/access.log; do
    [ -f "$_p" ] || continue
    _collect_log "web_access_log" "$_p" "T1071" 3000 && \
        _web_access_logs="${_web_access_logs}${_p}"$'\n'
done

for _p in /var/log/apache2/error.log /var/log/httpd/error_log \
          /var/log/nginx/error.log; do
    _collect_log "web_error_log" "$_p" "T1190" 2000
done

# Analyse access logs for compromise indicators
while IFS= read -r _alog; do
    [ -z "$_alog" ] || [ ! -r "$_alog" ] && continue
    # POST requests to script files (webshell command channel)
    _shell_hits=$(grep -iE '"(POST|GET) [^"]*\.(php|jsp|jspx|asp|aspx|cgi|pl|py)[^"]*"' "$_alog" 2>/dev/null | \
        grep -iE '(cmd=|exec=|c=|shell|eval|base64|/bin/|whoami|id;|wget|curl)' | tail -40)
    if [ -n "$_shell_hits" ]; then
        add_finding "$(_id)" "$CAT" "webshell_access" \
            "Possible webshell interaction in access log: ${_alog}" "true" "critical" \
            "$(printf '{"log":"%s","requests":"%s"}' \
                "$(json_escape "$_alog")" "$(json_escape "$_shell_hits")")" \
            "T1505.003,T1071"
    fi
    # Path traversal / LFI / SQLi patterns
    _attack=$(grep -iE '(\.\./\.\./|/etc/passwd|union[[:space:]]+select|<script>|%3Cscript|/bin/sh|cmd\.exe|\$\{jndi:)' "$_alog" 2>/dev/null | tail -40)
    if [ -n "$_attack" ]; then
        add_finding "$(_id)" "$CAT" "web_attack_pattern" \
            "Web attack patterns (traversal / LFI / SQLi / XSS / log4shell) in: ${_alog}" \
            "true" "high" \
            "$(printf '{"log":"%s","matches":"%s"}' \
                "$(json_escape "$_alog")" "$(json_escape "$_attack")")" \
            "T1190"
    fi
    # Known offensive scanner / tool user-agents
    _bad_ua=$(grep -iE '(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wpscan|hydra|acunetix|nuclei|feroxbuster)' "$_alog" 2>/dev/null | tail -20)
    if [ -n "$_bad_ua" ]; then
        add_finding "$(_id)" "$CAT" "scanner_user_agent" \
            "Offensive-tool user-agent in access log: ${_alog}" "true" "medium" \
            "$(printf '{"log":"%s","matches":"%s"}' \
                "$(json_escape "$_alog")" "$(json_escape "$_bad_ua")")" \
            "T1595"
    fi
done <<EOF
$_web_access_logs
EOF

# -- SECTION 2: DATABASE LOGS -------------------------------------------------
log_info "Collecting database logs..."
for _p in /var/log/mysql/error.log /var/log/mysql.err /var/log/mariadb/mariadb.log \
          /var/log/mysqld.log; do
    _collect_log "mysql_log" "$_p" "T1190" 1500
done
# PostgreSQL logs live in versioned/dated dirs
for _pgdir in /var/log/postgresql /var/lib/pgsql/data/log /var/lib/pgsql/*/data/log; do
    [ -d "$_pgdir" ] || continue
    _pglog=$(ls -t "$_pgdir"/*.log 2>/dev/null | head -1)
    [ -n "$_pglog" ] && _collect_log "postgresql_log" "$_pglog" "T1190" 1500
done

# -- SECTION 3: MAIL LOGS -----------------------------------------------------
log_info "Collecting mail logs..."
for _p in /var/log/mail.log /var/log/maillog /var/log/mail.err; do
    _collect_log "mail_log" "$_p" "T1071" 1000
done

# -- SECTION 4: REMAINING SYSTEM LOGS -----------------------------------------
log_info "Collecting cron and boot logs..."
for _p in /var/log/cron /var/log/cron.log; do
    _collect_log "cron_log" "$_p" "T1053" 1500
done
_collect_log "boot_log" "/var/log/boot.log" "T1037" 500

# Cloud-init and cloud-provider agent logs (record provisioning, user-data
# execution, and instance metadata activity -- key on cloud-hosted Linux).
log_info "Collecting cloud-init and cloud agent logs..."
for _p in /var/log/cloud-init.log /var/log/cloud-init-output.log \
          /var/log/waagent.log \
          /var/log/amazon/ssm/amazon-ssm-agent.log \
          /var/log/amazon/ssm/errors.log \
          /var/log/google-guest-agent.log /var/log/GCEGuestAgent.log; do
    _collect_log "cloud_log" "$_p" "T1078.004" 2000
done

# -- SECTION 5: LASTLOG / FAILLOG (binary -> via tools) -----------------------
log_info "Collecting lastlog and faillog..."
if cmd_available lastlog; then
    _lastlog=$(lastlog 2>/dev/null | grep -vE 'Never logged in' | head -200)
    [ -n "$_lastlog" ] && add_finding "$(_id)" "$CAT" "lastlog" \
        "Per-account last login times (lastlog) captured" "false" "info" \
        "$(printf '{"lastlog":"%s"}' "$(json_escape "$_lastlog")")" \
        "T1078"
fi
if cmd_available faillog && [ "$IS_ROOT" = "1" ]; then
    _faillog=$(faillog -a 2>/dev/null | awk 'NR==1 || ($2+0)>0' | head -100)
    if [ -n "$_faillog" ] && [ "$(printf '%s' "$_faillog" | grep -c .)" -gt 1 ]; then
        add_finding "$(_id)" "$CAT" "faillog" \
            "Accounts with recorded login failures (faillog) captured" "true" "medium" \
            "$(printf '{"faillog":"%s"}' "$(json_escape "$_faillog")")" \
            "T1110"
    fi
fi

# -- SECTION 6: PACKAGE INSTALL HISTORY ---------------------------------------
log_info "Collecting package install history..."
case "$PKG_MGR" in
    dpkg)
        _collect_log "apt_history" "/var/log/apt/history.log" "T1518" 1000
        _collect_log "dpkg_log" "/var/log/dpkg.log" "T1518" 1000
        ;;
    rpm)
        if cmd_available dnf; then
            _dnf=$(_run 'dnf history list' | head -100)
            [ -n "$_dnf" ] && add_finding "$(_id)" "$CAT" "dnf_history" \
                "DNF transaction history captured" "false" "info" \
                "$(printf '{"history":"%s"}' "$(json_escape "$_dnf")")" "T1518"
        elif cmd_available yum; then
            _yum=$(_run 'yum history list' | head -100)
            [ -n "$_yum" ] && add_finding "$(_id)" "$CAT" "yum_history" \
                "YUM transaction history captured" "false" "info" \
                "$(printf '{"history":"%s"}' "$(json_escape "$_yum")")" "T1518"
        fi
        _collect_log "rpm_log" "/var/log/dnf.log" "T1518" 800
        ;;
    apk)
        _collect_log "apk_log" "/var/log/apk.log" "T1518" 800
        ;;
esac

# Recently installed packages within last 7 days (attacker tooling indicator)
if [ "$PKG_MGR" = "dpkg" ] && [ -r /var/log/dpkg.log ]; then
    _recent=$(grep ' install ' /var/log/dpkg.log 2>/dev/null | tail -25)
    if [ -n "$_recent" ]; then
        add_finding "$(_id)" "$CAT" "recent_package_installs" \
            "Recent package installations (dpkg.log) -- review for attacker tooling" \
            "false" "low" \
            "$(printf '{"recent_installs":"%s"}' "$(json_escape "$_recent")")" \
            "T1518"
    fi
fi

# -- SECTION 7: ROTATED / COMPRESSED LOG INVENTORY ----------------------------
log_info "Inventorying rotated/compressed logs..."
_rotated=$(find /var/log -type f \( -name "*.gz" -o -name "*.1" -o -name "*.xz" \
    -o -name "*.old" \) 2>/dev/null | head -200)
if [ -n "$_rotated" ]; then
    add_finding "$(_id)" "$CAT" "rotated_logs" \
        "Rotated/compressed log inventory captured (preserve these for full timeline)" \
        "false" "info" \
        "$(printf '{"files":"%s"}' "$(json_escape "$_rotated")")" \
        "T1070"
fi

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
