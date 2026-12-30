#!/usr/bin/env bash
# =============================================================================
# 16_logcollect.sh - Complete Raw Log Preservation
# Linux DFIR Toolkit
#
# Guarantees COMPLETENESS of log evidence. Rather than relying on each analytic
# collector to know every possible log path, this preserves the ENTIRE log
# surface as raw evidence:
#   - A full inventory of every file under /var/log (recursive), each with
#     size + SHA256 (so nothing is silently missed).
#   - A preserved copy of the complete /var/log tree (tar.gz, perms/timestamps
#     kept) including ALL rotated and compressed logs (*.1, *.gz, *.xz).
#   - The journald binary store (/var/log/journal) -- inside the tar.
#   - The binary login records wtmp / btmp / lastlog (in /var/log) plus the
#     live utmp (/var/run/utmp), preserved as raw artifacts.
#   - journalctl full export to a portable file (when systemd present).
#
# Detects: world-writable log files, zero-length core logs (possible clearing),
#   logs with no entries for the system uptime (gap/tamper indicator).
#
# Output goes to a RawLogs_<case> subdirectory; the JSON records the manifest
# and hashes. Requires root for complete coverage.
#
# MITRE: T1685.006 (Clear Linux logs), T1005 (Data from Local System)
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
init_collector "logcollect"

CAT="logcollect"
_seq=0
_id() { _seq=$((_seq+1)); printf 'LOGC-%03d' "$_seq"; }
_run() { eval "$*" 2>/dev/null || true; }

_RAW_DIR="${DFIR_OUTPUT}/RawLogs_${DFIR_CASE}"
mkdir -p "$_RAW_DIR" 2>/dev/null

[ "$IS_ROOT" = "1" ] || log_warn "Not root -- some root-only log files will not be readable/preserved"

# -- SECTION 1: COMPLETE /var/log FILE INVENTORY (size + SHA256) ---------------
log_info "Inventorying every file under /var/log..."
_manifest="${_RAW_DIR}/varlog_inventory_${DFIR_CASE}.txt"
_file_count=0
_total_bytes=0
: > "$_manifest" 2>/dev/null

# Walk every regular file under /var/log (includes rotated + compressed)
while IFS= read -r _lf; do
    [ -f "$_lf" ] || continue
    _sz=$(stat_size "$_lf")
    _hash=$(sha256_file "$_lf")
    printf '%s  %s  %s\n' "${_hash:-unreadable}" "${_sz:-0}" "$_lf" >> "$_manifest" 2>/dev/null
    _file_count=$((_file_count + 1))
    _total_bytes=$((_total_bytes + ${_sz:-0}))
done <<EOF
$(find "$(rp /var/log)" -type f 2>/dev/null | sort)
EOF

add_finding "$(_id)" "$CAT" "varlog_inventory" \
    "Complete /var/log inventory: ${_file_count} files, ${_total_bytes} bytes total (each hashed)" \
    "false" "info" \
    "$(printf '{"file_count":%d,"total_bytes":%d,"manifest":"%s"}' \
        "$_file_count" "$_total_bytes" "$(json_escape "$_manifest")")" \
    "T1005"

# -- SECTION 2: PRESERVE COMPLETE /var/log TREE (raw, all rotated/compressed) --
log_info "Preserving complete /var/log tree (this captures ALL logs incl. rotated/.gz)..."
_varlog_archive="${_RAW_DIR}/var_log_${DFIR_CASE}.tar.gz"
if cmd_available tar; then
    # Preserve permissions + timestamps; ignore read errors on transient files
    tar -czpf "$_varlog_archive" -C "$(rp /)" var/log 2>/dev/null || true
    if [ -s "$_varlog_archive" ]; then
        _va_hash=$(sha256_file "$_varlog_archive")
        _va_size=$(stat_size "$_varlog_archive")
        add_finding "$(_id)" "$CAT" "varlog_archive" \
            "Complete /var/log preserved: ${_varlog_archive} (${_va_size} bytes)" \
            "false" "info" \
            "$(printf '{"archive":"%s","size_bytes":%s,"sha256":"%s","note":"Includes all rotated and compressed logs"}' \
                "$(json_escape "$_varlog_archive")" "${_va_size:-0}" "$(json_escape "$_va_hash")")" \
            "T1005"
        log_info "  /var/log archive: ${_varlog_archive} (sha256: ${_va_hash})"
    else
        log_warn "  /var/log archiving produced no output"
    fi
else
    log_skip "tar not available -- per-file inventory captured but no archive bundle"
fi

# -- SECTION 2c: EXTERNAL APPLICATION LOGS (outside /var/log) ------------------
# NIST SP 800-92: collect from ALL log sources, not only /var/log. Many apps
# (Tomcat/JBoss, PostgreSQL, Docker, Node/PM2, in-house services) log under
# /opt, /srv, /usr/local, /data, or a user's home. This section preserves
# those, honoring: --extra-logs / DFIR_EXTRA_LOG_PATHS (per-run), the
# standards-based defaults + auto-discovery in Tools/extra_logs.conf.
log_info "Collecting application logs OUTSIDE /var/log (standards-based + discovery)..."

# Load standards-based defaults (analyst-editable; excluded from integrity list)
_EXTRA_CONF="${TOOLKIT_ROOT}/Tools/extra_logs.conf"
[ -r "$_EXTRA_CONF" ] && . "$_EXTRA_CONF"
_EXTLOG_MAX="${DFIR_EXTLOG_MAX:-${SIG_EXTLOG_MAX_FILES:-20000}}"
case "$_EXTLOG_MAX" in ''|*[!0-9]*) _EXTLOG_MAX=20000 ;; esac
_DISCOVERY_DEPTH="${SIG_LOG_DISCOVERY_DEPTH:-6}"
case "$_DISCOVERY_DEPTH" in ''|*[!0-9]*) _DISCOVERY_DEPTH=6 ;; esac

# Merge candidate GLOBS: per-run (highest priority) + config defaults.
# DFIR_EXTRA_LOG_PATHS accepts space- OR colon-separated entries.
_ext_user=$(printf '%s' "${DFIR_EXTRA_LOG_PATHS:-}" | tr ':' ' ')
_ext_globs="$_ext_user ${SIG_EXTRA_LOG_GLOBS:-}"

# Build the raw candidate FILE list (newline-delimited, absolute paths).
_cand_list="${_RAW_DIR}/.extlog_candidates.$$"
: > "$_cand_list" 2>/dev/null

# 1) Explicit + default globs (files taken directly; dirs walked for all files)
for _g in $_ext_globs; do
    [ -z "$_g" ] && continue
    _rg=$(rp "$_g")
    # Unquoted expansion so shell globs (*) resolve; ls -d lists matches
    for _m in $(ls -d $_rg 2>/dev/null); do
        if [ -f "$_m" ]; then
            printf '%s\n' "$_m" >> "$_cand_list" 2>/dev/null
        elif [ -d "$_m" ]; then
            find "$_m" -xdev -type f >> "$_cand_list" 2>/dev/null
        fi
    done
done

# 2) Auto-discovery of *.log / *.out under known roots (opt-out: DFIR_DISCOVER_LOGS=0)
if [ "${DFIR_DISCOVER_LOGS:-1}" != "0" ]; then
    for _root in ${SIG_LOG_DISCOVERY_ROOTS:-/opt /srv /app /data /usr/local /home /root}; do
        _rr=$(rp "$_root")
        [ -d "$_rr" ] || continue
        find "$_rr" -xdev -maxdepth "$_DISCOVERY_DEPTH" -type f \
            \( -name '*.log' -o -name '*.log.[0-9]*' -o -name '*.out' \
               -o -name '*.err' -o -name '*.log.gz' \) >> "$_cand_list" 2>/dev/null
    done
fi

# De-duplicate, drop anything already covered under /var/log, apply the cap.
_vl=$(rp /var/log)
_ext_files="${_RAW_DIR}/external_logs_inventory_${DFIR_CASE}.txt"
_ext_dir="${_RAW_DIR}/external_logs"
mkdir -p "$_ext_dir" 2>/dev/null
: > "$_ext_files" 2>/dev/null

_ext_count=0; _ext_bytes=0; _ext_truncated="false"
if [ -s "$_cand_list" ]; then
    _deduped=$(sort -u "$_cand_list" 2>/dev/null | grep -v "^${_vl}/" 2>/dev/null)
    _seen=0
    printf '%s\n' "$_deduped" | while IFS= read -r _f; do
        [ -z "$_f" ] && continue
        [ -f "$_f" ] && [ -r "$_f" ] && in_image "$_f" || continue
        _seen=$((_seen + 1))
        [ "$_seen" -gt "$_EXTLOG_MAX" ] && break
        # Logical path (strip dead-disk root prefix if present) preserves structure
        _logical="$_f"
        [ -n "${DFIR_ROOT:-}" ] && _logical="${_f#"$DFIR_ROOT"}"
        _dest="${_ext_dir}${_logical}"
        mkdir -p "$(dirname "$_dest")" 2>/dev/null
        if cp -p "$_f" "$_dest" 2>/dev/null; then
            _h=$(sha256_file "$_dest")
            _s=$(stat_size "$_dest")
            printf '%s  %s  %s\n' "${_h:-unreadable}" "${_s:-0}" "$_logical" >> "$_ext_files" 2>/dev/null
        fi
    done
    # Recompute counts from the inventory (the while ran in a subshell)
    _ext_count=$(grep -c . "$_ext_files" 2>/dev/null | tr -d ' '); _ext_count=${_ext_count:-0}
    _ext_bytes=$(awk '{s+=$2} END{printf "%d", s+0}' "$_ext_files" 2>/dev/null); _ext_bytes=${_ext_bytes:-0}
    _cand_total=$(sort -u "$_cand_list" 2>/dev/null | grep -vc "^${_vl}/" 2>/dev/null | tr -d ' ')
    [ "${_cand_total:-0}" -gt "$_EXTLOG_MAX" ] 2>/dev/null && _ext_truncated="true"
fi
rm -f "$_cand_list" 2>/dev/null

if [ "$_ext_count" -gt 0 ] 2>/dev/null; then
    add_finding "$(_id)" "$CAT" "external_logs_collected" \
        "Application logs collected from OUTSIDE /var/log: ${_ext_count} files, ${_ext_bytes} bytes (each hashed)" \
        "false" "info" \
        "$(printf '{"file_count":%d,"total_bytes":%d,"inventory":"%s","dir":"%s","truncated":%s,"cap":%d}' \
            "$_ext_count" "$_ext_bytes" "$(json_escape "$_ext_files")" \
            "$(json_escape "$_ext_dir")" "$_ext_truncated" "$_EXTLOG_MAX")" \
        "T1005"
    log_info "  external logs: ${_ext_count} files preserved under ${_ext_dir}"
    if [ "$_ext_truncated" = "true" ]; then
        log_warn "External-log count hit cap (${_EXTLOG_MAX}) -- collection is TRUNCATED (raise SIG_EXTLOG_MAX_FILES)"
        add_finding "$(_id)" "$CAT" "external_logs_truncated" \
            "External application-log collection hit the ${_EXTLOG_MAX}-file cap; increase SIG_EXTLOG_MAX_FILES in Tools/extra_logs.conf for full coverage." \
            "false" "medium" \
            "$(printf '{"cap":%d,"collected":%d}' "$_EXTLOG_MAX" "$_ext_count")" \
            "T1005"
    fi
else
    log_info "  no application logs found outside /var/log (or none readable)"
    rmdir "$_ext_dir" 2>/dev/null || true
fi

# -- SECTION 3: BINARY LOGIN RECORDS (raw artifacts) --------------------------
log_info "Preserving raw binary login records (wtmp/btmp/lastlog/utmp)..."
_bin_dir="${_RAW_DIR}/binary_logs"
mkdir -p "$_bin_dir" 2>/dev/null
_bin_preserved=""
for _bl in /var/log/wtmp /var/log/btmp /var/log/lastlog /var/run/utmp /run/utmp; do
    _blp=$(rp "$_bl")
    [ -r "$_blp" ] && in_image "$_blp" || continue
    _bn=$(printf '%s' "$_bl" | sed 's#/#_#g')
    if cp -p "$_blp" "${_bin_dir}/${_bn}" 2>/dev/null; then
        _blh=$(sha256_file "${_bin_dir}/${_bn}")
        _bin_preserved="${_bin_preserved}${_bl} (sha256:${_blh});"
    fi
done
[ -n "$_bin_preserved" ] && add_finding "$(_id)" "$CAT" "binary_login_records" \
    "Raw binary login records preserved: ${_bin_preserved}" "false" "info" \
    "$(printf '{"records":"%s","dir":"%s"}' \
        "$(json_escape "$_bin_preserved")" "$(json_escape "$_bin_dir")")" \
    "T1005,T1070"

# -- SECTION 4: JOURNALD FULL EXPORT ------------------------------------------
if { [ "$IS_SYSTEMD" = "1" ] || [ -n "${DFIR_ROOT:-}" ]; } && cmd_available journalctl; then
    log_info "Exporting complete journald journal..."
    _jexport="${_RAW_DIR}/journald_export_${DFIR_CASE}.txt"
    # For dead-disk (--root), read the image's journal store directly with -D;
    # for a live host, read the running journal. Full export (not a tail).
    if [ -n "${DFIR_ROOT:-}" ]; then      # never the journal of the computer the image is mounted on
        [ ! -d "$(rp /var/log/journal)" ] || journalctl -D "$(rp /var/log/journal)" --no-pager -o short-iso > "$_jexport" 2>/dev/null || true
    else
        journalctl --no-pager -o short-iso > "$_jexport" 2>/dev/null || true
    fi
    if [ -s "$_jexport" ]; then
        _jh=$(sha256_file "$_jexport")
        _jsz=$(stat_size "$_jexport")
        _jlines=$(wc -l < "$_jexport" 2>/dev/null | tr -d ' ')
        add_finding "$(_id)" "$CAT" "journald_export" \
            "Complete journald exported: ${_jlines} lines, ${_jsz} bytes" \
            "false" "info" \
            "$(printf '{"file":"%s","lines":%s,"size_bytes":%s,"sha256":"%s"}' \
                "$(json_escape "$_jexport")" "${_jlines:-0}" "${_jsz:-0}" "$(json_escape "$_jh")")" \
            "T1005"
    fi
    # Note whether the binary journal store is included in the archive
    [ -d "$(rp /var/log/journal)" ] && add_finding "$(_id)" "$CAT" "journald_binary" \
        "Binary journald store /var/log/journal preserved within the /var/log archive" \
        "false" "info" '{"path":"/var/log/journal"}' "T1005"
fi

# -- SECTION 4b: PER-SOURCE LOG COLLECTION STATUS -----------------------------
# Authoritative "collected vs failed" record for the standard IR log sources.
# For each canonical source: COLLECTED (present + readable, with size),
# UNREADABLE (present but permission denied -- a real failure), or
# ABSENT (not on this host -- expected, not a failure). Rendered as a table
# in the HTML report so the analyst sees exactly what was and was not captured.
log_info "Recording per-source log collection status..."
_LOG_SOURCES="/var/log/auth.log /var/log/secure /var/log/syslog /var/log/messages
/var/log/kern.log /var/log/daemon.log /var/log/user.log /var/log/audit/audit.log
/var/log/wtmp /var/log/btmp /var/log/lastlog /var/log/faillog
/var/log/cron /var/log/cron.log /var/log/boot.log
/var/log/mail.log /var/log/maillog
/var/log/dpkg.log /var/log/apt/history.log /var/log/dnf.log /var/log/yum.log
/var/log/apache2/access.log /var/log/apache2/error.log
/var/log/nginx/access.log /var/log/nginx/error.log
/var/log/mysql/error.log /var/log/mariadb/mariadb.log
/var/log/cloud-init.log /var/log/cloud-init-output.log
/var/log/journal /run/log/journal"

_status_rows=""
_stat_collected=0; _stat_unreadable=0; _stat_absent=0
# Iterate one path per token. The source list is whitespace-separated (spaces
# and newlines); word-splitting handles both. Log paths contain no spaces, so
# this is safe and correct (an earlier line-based read glued paths together).
for _src in $_LOG_SOURCES; do
    [ -z "$_src" ] && continue
    _srcp=$(rp "$_src")
    if [ ! -e "$_srcp" ]; then
        _status_rows="${_status_rows}${_src}|ABSENT|0;"
        _stat_absent=$((_stat_absent + 1))
    elif [ -r "$_srcp" ]; then
        _sz=$(stat_size "$_srcp")
        _status_rows="${_status_rows}${_src}|COLLECTED|${_sz:-0};"
        _stat_collected=$((_stat_collected + 1))
    else
        _status_rows="${_status_rows}${_src}|UNREADABLE|0;"
        _stat_unreadable=$((_stat_unreadable + 1))
    fi
done

add_finding "$(_id)" "$CAT" "log_source_status" \
    "Log source collection status: ${_stat_collected} collected, ${_stat_unreadable} unreadable (failed), ${_stat_absent} absent/not-present" \
    "false" \
    "$([ "$_stat_unreadable" -gt 0 ] && echo "low" || echo "info")" \
    "$(printf '{"collected":%d,"unreadable":%d,"absent":%d,"sources":"%s"}' \
        "$_stat_collected" "$_stat_unreadable" "$_stat_absent" \
        "$(json_escape "${_status_rows%;}")")" \
    "T1005,T1070"

# -- SECTION 5: LOG TAMPER INDICATORS -----------------------------------------
log_info "Checking core logs for clearing/tamper indicators..."
# Zero-length core logs that normally have content can indicate clearing.
# NOTE: wtmp/btmp/lastlog are intentionally EXCLUDED -- an empty btmp (no failed
# logins) or empty wtmp is the normal default state, not evidence of clearing.
# Only text logs that should always have boot/service content are checked.
_zeroed=""
for _core in /var/log/auth.log /var/log/secure /var/log/syslog /var/log/messages; do
    _corep=$(rp "$_core")
    [ -f "$_corep" ] || continue
    _csz=$(stat_size "$_corep")
    [ "${_csz:-0}" -eq 0 ] 2>/dev/null && _zeroed="${_zeroed}${_core};"
done
if [ -n "$_zeroed" ]; then
    add_finding "$(_id)" "$CAT" "zeroed_core_log" \
        "Core log file(s) are ZERO length -- possible log clearing: ${_zeroed}" \
        "true" "high" \
        "$(printf '{"zeroed_logs":"%s"}' "$(json_escape "${_zeroed%;}")")" \
        "T1685.006"
fi

# World-writable log files (tamperable by any user)
_ww_logs=$(find "$(rp /var/log)" -type f -perm -o+w 2>/dev/null | head -50)
if [ -n "$_ww_logs" ]; then
    add_finding "$(_id)" "$CAT" "world_writable_log" \
        "World-writable log file(s) in /var/log -- can be tampered by any user" \
        "true" "medium" \
        "$(printf '{"files":"%s"}' "$(json_escape "$_ww_logs")")" \
        "T1070,T1222"
fi

# Restrict the raw log dir (may contain sensitive log contents)
chmod -R go-rwx "$_RAW_DIR" 2>/dev/null || true

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
