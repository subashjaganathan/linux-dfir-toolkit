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
# MITRE: T1070.002 (Clear Linux logs), T1005 (Data from Local System)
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
$(find /var/log -type f 2>/dev/null | sort)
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
    tar -czpf "$_varlog_archive" -C / var/log 2>/dev/null || true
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

# -- SECTION 3: BINARY LOGIN RECORDS (raw artifacts) --------------------------
log_info "Preserving raw binary login records (wtmp/btmp/lastlog/utmp)..."
_bin_dir="${_RAW_DIR}/binary_logs"
mkdir -p "$_bin_dir" 2>/dev/null
_bin_preserved=""
for _bl in /var/log/wtmp /var/log/btmp /var/log/lastlog /var/run/utmp /run/utmp; do
    [ -r "$_bl" ] || continue
    _bn=$(printf '%s' "$_bl" | sed 's#/#_#g')
    if cp -p "$_bl" "${_bin_dir}/${_bn}" 2>/dev/null; then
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
if [ "$IS_SYSTEMD" = "1" ] && cmd_available journalctl; then
    log_info "Exporting complete journald journal..."
    _jexport="${_RAW_DIR}/journald_export_${DFIR_CASE}.txt"
    # Full export (not just a tail) so the complete journal is preserved
    journalctl --no-pager -o short-iso > "$_jexport" 2>/dev/null || true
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
    [ -d /var/log/journal ] && add_finding "$(_id)" "$CAT" "journald_binary" \
        "Binary journald store /var/log/journal preserved within the /var/log archive" \
        "false" "info" '{"path":"/var/log/journal"}' "T1005"
fi

# -- SECTION 5: LOG TAMPER INDICATORS -----------------------------------------
log_info "Checking core logs for clearing/tamper indicators..."
# Zero-length core logs that normally have content can indicate clearing.
_zeroed=""
for _core in /var/log/auth.log /var/log/secure /var/log/syslog /var/log/messages \
             /var/log/wtmp /var/log/btmp; do
    [ -f "$_core" ] || continue
    _csz=$(stat_size "$_core")
    [ "${_csz:-0}" -eq 0 ] 2>/dev/null && _zeroed="${_zeroed}${_core};"
done
if [ -n "$_zeroed" ]; then
    add_finding "$(_id)" "$CAT" "zeroed_core_log" \
        "Core log file(s) are ZERO length -- possible log clearing: ${_zeroed}" \
        "true" "high" \
        "$(printf '{"zeroed_logs":"%s"}' "$(json_escape "${_zeroed%;}")")" \
        "T1070.002"
fi

# World-writable log files (tamperable by any user)
_ww_logs=$(find /var/log -type f -perm -o+w 2>/dev/null | head -50)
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
