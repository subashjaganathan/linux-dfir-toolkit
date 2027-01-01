#!/usr/bin/env bash
# =============================================================================
# 07_files.sh - File System Artifacts Collector
# Linux DFIR Toolkit v1.0
#
# Collects: SUID/SGID binaries, world-writable files in sensitive directories,
#           recently modified system binaries (72h), files with no owner,
#           hidden files in /tmp /var /home, immutable files (chattr)
#
# Detects:  new SUID binaries not in known-good baseline (T1548.001),
#           recently modified system binaries (T1036),
#           orphaned files from deleted users (T1070),
#           world-writable /etc files (T1222),
#           high-entropy binaries in unexpected locations (T1027),
#           packed/unsigned binaries dropped in /tmp (T1059)
#
# MITRE:    T1548, T1036, T1083, T1222, T1027, T1070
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
init_collector "files"

CAT="files"
_seq=0
_id() { _seq=$((_seq+1)); printf 'FILE-%03d' "$_seq"; }

# -- SECTION 1: SUID/SGID BINARIES --------------------------------------------
log_info "Scanning for SUID/SGID binaries..."
# Use -perm -4000 ("all of these bits set") which is what we want AND is
# supported by busybox find (busybox does NOT support -perm /4000 any-bits form)
_suid_list=$(find / -xdev -type f -perm -4000 2>/dev/null | sort)
_sgid_list=$(find / -xdev -type f -perm -2000 2>/dev/null | sort)
_suid_count=$(printf '%s' "$_suid_list" | grep -c . || true); _suid_count=${_suid_count:-0}

add_finding "$(_id)" "$CAT" "suid_binaries" \
    "SUID binaries found: ${_suid_count}" "false" "info" \
    "$(printf '{"suid_list":"%s","sgid_list":"%s","suid_count":%s}' \
        "$(json_escape "$_suid_list")" "$(json_escape "$_sgid_list")" "$_suid_count")" \
    "T1548.001"

# Flag SUID binaries not in known-good baseline
while IFS= read -r _suid_file; do
    [ -z "$_suid_file" ] && continue
    if ! is_known_suid "$_suid_file"; then
        # Check package ownership before flagging
        _pkg=$(check_pkg_owned "$_suid_file")
        _susp="true"
        _sev="high"
        _desc="Unknown SUID binary: ${_suid_file}"
        if printf '%s' "$_pkg" | grep -qvE '^unowned'; then
            _susp="false"
            _sev="low"
            _desc="Non-baseline SUID binary (package-owned): ${_suid_file}"
        fi
        add_finding "$(_id)" "$CAT" "unknown_suid" \
            "$_desc" "$_susp" "$_sev" \
            "$(printf '{"file":"%s","package_owned":"%s","stat":"%s"}' \
                "$(json_escape "$_suid_file")" \
                "$(json_escape "$_pkg")" \
                "$(json_escape "$(stat "$_suid_file" 2>/dev/null)")")" \
            "T1548.001"
    fi
done <<EOF
$_suid_list
EOF

# -- SECTION 2: WORLD-WRITABLE FILES IN SENSITIVE DIRS ------------------------
log_info "Scanning for world-writable files in sensitive directories..."
_ww_files=$(find /etc /bin /sbin /usr/bin /usr/sbin /lib /usr/lib \
    -xdev -perm -o+w -not -type l 2>/dev/null | head -100)

if [ -n "$_ww_files" ]; then
    _ww_count=$(printf '%s' "$_ww_files" | grep -c . || true); _ww_count=${_ww_count:-0}
    add_finding "$(_id)" "$CAT" "world_writable" \
        "World-writable files in sensitive system directories: ${_ww_count}" \
        "true" "high" \
        "$(printf '{"files":"%s","count":%s}' \
            "$(json_escape "$_ww_files")" "$_ww_count")" \
        "T1222"
fi

# -- SECTION 3: RECENTLY MODIFIED SYSTEM BINARIES (72h) -----------------------
log_info "Scanning for recently modified system binaries..."
_recent_bins=$(find /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin \
    -xdev -type f -newer /etc/passwd -mtime -3 2>/dev/null)

if [ -n "$_recent_bins" ]; then
    _rb_count=$(printf '%s' "$_recent_bins" | grep -c . || true); _rb_count=${_rb_count:-0}
    # Package updates legitimately modify many system binaries, so the raw list
    # is INFORMATIONAL. The real signal is the per-binary entropy + package-
    # ownership check below (unowned + packed = flagged).
    add_finding "$(_id)" "$CAT" "recent_system_binaries" \
        "System binaries modified in last 72h: ${_rb_count} (commonly package updates; see per-file analysis)" \
        "false" "info" \
        "$(printf '{"files":"%s","count":%s}' \
            "$(json_escape "$_recent_bins")" "$_rb_count")" \
        "T1036,T1564"

    # Check entropy of recently modified system binaries
    while IFS= read -r _rb; do
        { [ -z "$_rb" ] || [ ! -r "$_rb" ]; } && continue
        classify_entropy "$_rb" "binary" >/dev/null; _entropy_label=$ENTROPY_LAST_LABEL
        if [ "$_entropy_label" = "binary-packed" ]; then
            _pkg=$(check_pkg_owned "$_rb")
            _pkg_note=""
            printf '%s' "$_pkg" | grep -qvE '^unowned' && _pkg_note=" (package-owned: ${_pkg})"
            add_finding "$(_id)" "$CAT" "packed_system_binary" \
                "High-entropy packed binary in system path: ${_rb} (entropy=${ENTROPY_LAST_VALUE})${_pkg_note}" \
                "$(printf '%s' "$_pkg" | grep -qE '^unowned' && echo true || echo false)" \
                "$(printf '%s' "$_pkg" | grep -qE '^unowned' && echo "high" || echo "low")" \
                "$(printf '{"file":"%s","entropy":"%s","package_owned":"%s"}' \
                    "$(json_escape "$_rb")" "$ENTROPY_LAST_VALUE" "$(json_escape "$_pkg")")" \
                "T1027,T1036"
        fi
    done <<EOF
$_recent_bins
EOF
fi

# -- SECTION 4: FILES WITH NO OWNER -------------------------------------------
log_info "Scanning for orphaned files (no valid owner)..."
# The tool and its results are no traces of an attacker. A tool unpacked from a USB stick often has a foreign owner.
_outabs=$(cd "$DFIR_OUTPUT" 2>/dev/null && pwd -P); _outabs=${_outabs:-$DFIR_OUTPUT}
_noowner=$(find / -xdev \( -path "$TOOLKIT_ROOT" -o -path "$_outabs" \) -prune -o -nouser -not -path "*/proc/*" -not -path "*/sys/*" -print \
    2>/dev/null | head -100)
if [ -n "$_noowner" ]; then
    _no_count=$(printf '%s' "$_noowner" | grep -c . || true); _no_count=${_no_count:-0}
    add_finding "$(_id)" "$CAT" "orphaned_files" \
        "Files with no valid owner: ${_no_count} (possible post-user-deletion artifacts)" \
        "true" "medium" \
        "$(printf '{"files":"%s","count":%s}' \
            "$(json_escape "$_noowner")" "$_no_count")" \
        "T1070"
fi

# -- SECTION 5: HIDDEN FILES IN SUSPICIOUS LOCATIONS --------------------------
log_info "Scanning for hidden files in suspicious locations..."
# Exclude well-known benign hidden entries (X11/ICE/font lock files, desktop
# session/cache markers) that routinely appear in /tmp on workstations.
_hidden_tmp=$(find /tmp /var/tmp /dev/shm -name ".*" -type f 2>/dev/null | \
    grep -vE '(/\.X[0-9]+-lock|/\.ICE-unix|/\.X11-unix|/\.font-unix|/\.Test-unix|/\.XIM-unix|\.lock$|/\.flatpak|/\.goutputstream|/\.com\.google|/\.mutter|/\.org\.chromium)')

if [ -n "$_hidden_tmp" ]; then
    _ht_count=$(printf '%s' "$_hidden_tmp" | grep -c . || true); _ht_count=${_ht_count:-0}
    add_finding "$(_id)" "$CAT" "hidden_files_tmp" \
        "Hidden file(s) in /tmp /var/tmp /dev/shm: ${_ht_count} (review; excludes known X11/session markers)" \
        "true" "medium" \
        "$(printf '{"files":"%s","count":%s}' "$(json_escape "$_hidden_tmp")" "${_ht_count:-0}")" \
        "T1564.001"
fi

# -- SECTION 6: RECENTLY MODIFIED FILES IN /etc (24h) -------------------------
log_info "Checking for recently modified /etc files..."
_recent_etc=$(find /etc -xdev -type f -newer /etc/hostname -mtime -1 2>/dev/null | \
    grep -vE '(\.dpkg-old|\.rpmnew|\.rpmsave|\.swp|/etc/mtab|/etc/resolv.conf|/etc/ld.so.cache|/etc/adjtime)' | head -50)
if [ -n "$_recent_etc" ]; then
    # Config changes in /etc happen routinely (package updates, admin edits),
    # so this is INFORMATIONAL for the analyst to review against the case timeline.
    add_finding "$(_id)" "$CAT" "recent_etc_files" \
        "Files in /etc modified in last 24h (review against case timeline)" "false" "info" \
        "$(printf '{"files":"%s"}' "$(json_escape "$_recent_etc")")" \
        "T1565.001"
fi

# -- SECTION 7: EXECUTABLES IN /tmp, /dev/shm, /var/tmp -----------------------
log_info "Scanning staging directories for executables..."
# Use -perm -111 (any execute bit) instead of GNU-only -executable (absent in busybox)
_exec_tmp=$(find /tmp /var/tmp /dev/shm -type f -perm -100 2>/dev/null)
if [ -n "$_exec_tmp" ]; then
    add_finding "$(_id)" "$CAT" "executables_in_tmp" \
        "Executable files in staging directories" "true" "critical" \
        "$(printf '{"files":"%s"}' "$(json_escape "$_exec_tmp")")" \
        "T1059,T1564"

    # Check entropy of each
    while IFS= read -r _etf; do
        { [ -z "$_etf" ] || [ ! -r "$_etf" ]; } && continue
        classify_entropy "$_etf" >/dev/null; _elabel=$ENTROPY_LAST_LABEL
        _ehash=$(sha256_file "$_etf")
        add_finding "$(_id)" "$CAT" "tmp_executable_detail" \
            "Executable in tmp: ${_etf} (entropy=${ENTROPY_LAST_VALUE}, label=${_elabel})" \
            "true" "critical" \
            "$(printf '{"file":"%s","entropy":"%s","entropy_label":"%s","sha256":"%s","stat":"%s"}' \
                "$(json_escape "$_etf")" "$ENTROPY_LAST_VALUE" \
                "$(json_escape "$_elabel")" "$(json_escape "$_ehash")" \
                "$(json_escape "$(ls -la "$_etf" 2>/dev/null)")")" \
            "T1059,T1027"
    done <<EOF
$_exec_tmp
EOF
fi

# -- SECTION 8: IMMUTABLE FILES (chattr +i) -----------------------------------
log_info "Checking for immutable files in key directories..."
if cmd_available lsattr; then
    _immutable=$(lsattr /etc/ 2>/dev/null | grep '^....i' | awk '{print $2}')
    if [ -n "$_immutable" ]; then
        add_finding "$(_id)" "$CAT" "immutable_files" \
            "Immutable files detected in /etc (chattr +i) -- may be attacker anti-forensics" \
            "true" "high" \
            "$(printf '{"files":"%s"}' "$(json_escape "$_immutable")")" \
            "T1222,T1070"
    fi
fi

# -- SECTION 9: /dev ENTRIES THAT ARE FILES (not devices) ---------------------
# Rootkits sometimes drop config/data as regular files in /dev. But several
# /dev subtrees legitimately contain regular files (tmpfs at /dev/shm, POSIX
# message queues at /dev/mqueue, hugepages), so prune those and known markers.
log_info "Checking /dev for file anomalies..."
_dev_files=$(find /dev -xdev -type f \
    -not -path '/dev/shm/*' -not -path '/dev/mqueue/*' -not -path '/dev/hugepages/*' \
    2>/dev/null | grep -vE '(/dev/fd$|/dev/core$|/\.udev|/\.initramfs)' | head -20)
if [ -n "$_dev_files" ]; then
    # Review-level: a regular file directly under /dev is unusual and worth a
    # look, but not auto-critical (some installers/containers leave markers).
    add_finding "$(_id)" "$CAT" "dev_file_anomaly" \
        "Regular file(s) under /dev (excluding shm/mqueue/hugepages) -- review for rootkit artifact" \
        "true" "medium" \
        "$(printf '{"files":"%s"}' "$(json_escape "$_dev_files")")" \
        "T1014,T1564"
fi

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
