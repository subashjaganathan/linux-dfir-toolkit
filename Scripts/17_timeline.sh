#!/usr/bin/env bash
# =============================================================================
# 17_timeline.sh - Filesystem MACB Timeline / Bodyfile Collector
# Linux DFIR Toolkit
#
# Produces the backbone of intrusion timeline reconstruction: a Sleuth Kit
# compatible BODYFILE (MACB times per file) of all local file systems, the
# forensically relevant directories first. An analyst feeds it to `mactime -b bodyfile` or imports it into
# Plaso/Timesketch to build the super-timeline.
#
# Bodyfile format (pipe-delimited, mactime-compatible):
#   MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime
# (MD5 left 0 for speed; crtime, the time of creation, is 0 where the file system
# or an old find does not know it.) Network drives are left out.
#
# Also emits, as findings:
#   - bodyfile location + SHA256 + entry count
#   - a quick "recently modified (last 7 days)" system-path list
#   - TIMESTOMPING indicators: ctime much later than mtime in sensitive dirs
#     (attacker set mtime back but metadata-change time still advanced), and
#     future-dated mtimes
#
# Honors DFIR_ROOT (collect.sh --root /mnt/image) for dead-disk triage.
#
# MITRE: T1070.006 (Timestomp), T1083 (File and Directory Discovery)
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
init_collector "timeline"

CAT="timeline"
_seq=0
_id() { _seq=$((_seq+1)); printf 'TL-%03d' "$_seq"; }

# Forensically relevant directories (prefixed by DFIR_ROOT if set)
_TL_DIRS="/etc /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin
/lib /lib64 /usr/lib /tmp /var/tmp /dev/shm /root /home /var/www /srv /opt
/var/spool/cron"

_TL_DIR="${DFIR_OUTPUT}/Timeline_${DFIR_CASE}"
mkdir -p "$_TL_DIR" 2>/dev/null
_BODYFILE="${_TL_DIR}/bodyfile_${DFIR_CASE}.body"

# Upper bound on bodyfile entries. On hosts with very large /home or /var/www
# an uncapped walk can produce a multi-GB bodyfile and run for a long time.
# The cap bounds both file size and runtime (head closes the pipe, so find
# stops walking once the limit is reached). Truncation is logged AND recorded
# as a finding so it is never silent. Override with DFIR_TIMELINE_MAX.
_TL_MAX="${DFIR_TIMELINE_MAX:-3000000}"
case "$_TL_MAX" in ''|*[!0-9]*) _TL_MAX=3000000 ;; esac

# -- SECTION 1: GENERATE BODYFILE (MACB) --------------------------------------
log_info "Generating MACB bodyfile (Sleuth Kit / mactime compatible; cap ${_TL_MAX} entries)..."

# GNU find -printf gives inode, perms, uid, gid, size, and epoch A/M/C times.
# BusyBox find lacks -printf, so detect and fall back to a stat-based writer.
_have_printf="no"
if find /dev/null -maxdepth 0 -printf '%i' >/dev/null 2>&1; then
    _have_printf="yes"
fi

: > "$_BODYFILE" 2>/dev/null
_bf_entries=0

if [ "$_have_printf" = "yes" ]; then
    # MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime
    # stat knows the time of creation (%W, 0 or a dash when the file system does not), find often does not.
    if [ -n "$(stat -c '%W' / 2>/dev/null)" ] && printf '/\0' | xargs -0 stat -c '%n' >/dev/null 2>&1; then
        _lines() { xargs -0 stat --printf '0|%n|%i|%A|%u|%g|%s|%X|%Y|%Z|%W\n' 2>/dev/null | sed 's/|[-?]$/|0/'; }
        set -- -print0
    else
        _lines() { sed -e 's/|\(-\{0,1\}[0-9]*\)\.[0-9]*|\(-\{0,1\}[0-9]*\)\.[0-9]*|\(-\{0,1\}[0-9]*\)\.[0-9]*|0$/|\1|\2|\3|0/'; }
        set -- -printf '0|%p|%i|%M|%U|%G|%s|%A@|%T@|%C@|0\n'
    fi
    for _d in $_TL_DIRS; do
        _rd=$(rp "$_d")
        [ -d "$_rd" ] || continue
        [ -L "$_rd" ] && continue            # /bin -> /usr/bin: the target is read anyway
        find "$_rd" -xdev \( -path "$DFIR_OUTPUT" -prune \) -o \( -type f -o -type d -o -type l \) "$@" 2>/dev/null
    done | _lines | head -n "$_TL_MAX" >> "$_BODYFILE" 2>/dev/null
    _bf_first=$(grep -c . "$_BODYFILE" 2>/dev/null | tr -d ' '); _bf_first=${_bf_first:-0}

    # Then the rest of every local file system. DFIR_TIMELINE_QUICK=1 leaves it out.
    if [ "${DFIR_TIMELINE_QUICK:-0}" != 1 ] && [ "$_bf_first" -lt "$_TL_MAX" ]; then
        _roots=$(rp /)
        if [ -z "${DFIR_ROOT:-}" ] && [ -r /proc/mounts ]; then
            _roots="$_roots
$(awk '$3 ~ /^(ext[234]|xfs|btrfs|zfs|jfs|f2fs|reiserfs|vfat|exfat|ntfs3?|tmpfs)$/ && $2 != "/" && $2 !~ /^\/(proc|sys|dev)(\/|$)/ && !seen[$2]++ {print $2}' /proc/mounts | sed 's/\\040/ /g')"
        fi
        _write="$1"; _shape="${2:-}"
        set -- \( -path "$DFIR_OUTPUT" -o -path '*/overlay2/*/merged'
        for _d in $_TL_DIRS; do _rd=$(rp "$_d"); [ -d "$_rd" ] && [ ! -L "$_rd" ] && set -- "$@" -o -path "$_rd"; done
        set -- "$@" \) -prune -o \( -type f -o -type d -o -type l \) "$_write"
        [ -n "$_shape" ] && set -- "$@" "$_shape"
        printf '%s\n' "$_roots" | while IFS= read -r _rd; do
            [ -d "$_rd" ] && find "$_rd" -xdev "$@" 2>/dev/null
        done | _lines | head -n "$((_TL_MAX - _bf_first))" >> "$_BODYFILE" 2>/dev/null
    fi
else
    log_warn "find -printf unavailable (busybox) -- using stat fallback (slower)"
    for _d in $_TL_DIRS; do
        _rd=$(rp "$_d")
        [ -d "$_rd" ] || continue
        find "$_rd" -xdev \( -type f -o -type d \) 2>/dev/null | while IFS= read -r _f; do
            # BSD/GNU stat: name|inode|mode|uid|gid|size|atime|mtime|ctime
            stat -c '0|%n|%i|%A|%u|%g|%s|%X|%Y|%Z|0' "$_f" 2>/dev/null
        done
    done | head -n "$_TL_MAX" >> "$_BODYFILE" 2>/dev/null
fi

_bf_entries=$(grep -c . "$_BODYFILE" 2>/dev/null | tr -d ' ')
_bf_entries=${_bf_entries:-0}

# Record (never silently) whether the timeline was capped.
_bf_truncated="false"
if [ "$_bf_entries" -ge "$_TL_MAX" ] 2>/dev/null; then
    _bf_truncated="true"
    log_warn "Bodyfile reached cap of ${_TL_MAX} entries -- timeline is TRUNCATED (raise DFIR_TIMELINE_MAX to capture more)"
    add_finding "$(_id)" "$CAT" "timeline_truncated" \
        "Bodyfile reached the ${_TL_MAX}-entry cap; filesystem timeline is TRUNCATED. Re-run with a higher DFIR_TIMELINE_MAX for full coverage." \
        "false" "medium" \
        "$(printf '{"cap":%s,"entries":%s,"note":"set DFIR_TIMELINE_MAX to raise"}' "$_TL_MAX" "$_bf_entries")" \
        "T1083"
fi
_bf_hash=$(sha256_file "$_BODYFILE")
_bf_size=$(stat_size "$_BODYFILE")

add_finding "$(_id)" "$CAT" "bodyfile" \
    "MACB bodyfile generated: ${_bf_entries} filesystem entries (feed to 'mactime -b' or Plaso)" \
    "false" "info" \
    "$(printf '{"bodyfile":"%s","entries":%s,"size_bytes":%s,"sha256":"%s","root":"%s","truncated":%s,"cap":%s,"format":"mactime-bodyfile"}' \
        "$(json_escape "$_BODYFILE")" "${_bf_entries:-0}" "${_bf_size:-0}" \
        "$(json_escape "$_bf_hash")" "$(json_escape "${DFIR_ROOT:-/}")" \
        "$_bf_truncated" "$_TL_MAX")" \
    "T1083"

# -- SECTION 2: RECENTLY MODIFIED SYSTEM PATHS (quick triage timeline) --------
log_info "Building recent-change quick timeline (last 7 days)..."
_recent=""
for _d in /etc /bin /sbin /usr/bin /usr/sbin /usr/local/bin; do
    _rd=$(rp "$_d")
    [ -d "$_rd" ] || continue
    _recent="${_recent}$(find "$_rd" -xdev -type f -mtime -7 2>/dev/null | head -200)
"
done
_recent=$(printf '%s' "$_recent" | grep -v '^$' | head -300)
if [ -n "$_recent" ]; then
    _rc=$(printf '%s' "$_recent" | grep -c .)
    add_finding "$(_id)" "$CAT" "recent_changes" \
        "System-path files modified in last 7 days: ${_rc} (review against incident window)" \
        "false" "info" \
        "$(printf '{"count":%s,"files":"%s"}' "${_rc:-0}" "$(json_escape "$_recent")")" \
        "T1083"
fi

# -- SECTION 3: TIMESTOMPING INDICATORS ---------------------------------------
# Classic timestomp: attacker sets mtime backwards (touch -t / -r) but the
# inode change-time (ctime) still advances at the moment of tampering, so
# ctime ends up FAR LATER than mtime. Flag large ctime-minus-mtime gaps on
# executables/config in sensitive dirs. Also flag future-dated mtimes.
log_info "Scanning for timestamp-manipulation (timestomping) indicators..."
_now=$(epoch_seconds)
_stomp=""
_stomp_count=0
# Reuse the bodyfile we just built (fields: ...|size|atime|mtime|ctime|crtime)
if [ -s "$_BODYFILE" ]; then
    _stomp=$(awk -F'|' -v now="$_now" -v first="${_bf_first:-$_bf_entries}" '
        NR > first { exit }
        {
            path=$2; mtime=$9+0; ctime=$10+0
            # future mtime (more than 1 day ahead) = tampered clock or timestomp
            # (checked everywhere -- a future timestamp is never legitimate)
            if (mtime > now + 86400) { print "FUTURE_MTIME " path; next }
            # ctime much later than mtime (> 30 days) ONLY in writable/attacker-
            # favored locations. Package-managed dirs (/usr,/lib,/bin,/etc) are
            # excluded: dpkg/rpm preserve upstream build mtime while ctime is the
            # install time, so a large mtime<<ctime gap there is the NORMAL state
            # for legitimately packaged files (a major false-positive source).
            gap = ctime - mtime
            if (gap > 2592000 && path ~ /\/(tmp|dev\/shm|var\/tmp|var\/www|srv|opt|root|home)\//)
                print "MTIME<<CTIME(" int(gap/86400) "d) " path
        }' "$_BODYFILE" 2>/dev/null | head -400 | while IFS= read -r _l; do
            # A new account gets .bashrc and .profile with the date of the package. Unchanged copies are normal.
            _p="/${_l#* /}"; _b=$(basename "$_p"); _same=0
            case "$_b" in .*) for _o in "/etc/skel/$_b" "/usr/share/base-files/dot$_b"; do { cmp -s "$_p" "$(rp "$_o")" || cmp -s "$(rp "$_p")" "$(rp "$_o")"; } 2>/dev/null && _same=1; done ;; esac
            [ "$_same" = 1 ] || printf '%s\n' "$_l"
        done | head -100)
    _stomp_count=$(printf '%s' "$_stomp" | grep -c . 2>/dev/null | tr -d ' ')
fi
if [ -n "$_stomp" ]; then
    add_finding "$(_id)" "$CAT" "timestomping" \
        "Possible timestamp manipulation on ${_stomp_count} file(s) -- date set back or in the future. Copying with old dates (tar, rsync, cp -p) looks the same" \
        "true" "medium" \
        "$(printf '{"count":%s,"indicators":"%s"}' "${_stomp_count:-0}" "$(json_escape "$_stomp")")" \
        "T1070.006"
fi

# -- SECTION 4: /etc/localtime + timezone (timeline interpretation) -----------
_tz=$(cat "$(rp /etc/timezone)" 2>/dev/null || readlink "$(rp /etc/localtime)" 2>/dev/null | sed 's|.*/zoneinfo/||')
add_finding "$(_id)" "$CAT" "timezone_context" \
    "System timezone for timeline interpretation: ${_tz:-unknown} (all toolkit timestamps are UTC)" \
    "false" "info" \
    "$(printf '{"timezone":"%s"}' "$(json_escape "${_tz:-unknown}")")" \
    "T1083"

# Restrict the timeline dir
chmod -R go-rwx "$_TL_DIR" 2>/dev/null || true

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
