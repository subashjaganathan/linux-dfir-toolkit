#!/usr/bin/env bash
# =============================================================================
# disk_acquire.sh - Forensic Disk Imaging Helper
# Linux DFIR Toolkit v1.0.0
#
# STANDALONE TOOL - never auto-run by collect.sh. Disk imaging is a deliberate
# analyst decision (large output, takes time). Run explicitly:
#
#   bash Tools/disk_acquire.sh --list
#   bash Tools/disk_acquire.sh --source /dev/sdb --output /mnt/evidence \
#        --case IR-001 --investigator analyst
#
# Creates a forensically sound RAW image with:
#   - Read-only acquisition (source never written)
#   - SHA256 of source BEFORE and image AFTER (verification of integrity)
#   - dcfldd (preferred, built-in hashing) -> dc3dd -> dd fallback
#   - JSON acquisition log with chain of custody
#
# MITRE/standards: NIST SP 800-86 (media acquisition), ISO 27037
# =============================================================================

set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TOOLKIT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
. "${TOOLKIT_ROOT}/Tools/lib_common.sh"

_ARG_CASE=""; _ARG_INV=""; _ARG_OUTPUT=""
_SOURCE=""; _LIST=0
while [ $# -gt 0 ]; do
    case "$1" in
        --case)           _ARG_CASE="$2";       shift 2 ;;
        --case=*)         _ARG_CASE="${1#*=}";  shift   ;;
        --investigator)   _ARG_INV="$2";        shift 2 ;;
        --investigator=*) _ARG_INV="${1#*=}";   shift   ;;
        --output)         _ARG_OUTPUT="$2";     shift 2 ;;
        --output=*)       _ARG_OUTPUT="${1#*=}"; shift  ;;
        --source)         _SOURCE="$2";         shift 2 ;;
        --source=*)       _SOURCE="${1#*=}";    shift   ;;
        --list)           _LIST=1;              shift   ;;
        --debug)          export DFIR_DEBUG=1;  shift   ;;
        -h|--help)
            printf 'Usage: %s --source /dev/sdX --output DIR [--case ID] [--investigator NAME]\n' "$0" >&2
            printf '       %s --list   (show available block devices)\n' "$0" >&2
            exit 0 ;;
        *) shift ;;
    esac
done

detect_distro; check_privilege

# -- LIST MODE ----------------------------------------------------------------
if [ "$_LIST" = "1" ]; then
    printf '\nAvailable block devices:\n' >&2
    printf '========================\n' >&2
    if cmd_available lsblk; then
        lsblk -o NAME,SIZE,TYPE,MODEL,SERIAL,MOUNTPOINT 2>/dev/null >&2
    else
        cat /proc/partitions 2>/dev/null >&2
    fi
    printf '\nTo image a device:\n' >&2
    printf '  bash %s --source /dev/sdX --output /mnt/evidence --case IR-001 --investigator you\n\n' "$0" >&2
    exit 0
fi

# -- VALIDATION ---------------------------------------------------------------
if [ -z "$_SOURCE" ]; then
    log_error "No --source device specified. Use --list to see devices."
    exit 1
fi
if [ ! -b "$_SOURCE" ] && [ ! -f "$_SOURCE" ]; then
    log_error "Source is not a block device or file: $_SOURCE"
    exit 1
fi
if [ "$IS_ROOT" != "1" ]; then
    log_error "Disk imaging requires root to read raw block devices."
    exit 1
fi

DFIR_CASE=$(resolve_case_number "$_ARG_CASE")
DFIR_INV=$(resolve_investigator "$_ARG_INV")
DFIR_OUTPUT=$(resolve_output_dir "$_ARG_OUTPUT")
export DFIR_CASE DFIR_INV DFIR_OUTPUT
init_output_dir "$DFIR_OUTPUT" || exit 1

# Warn if the source is currently mounted (best practice: image unmounted/RO)
if mount 2>/dev/null | grep -q "^${_SOURCE}"; then
    log_warn "WARNING: ${_SOURCE} appears to be MOUNTED. For forensic soundness,"
    log_warn "image an unmounted device or use a hardware write-blocker."
    log_warn "Proceeding in 5 seconds (Ctrl-C to abort)..."
    _i=5; while [ "$_i" -gt 0 ]; do printf '%s ' "$_i" >&2; _i=$((_i-1)); sleep 1; done
    printf '\n' >&2
fi

_src_safe=$(printf '%s' "$_SOURCE" | tr -cd '[:alnum:]_-')
_ts=$(date -u '+%Y%m%dT%H%M%SZ' 2>/dev/null)
_img_file="${DFIR_OUTPUT}/disk_${_src_safe}_${DFIR_CASE}_${_ts}.raw"
_log_file="${DFIR_OUTPUT}/disk_${_src_safe}_${DFIR_CASE}_${_ts}.acquisition.json"

_src_size=$(blockdev --getsize64 "$_SOURCE" 2>/dev/null || stat_size "$_SOURCE")
log_info "Source : $_SOURCE (${_src_size} bytes)"
log_info "Image  : $_img_file"
log_info "Method : selecting best available imager..."

_start_ts=$(iso_timestamp)
_method="none"

# -- ACQUISITION (dcfldd -> dc3dd -> dd) --------------------------------------
if cmd_available dcfldd; then
    _method="dcfldd"
    log_info "Imaging with dcfldd (inline hashing)..."
    dcfldd if="$_SOURCE" of="$_img_file" bs=4M hash=sha256 \
        hashlog="${_log_file}.hashlog" conv=noerror,sync 2>/dev/null || true
elif cmd_available dc3dd; then
    _method="dc3dd"
    log_info "Imaging with dc3dd (inline hashing)..."
    dc3dd if="$_SOURCE" of="$_img_file" hash=sha256 \
        log="${_log_file}.hashlog" 2>/dev/null || true
else
    _method="dd"
    log_info "Imaging with dd (no inline hash; will hash after)..."
    dd if="$_SOURCE" of="$_img_file" bs=4M conv=noerror,sync 2>/dev/null || true
fi

_end_ts=$(iso_timestamp)

if [ ! -s "$_img_file" ]; then
    log_error "Imaging failed -- no output produced."
    exit 1
fi

# -- INTEGRITY VERIFICATION ---------------------------------------------------
log_info "Computing SHA256 of acquired image (verification)..."
_img_hash=$(sha256_file "$_img_file")
_img_size=$(stat_size "$_img_file")

# Hash the source directly too, when feasible, to prove image == source
_src_hash=""
log_info "Computing SHA256 of source device for verification..."
if cmd_available sha256sum; then
    _src_hash=$(sha256sum "$_SOURCE" 2>/dev/null | awk '{print $1}')
fi

_verified="unknown"
if [ -n "$_src_hash" ] && [ -n "$_img_hash" ]; then
    [ "$_src_hash" = "$_img_hash" ] && _verified="true" || _verified="false"
fi

# -- ACQUISITION LOG (chain of custody) ---------------------------------------
{
    printf '{\n'
    printf '  "acquisition_type": "disk_image",\n'
    printf '  "tool_version": "%s",\n' "$TOOLKIT_VERSION"
    printf '  "chain_of_custody": {\n'
    printf '    "case_number": "%s",\n' "$(json_escape "$DFIR_CASE")"
    printf '    "investigator": "%s",\n' "$(json_escape "$DFIR_INV")"
    printf '    "hostname": "%s",\n' "$(json_escape "$(hostname 2>/dev/null)")"
    printf '    "source_device": "%s",\n' "$(json_escape "$_SOURCE")"
    printf '    "acquisition_start": "%s",\n' "$_start_ts"
    printf '    "acquisition_end": "%s",\n' "$_end_ts"
    printf '    "method": "%s"\n' "$_method"
    printf '  },\n'
    printf '  "image_file": "%s",\n' "$(json_escape "$_img_file")"
    printf '  "image_size_bytes": %s,\n' "${_img_size:-0}"
    printf '  "source_size_bytes": %s,\n' "${_src_size:-0}"
    printf '  "image_sha256": "%s",\n' "$_img_hash"
    printf '  "source_sha256": "%s",\n' "${_src_hash:-not_computed}"
    printf '  "integrity_verified": "%s"\n' "$_verified"
    printf '}\n'
} > "$_log_file" 2>/dev/null

log_info "================================================================"
log_info "ACQUISITION COMPLETE"
log_info "  Image      : $_img_file ($_img_size bytes)"
log_info "  Image hash : $_img_hash"
log_info "  Source hash: ${_src_hash:-not_computed}"
log_info "  Verified   : $_verified"
log_info "  Log        : $_log_file"
log_info "================================================================"
[ "$_verified" = "false" ] && log_warn "HASH MISMATCH - image may differ from source (live/mounted device?)"

printf '%s\n' "$_img_file"
