#!/usr/bin/env bash
# =============================================================================
# 25_deleted_files.sh - Files deleted from the disk: names, times and content
# Linux DFIR Toolkit
#
# ext2, ext3 and ext4: older copies of the file entries are still in the journal. They give the
# name, size, times and place of lately deleted files. What is still free on the disk is read back.
# XFS, Btrfs and others: not possible while the machine runs. The finding says so; take a disk image
# (Tools/disk_acquire.sh).
#
# States: whole, part (rest filled with zeros), overwritten, not recovered, not tried (limits).
# Recovered files are saved without the right to execute and with the ending .deleted.
# On the disk that holds the output nothing is saved, because saving would overwrite other deleted
# files there. DFIR_RECOVER_SAME_VOLUME=1 overrides that. DFIR_RECOVER=0 lists only.
# Limits: DFIR_RECOVER_FILES (5000), DFIR_RECOVER_FILEMB (100), DFIR_RECOVER_MAXMB (2048).
#
# Reads the disk only. Needs root and python3.
# MITRE: T1070.004
# =============================================================================

set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TOOLKIT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
. "${TOOLKIT_ROOT}/Tools/lib_common.sh"
. "${TOOLKIT_ROOT}/Tools/lib_detect.sh"

_ARG_CASE=""; _ARG_INV=""; _ARG_OUTPUT=""
while [ $# -gt 0 ]; do
    case "$1" in
        --case)           _ARG_CASE="${2:-}";   shift; [ $# -gt 0 ] && shift ;;
        --case=*)         _ARG_CASE="${1#*=}";  shift   ;;
        --investigator)   _ARG_INV="${2:-}";    shift; [ $# -gt 0 ] && shift ;;
        --investigator=*) _ARG_INV="${1#*=}";   shift   ;;
        --output)         _ARG_OUTPUT="${2:-}"; shift; [ $# -gt 0 ] && shift ;;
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
init_collector "deleted_files"

CAT="deleted_files"
_seq=0
_next() { _seq=$((_seq+1)); _ID=$(printf 'DEL-%03d' "$_seq"); }
_num() { case "$1" in ''|*[!0-9]*) echo "$2" ;; *) echo "$1" ;; esac; }

_py=$(python_cmd)
_DIR="${DFIR_OUTPUT}/DeletedFiles_${DFIR_CASE}"
_R="${DFIR_ROOT:-}"; _R="${_R%/}"
_out_dev=$(stat -c '%d' "$DFIR_OUTPUT" 2>/dev/null)
_left=$(_num "${DFIR_RECOVER_MAXMB:-}" 2048)
_free=$(df -Pm "$DFIR_OUTPUT" 2>/dev/null | awk 'NR==2 {print $4}'); _free=$(_num "$_free" 0)
[ "$_free" -gt 0 ] && [ $((_free / 2)) -lt "$_left" ] && _left=$((_free / 2))
_seen=" "; _any=0

while read -r _dev _mnt _type; do
    case "$_type" in ext2|ext3|ext4|xfs|btrfs|jfs|reiserfs|f2fs|zfs) ;; *) continue ;; esac
    _mnt=$(printf '%b' "$_mnt")
    if [ -n "$_R" ]; then case "$_mnt/" in "$(cd "$_R" && pwd -P)/"*) ;; *) continue ;; esac; fi
    _st=$(stat -c '%d' "$_mnt" 2>/dev/null); [ -n "$_st" ] || continue
    case "$_seen" in *" $_dev "*) continue ;; esac
    _seen="${_seen}${_dev} "; _any=1
    # Some systems name the root disk /dev/root, which does not exist.
    if [ ! -b "$_dev" ]; then
        _real=$(basename "$(readlink -f "/sys/dev/block/$((_st >> 8 & 0xfff)):$((_st & 0xff | _st >> 12 & 0xfff00))" 2>/dev/null)")
        [ -b "/dev/$_real" ] && _dev="/dev/$_real"
    fi
    case "$_type" in ext*) ;; *)
        _next; add_finding "$_ID" "$CAT" "not_supported" "Deleted files on ${_mnt} cannot be recovered from a running ${_type} disk" "false" "info" \
            "$(json_obj device "$_dev" what_to_do "Take a full image with Tools/disk_acquire.sh and use a carving tool such as PhotoRec on it.")" "T1070.004"; continue ;;
    esac
    if [ "$IS_ROOT" != "1" ] || [ -z "$_py" ] || [ ! -r "$_dev" ]; then
        _why="root rights are needed"; [ -z "$_py" ] && _why="python3 is not installed"; [ "$IS_ROOT" = "1" ] && [ -n "$_py" ] && _why="the device cannot be read (container?)"
        _next; add_finding "$_ID" "$CAT" "not_checked" "Deleted files on ${_mnt} were not checked: ${_why}" "false" "info" "$(json_obj device "$_dev")" "T1070.004"; continue
    fi
    log_info "Looking for deleted files on ${_mnt} (${_dev})..."
    _name=$(printf '%s' "$_dev" | sed 's#^/dev/##' | tr -c 'A-Za-z0-9._-' '_'); _to="$_DIR/$_name"
    mkdir -p "$_to"; _only=""; _note=""
    if [ "${DFIR_RECOVER:-1}" = "0" ]; then _only="--list-only"; _note="listed only (DFIR_RECOVER=0)"
    elif [ "$_st" = "$_out_dev" ] && [ "${DFIR_RECOVER_SAME_VOLUME:-0}" != "1" ]; then _only="--list-only"; _note="listed only: the evidence is saved on this disk, and saving more would overwrite deleted files. Collect to another disk to recover them."; fi
    # shellcheck disable=SC2086
    if _json=$("$_py" -IB "${TOOLKIT_ROOT}/Tools/ext_recover.py" "$_dev" "$_to" --files "$(_num "${DFIR_RECOVER_FILES:-}" 5000)" --file-mb "$(_num "${DFIR_RECOVER_FILEMB:-}" 100)" --max-mb "$_left" $_only 2>"$_to/error.txt"); then
        rm -f "$_to/error.txt"
        _sum=$(printf '%s' "$_json" | sed -n 's/^{"journal_copies": \([0-9]*\), "deleted": \([0-9]*\), "whole": \([0-9]*\), "part": \([0-9]*\), "gone": \([0-9]*\), "not_tried": \([0-9]*\), "saved_mb": \([0-9]*\).*/\2 \3 \4 \7/p')
        read -r _d _w _p _mb <<EOF2
$_sum
EOF2
        _left=$((_left - _mb)); [ "$_left" -lt 0 ] && _left=0
        _next; add_finding "$_ID" "$CAT" "deleted_files" "Deleted files on ${_mnt}: ${_d} found in the journal, ${_w} recovered whole, ${_p} in part" "false" "info" \
            "{\"device\":\"$(json_escape "$_dev")\",\"mount\":\"$(json_escape "$_mnt")\",\"note\":\"$(json_escape "$_note")\",\"folder\":\"$(json_escape "DeletedFiles_${DFIR_CASE}/${_name}")\",\"limits_of_this\":\"Only files whose entry is still in the journal. A whole file can hold later data if its space was used in between.\",\"result\":${_json}}" "T1070.004"
    else
        _next; add_finding "$_ID" "$CAT" "not_checked" "Deleted files on ${_mnt} were not checked: $(head -c 200 "$_to/error.txt" | tail -1)" "false" "info" "$(json_obj device "$_dev")" "T1070.004"
    fi
done <<EOF
$(awk '{print $1, $2, $3}' /proc/mounts 2>/dev/null)
EOF
if [ "$_any" = 0 ]; then
    _next; add_finding "$_ID" "$CAT" "not_checked" "No disk file system was found to look for deleted files$([ -n "$_R" ] && printf ' (mount the image itself below the --root folder, not a copy of the files)')" "false" "info" '{}' "T1070.004"
fi

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
