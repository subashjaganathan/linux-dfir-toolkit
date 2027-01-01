#!/usr/bin/env bash
# =============================================================================
# 29_suspect_files.sh - A copy of every program and script that deserves a malware check
# Linux DFIR Toolkit
#
# A list of names is not enough: the attacker or an update can remove the file before anybody
# looks at it. This step saves the files themselves. It takes
#
#   running      the files of running programs, and scripts named in their command lines
#   autostart    files named by units, cron jobs, start-up scripts, preload lists and hooks
#   finding      files named in the findings of the steps before this one
#
# and leaves out every file that is exactly what its package installed. Temporary folders, web
# scripts and /usr/local/bin are saved in full by 24_raw_files.sh and 26_temp_files.sh.
#
# The copies cannot be executed and end in .suspect. Nothing is run. "hawk case FOLDER" checks
# them with the malware scanner.
# Limits: DFIR_SUSPECT_FILEMB (one file, default 50), DFIR_SUSPECT_MAXMB (all, default 1024).
#
# MITRE: T1204.002, T1543, T1053.003, T1036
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
init_collector "suspect_files"

CAT="suspect_files"
_seq=0
_next() { _seq=$((_seq+1)); _ID=$(printf 'SPF-%03d' "$_seq"); }
_num() { case "$1" in ''|*[!0-9]*) echo "$2" ;; *) echo "$1" ;; esac; }

_NAME="SuspectFiles_${DFIR_CASE}"; _DIR="${DFIR_OUTPUT}/${_NAME}"
mkdir -p "$_DIR" 2>/dev/null
_FILE_MAX=$(( $(_num "${DFIR_SUSPECT_FILEMB:-}" 50) * 1048576 ))
_LEFT=$(( $(_num "${DFIR_SUSPECT_MAXMB:-}" 1024) * 1048576 ))
_free=$(df -Pk "$DFIR_OUTPUT" 2>/dev/null | awk 'NR==2 {print $4}'); _free=$(_num "$_free" 0)
[ "$_free" -gt 0 ] && [ $((_free / 4)) -lt $((_LEFT / 1024)) ] && _LEFT=$((_free / 4 * 1024))
_OUTABS=$(cd "$DFIR_OUTPUT" && pwd -P)

# -- What to look at: reason, tab, path ---------------------------------------------------
_LIST="$_DIR/.list"; : > "$_LIST"
# Reads text and prints every absolute path in it, one per line.
_paths() { tr -s ' \t"'"'"'`;|&<>(){}=,' '\n' | sed 's/\\\/\//\//g; s/\\[nt].*$//' | grep -E '^/[A-Za-z0-9._/@%+:~-]{3,400}$'; }
_say() { awk -v why="$1" '{print why "\t" $0}'; }
log_info "Listing programs that run, start by themselves or stand in a finding..."
if [ -z "${DFIR_ROOT:-}" ]; then
    for _p in /proc/[0-9]*; do
        [ "${_p#/proc/}" = "$$" ] && continue
        _t=$(readlink "$_p/exe" 2>/dev/null) && printf 'running\t%s\n' "$_t"
        tr '\000' '\n' < "$_p/cmdline" 2>/dev/null | head -20 | _paths | _say running
    done >> "$_LIST"
fi
{
    for _d in /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system /usr/local/lib/systemd /run/systemd/transient /etc/systemd/user; do
        _r=$(rp "$_d"); [ -d "$_r" ] && find "$_r" -type f \( -name '*.service' -o -name '*.timer' -o -name '*.path' \) -exec grep -hE '^(Exec|Environment)' {} + 2>/dev/null
    done
    for _f in /etc/crontab /etc/anacrontab /etc/rc.local /etc/rc.d/rc.local /etc/ld.so.preload /etc/profile /etc/bash.bashrc /etc/bashrc /etc/environment; do
        _r=$(rp "$_f"); [ -f "$_r" ] && grep -hvE '^[[:space:]]*#' "$_r" 2>/dev/null
    done
    for _d in /etc/cron.d /var/spool/cron /etc/profile.d /etc/update-motd.d /etc/init.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
        _r=$(rp "$_d"); [ -d "$_r" ] || continue
        find "$_r" -type f -size -1024k -exec grep -hvE '^[[:space:]]*#' {} + 2>/dev/null
        find "$_r" -type f 2>/dev/null | while IFS= read -r _f; do _logical "$_f"; echo; done
    done
} | _paths | sort -u | _say autostart >> "$_LIST"
# The findings of the other steps stand on one line per file. Only suspicious ones count here.
for _f in "$DFIR_OUTPUT"/*_"$(printf '%s' "$DFIR_CASE" | tr -cd '[:alnum:]_-')"_*.json; do
    [ -f "$_f" ] || continue
    case "$_f" in */suspect_files_*) continue ;; esac
    awk 'BEGIN {RS = "\\{\"id\":"} /"is_suspicious":true/ {print}' "$_f" 2>/dev/null
done | _paths | sort -u | _say finding >> "$_LIST"

# -- Judge and copy -----------------------------------------------------------------------
awk -F'\t' '{ if (!($2 in why)) { order[++n] = $2; why[$2] = $1 } else if (index(why[$2], $1) == 0) why[$2] = why[$2] "+" $1 } END { for (i = 1; i <= n && i <= 20000; i++) print why[order[i]] "\t" order[i] }' "$_LIST" > "$_LIST.one"
_looked=$(wc -l < "$_LIST.one" | tr -d ' '); _saved=0; _clean=0; _seen=" "; _large=""; _failed=""
_TSV="$_DIR/suspect_files.tsv"; printf 'saved_as\tsha256\tsize\tmodified\tchanged\towner\tmode\twhy\tpackage\tpath\n' > "$_TSV"
log_info "Checking ${_looked} files against their packages..."
if [ -z "${DFIR_ROOT:-}" ]; then
    { cut -f2- "$_LIST.one"; cut -f2- "$_LIST.one" | while IFS= read -r _path; do [ -L "$_path" ] && readlink -f "$_path"; done; } > "$_LIST.own" 2>/dev/null
    own_preload "$_LIST.own"
fi
while IFS='	' read -r _why _path; do
    _real=$(rp "$_path")
    [ -f "$_real" ] && [ ! -L "$_real" ] || { [ -L "$_real" ] && [ -z "${DFIR_ROOT:-}" ] && _real=$(readlink -f "$_real" 2>/dev/null) && [ -f "$_real" ] && _path="$_real"; } || continue
    case "$_path" in /proc/*|/sys/*|/dev/null) continue ;; "$_OUTABS"/*|"$TOOLKIT_ROOT"/*) continue ;; esac
    case "$_path" in
        # settings, logs and data are evidence of other steps
        *.log|*.conf|*.cfg|*.json|*.xml|*.pid|*.sock|*.db|*.txt|*.service|*.timer|*.socket|*.target|*.crt|*.pem|*.key|*.list|*.gz|*.xz|*.zip|*.journal|/var/log/*|/etc/passwd*|/etc/shadow*|/etc/gshadow*|/etc/group*|*/.ssh/*|/etc/ssh/*) continue ;;
    esac
    _key=$(stat -Lc '%d:%i' "$_real" 2>/dev/null) || continue
    case "$_seen" in *" $_key "*) continue ;; esac
    _seen="${_seen}${_key} "
    # Programs and scripts only. Shell start-up files and cron files have no first line of their own.
    _head=$(head -c 4 "$_real" 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n')
    case "$_head" in
        7f454c46*|2321*|cafebabe*|504b0304*|4d5a*) ;;
        *) case "$_path" in *.sh|*.py|*.pl|*.php*|*.jsp*|*.rb|*.js|*.lua|*.so|*.so.*|*.ko|*.elf|*.pth) ;; *) case "$_why" in *running*) ;; *) continue ;; esac ;; esac ;;
    esac
    _STATE=""; _pkg_state "$_path"
    [ "$_STATE" = clean ] && { _clean=$((_clean + 1)); continue; }
    _size=$(stat -Lc '%s' "$_real" 2>/dev/null); _size=$(_num "$_size" 0); [ "$_size" -gt 0 ] || continue
    if [ "$_size" -gt "$_FILE_MAX" ] || [ "$_size" -gt "$_LEFT" ]; then _large="${_large}${_path} (${_size} bytes)
"; continue; fi
    _tmp="$_DIR/.copy"
    if ! head -c "$_size" "$_real" > "$_tmp" 2>/dev/null || [ ! -s "$_tmp" ]; then _failed="${_failed}${_path}
"; rm -f "$_tmp"; continue; fi
    _sha=$(sha256_file "$_tmp")
    _dst="$(printf '%s' "$_sha" | cut -c1-12)_$(basename "$_path" | tr -c 'A-Za-z0-9._\n-' '_' | cut -c1-60).suspect"
    mv "$_tmp" "$_DIR/$_dst" 2>/dev/null && chmod 600 "$_DIR/$_dst" 2>/dev/null
    _LEFT=$((_LEFT - _size)); _saved=$((_saved + 1))
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "${_NAME}/${_dst}" "$_sha" "$_size" "$(stat -Lc '%y' "$_real" 2>/dev/null)" "$(stat -Lc '%z' "$_real" 2>/dev/null)" "$(stat -Lc '%U:%G' "$_real" 2>/dev/null)" "$(stat -Lc '%a' "$_real" 2>/dev/null)" "$_why" "$_STATE" "$_path" >> "$_TSV"
done < "$_LIST.one"
rm -f "$_LIST" "$_LIST.one" "$_LIST.own"

_next; add_finding "$_ID" "$CAT" "saved" "Files that deserve a malware check: ${_saved} saved of ${_looked} looked at" "false" "info" \
    "$(json_obj list "${_NAME}/suspect_files.tsv" sha256 "$(sha256_file "$_TSV")" as_installed_by_their_package "$_clean" too_large "$_large" not_readable "$_failed" meaning "Files that deserve a check, not files that are proven bad. Programs installed without the package manager are here too.")" "T1204.002"
_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
