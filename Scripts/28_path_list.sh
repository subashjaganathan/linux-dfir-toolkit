#!/usr/bin/env bash
# =============================================================================
# 28_path_list.sh - Every path of your own list (Paths/linux.tsv), by priority
# Linux DFIR Toolkit
#
# The list says where evidence can be on any Linux; this script finds out what is there on this
# computer. Home folders come from the account list, log folders also from the settings of the
# programs (rsyslog, auditd, Apache, nginx, MySQL, PostgreSQL, Docker). Each file is saved once:
# what collectors 16, 24 and 26 have saved already is only counted. For each path the result says
# collected, not here, or why not. Without a list there is nothing to do.
#
# How a path is handled (third column of the list):
#   copy     the files, with their times, in one archive; SHA-256 of each file
#   read     /proc and /sys: read with a time limit, not copied. Done early by 27_path_live.sh
#   compare  program folders: only files that differ from their package, or belong to none
#   never    only named: reading it can block or change the computer
#
# Files with passwords or keys are only listed. With DFIR_SECRETS_PASSWORD they go into one
# encrypted file: openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 -in F.tar.enc | tar -xv
#
# Limits: DFIR_PRIORITY (1 to 3, default 2), DFIR_PATHS_MAXMB (all, default 10240),
# DFIR_PATHS_FILEMB (one file, default 512), DFIR_PATH_SECONDS (one path, default 60).
#
# MITRE: T1005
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
_PART="${DFIR_PATH_PART:-files}"; CAT="path_list"; [ "$_PART" = live ] && CAT="path_live"
init_collector "$CAT"

_LIST_FILE="${DFIR_PATH_LIST:-${TOOLKIT_ROOT}/Paths/linux.tsv}"
_seq=0; _next() { _seq=$((_seq+1)); _ID=$(printf 'PATH-%03d' "$_seq"); }
_num() { case "$1" in ''|*[!0-9]*) echo "$2" ;; *) echo "$1" ;; esac; }
_done() { _output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }; printf '%s\n' "$_output_file"; exit 0; }
if [ ! -s "$_LIST_FILE" ]; then
    log_skip "There is no path list (Paths/linux.tsv)"
    _next; add_finding "$_ID" "$CAT" "no_list" "There is no path list. The other collectors do their own places." "false" "info" "$(json_obj expected "$_LIST_FILE")" ""
    _done
fi

if ! cmd_available find || ! cmd_available xargs; then log_error "The programs find and xargs are missing on this computer, so no path could be searched. Put a static busybox in the Tools folder"; exit 1; fi
_MAXP=$(_num "${DFIR_PRIORITY:-}" 2); _SECS=$(_num "${DFIR_PATH_SECONDS:-}" 60)
_FILE_B=$(( $(_num "${DFIR_PATHS_FILEMB:-}" 512) * 1048576 )); _MAX_KB=$(( $(_num "${DFIR_PATHS_MAXMB:-}" 10240) * 1024 ))
_free=$(df -Pk "$DFIR_OUTPUT" 2>/dev/null | awk 'NR==2 {print $4}'); _free=$(_num "$_free" 0)
[ "$_free" -gt 0 ] && [ $((_free / 2)) -lt "$_MAX_KB" ] && _MAX_KB=$((_free / 2))
_R="${DFIR_ROOT:-}"; _R="${_R%/}"; _BASE="${_R:-/}"
_OUTABS=$(cd "$DFIR_OUTPUT" && pwd -P)
_DIR="${DFIR_OUTPUT}/PathFiles_${DFIR_CASE}"; mkdir -p "$_DIR"
_T="$_DIR/.work_$_PART"; rm -rf "$_T"; mkdir -p "$_T"
_ROWS="${DFIR_OUTPUT}/PATHS_${DFIR_CASE}_${_PART}.tsv"
_TAB=$(printf '\t')
_limit() { if cmd_available timeout; then timeout "$@"; else shift; "$@"; fi; }
# id, priority, status, files, KB, elsewhere, path, what, reason
_row() { printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8" "$(printf '%s' "$9" | tr '\t\n' '  ')" >> "$_ROWS"; }
: > "$_ROWS"
tr -d '\r' < "$_LIST_FILE" | grep -v '^#' > "$_T/list"
# Collecting again: only the lines with a gap.
if [ -n "${DFIR_PATHS_AGAIN:-}" ] && [ -s "$DFIR_PATHS_AGAIN" ]; then
    awk -F '\t' 'NR == FNR { if ($3 == "Failed" || $3 == "Partly" || $3 == "TooLarge") want[$1] = 1; next } $1 in want' "$DFIR_PATHS_AGAIN" "$_T/list" > "$_T/l2"; mv "$_T/l2" "$_T/list"
fi

# =============================================================================
# LIVE PART: /proc and /sys
# =============================================================================
if [ "$_PART" = live ]; then
    log_info "Reading the live paths of the list..."
    _BAD='(^|/)(trace_pipe[^/]*|trace_marker[^/]*|snapshot[^/]*|free_buffer|per_cpu|kmsg|kcore|mem|pagemap|clear_refs|sysrq-trigger|kpage[^/]*|profile|autoprobe|uevent|rescan|remove|reset|delete|unbind|bind|new_id|remove_id|autosuspend[^/]*|config|rom|resource[0-9_a-z]*|vpd|acct|seq_buffer[^/]*)$'
    _MASK='s/^([^=]*([Pp][Aa][Ss][Ss]|[Pp][Ww][Dd]?_|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Kk][Ee][Yy]|[Cc][Rr][Ee][Dd]|[Aa][Uu][Tt][Hh])[^=]*)=.*/\1=[masked]/; s#(://[^:/@]*):[^@/]*@#\1:[masked]@#g'
    # Runs in a shell of its own, so that one stuck file ends with the time limit of its line.
    cat > "$_T/read.sh" <<'R'
flags="$1"; path="$2"; bad="$3"; mask="$4"; n=0
IFS=
show() {
    if [ -L "$1" ]; then printf '===== %s -> %s\n' "$1" "$(readlink "$1" 2>/dev/null)"; return; fi
    [ -f "$1" ] && [ -r "$1" ] || return
    printf '%s\n' "$1" | grep -qE "$bad" && return
    printf '===== %s\n' "$1"
    case "$1" in
        */environ) tr '\000' '\n' < "$1" 2>/dev/null | sed -E "$mask" ;;
        */cmdline) tr '\000' ' ' < "$1" 2>/dev/null; echo ;;
        *) dd if="$1" bs=65536 count=64 iflag=nonblock 2>/dev/null || dd if="$1" bs=65536 count=64 2>/dev/null; echo ;;
    esac
}
for p in $path; do
    [ -e "$p" ] || [ -L "$p" ] || continue
    case "$flags" in
        *F*) p="${p%/}/"
             printf '===== list of %s\n' "$p"; ls -la "$p" 2>/dev/null | head -5000
             case "$p" in */fd/|*/root/|*/task/|*/ns/|*/tracing/) continue ;; esac   # the names are the evidence
             find "$p" -maxdepth 1 \( -type f -o -type l \) 2>/dev/null | head -2000 | while read -r f; do show "$f"; done ;;
        *) show "$p" ;;
    esac
done
R
    _n=0
    while IFS="$_TAB" read -r _id _prio _how _flags _cov _path _what _att; do
        [ "$_how" = read ] || continue
        if [ "$_prio" -gt "$_MAXP" ]; then _row "$_id" "$_prio" NotAsked 0 0 0 "$_path" "$_what" "priority $_prio was not chosen"; continue; fi
        if [ -n "$_R" ]; then _row "$_id" "$_prio" NotHere 0 0 0 "$_path" "$_what" "only on a running computer, this is a disk image"; continue; fi
        _dst="$_DIR/live/${_id}$(printf '%s' "$_path" | tr -c 'A-Za-z0-9\n' '_' | cut -c1-80).txt"; mkdir -p "$_DIR/live"
        _limit "$_SECS" bash "$_T/read.sh" "$_flags" "$_path" "$_BAD" "$_MASK" </dev/null 2>/dev/null | head -c 67108864 > "$_dst"
        _x=${PIPESTATUS[0]}
        _c=$(grep -ac '^===== /' "$_dst"); _kb=$(( ($(stat_size "$_dst") + 1023) / 1024 )); _ls=$(grep -ac '^===== list of ' "$_dst")
        _why=""; _st=Collected
        if [ "$_x" = 124 ]; then _why="stopped after $_SECS seconds"; _st=Partly; elif [ "$_kb" -ge 65536 ]; then _why="only the first 64 MB"; _st=Partly; fi
        if [ $((_c + _ls)) = 0 ]; then
            rm -f "$_dst"; _kb=0
            if [ "$_st" = Partly ]; then _st=Failed
            elif [ -n "$(IFS=; for _q in $_path; do if [ -e "$_q" ]; then echo y; break; fi; done)" ]; then _st=Failed; _why="may not be read$([ "$IS_ROOT" = 1 ] || echo ': needs root')"
            else _st=NotHere; fi
        fi
        _row "$_id" "$_prio" "$_st" "$((_c > 0 ? _c : _ls))" "$_kb" 0 "$_path" "$_what" "$_why"; _n=$((_n + 1))
    done < "$_T/list"
    rm -rf "$_T"
    _next; add_finding "$_ID" "$CAT" "live" "Live paths of the list read: $(awk -F '\t' '$3 == "Collected"' "$_ROWS" | wc -l | tr -d ' ') of ${_n}" "false" "info" "$(json_obj folder "PathFiles_${DFIR_CASE}/live" result "$(basename "$_ROWS")")" "T1005"
    _done
fi

# =============================================================================
# FILES
# =============================================================================
_HOMES=$(awk -F: '$6 ~ /^\// && $6 != "/" && ($3 == 0 || $3 >= 500) && $6 !~ /^\/(nonexistent|dev|proc|run|var\/run|home\/[^\/]+$)/ {print $6}' "$(rp /etc/passwd)" 2>/dev/null | sort -u | grep -v '[*?[]' | head -500)

# Mounted file systems of this computer. Network and FUSE mounts are not entered: they can hang.
_MNT=""; [ -z "$_R" ] && _MNT=$(awk '$3 ~ /^(ext[234]|xfs|btrfs|f2fs|jfs|reiserfs|zfs|tmpfs|ramfs|vfat|exfat|ntfs3?|bcachefs)$/ {print $2}' /proc/mounts 2>/dev/null | while IFS= read -r _m; do printf '%b\n' "$_m"; done | sort -u)

# -- Where the programs of this computer really log ---------------------------------------
_custom() {
    local c="$_R/etc"
    { cat "$c"/rsyslog.conf "$c"/rsyslog.d/*.conf "$c"/syslog.conf 2>/dev/null | sed 's/#.*//; /^[ \t]*\$/d' | awk '{ for (i = 2; i <= NF; i++) { p = $i; sub(/^-/, "", p); sub(/^[Ff]ile="/, "", p); gsub(/[")]/, "", p); if (p ~ /^\/[^ ]+$/ && p !~ /^\/dev\//) print "Log file set in rsyslog\t" p } }'
      cat "$c"/syslog-ng/syslog-ng.conf "$c"/syslog-ng/conf.d/*.conf 2>/dev/null | sed 's/#.*//' | grep -oE 'file\("/[^"]+' | sed 's/^file("/Log file set in syslog-ng\t/'
      awk -F= '/^[ \t]*log_file[ \t]*=/ { gsub(/[ \t]/, "", $2); print "Audit log set in auditd\t" $2 "*" }' "$c"/audit/auditd.conf 2>/dev/null
      cat "$c"/apache2/*.conf "$c"/apache2/*-enabled/* "$c"/httpd/conf/*.conf "$c"/httpd/conf.d/*.conf 2>/dev/null | awk 'tolower($1) ~ /^(customlog|errorlog|transferlog)$/ { p = $2; gsub(/"/, "", p); if (p ~ /^\//) print "Web log set in Apache\t" p "*" }'
      cat "$c"/nginx/nginx.conf "$c"/nginx/conf.d/* "$c"/nginx/sites-enabled/* 2>/dev/null | awk '$1 ~ /^(access_log|error_log)$/ { p = $2; sub(/;$/, "", p); if (p ~ /^\//) print "Web log set in nginx\t" p "*" }'
      cat "$c"/my.cnf "$c"/mysql/*.cnf "$c"/mysql/*.conf.d/*.cnf "$c"/my.cnf.d/*.cnf 2>/dev/null | awk -F= '$1 ~ /^[ \t]*(log[-_]error|general[-_]log[-_]file|slow[-_]query[-_]log[-_]file|log[-_]bin)[ \t]*$/ { gsub(/[ \t"]/, "", $2); if ($2 ~ /^\//) print "Database log set in MySQL\t" $2 "*" }'
      cat "$c"/postgresql/*/*/postgresql.conf "$_R"/var/lib/pgsql/data/postgresql.conf "$_R"/var/lib/pgsql/*/data/postgresql.conf 2>/dev/null | awk -F= "/^[ \t]*log_directory/ { p = \$2; sub(/#.*/, \"\", p); gsub(/[ \t']/, \"\", p); if (p ~ /^\\//) print \"Database log set in PostgreSQL\t\" p \"/\" }"
      sed -n 's/.*"data-root"[ ]*:[ ]*"\([^"]*\)".*/Container logs, folder set in Docker\t\1\/containers\/*\/*-json.log*/p' "$c"/docker/daemon.json 2>/dev/null
    } | sed 's/%[^%]*%/*/g; s/\${[^}]*}/*/g; s/\$[A-Za-z_]*/*/g' | awk -F '\t' '$2 !~ /\|/ && !s[$2]++ { printf "X%03d\t1\tcopy\t%s\t-\t%s\t%s\t-\n", ++n, ($2 ~ /\/$/ ? "F" : "-"), $2, $1 }' | head -200
}
[ -z "${DFIR_PATHS_AGAIN:-}" ] && _custom >> "$_T/list"

# -- What is there: "line number of the row, size, file" -------------------------------------
log_info "Looking for $(wc -l < "$_T/list" | tr -d ' ') paths..."
_printf=0; find "$_T/list" -maxdepth 0 -printf '' 2>/dev/null && _printf=1
_find() { # FOLDER_OR_FILE
    if [ "$_printf" = 1 ]; then find "$@" -xdev -path "$_OUTABS" -prune -o \( -type f -printf '%s\t%p\n' \) -o \( -type l -printf '0\t%p\n' \) 2>>"$_T/err"
    else find "$@" -xdev -path "$_OUTABS" -prune -o \( -type f -o -type l \) -print 2>>"$_T/err" | while IFS= read -r _z; do printf '%s\t%s\n' "$(stat -c %s "$_z" 2>/dev/null || echo 0)" "$_z"; done; fi
}
: > "$_T/found"; : > "$_T/state"; : > "$_T/err"
# Wide paths come last within their priority, so that the exact ones get the credit and the room.
# read stops at the first empty column otherwise: every column of the list has at least a "-".
awk -F '\t' '{ w = ($4 ~ /L/) ? 2 : 0; n = split($6, a, "/"); if (!w && $4 ~ /F/ && n <= 4) w = 1; print $2 "\t" w "\t" NR "\t" $0 }' "$_T/list" | sort -t "$_TAB" -k1,1n -k2,2n -k3,3n | cut -f4- > "$_T/order"
_ln=0
while IFS="$_TAB" read -r _id _prio _how _flags _cov _path _what _att; do
    _ln=$((_ln + 1))
    case "$_how" in read) continue ;; never) printf '%s\tNever\treading it can block or change the computer\n' "$_ln" >> "$_T/state"; continue ;; esac
    if [ "$_prio" -gt "$_MAXP" ]; then printf '%s\tNotAsked\tpriority %s was not chosen\n' "$_ln" "$_prio" >> "$_T/state"; continue; fi
    _pats=("$_path")
    case "$_path" in /home/\**) while IFS= read -r _h; do [ -n "$_h" ] && _pats+=("$_h${_path#/home/\*}"); done <<EOF
$_HOMES
EOF
    ;; esac
    _there=0; _roots=()
    IFS_OLD=$IFS; IFS=
    for _p in "${_pats[@]}"; do for _f in "$_R"$_p; do
        if [ ! -e "$_f" ] && [ ! -L "$_f" ]; then continue; fi
        _there=1
        # /bin, /var/run and others can be links to the real folder.
        if [ -L "${_f%/}" ] && [ -d "$_f" ] && [ -z "$_R" ]; then _f=$(readlink -f "${_f%/}"); fi
        _roots+=("$_f")
        if [ -n "$_MNT" ] && [ -d "$_f" ]; then
            while read -r _m; do case "$_m" in "${_f%/}"/*) _roots+=("$_m") ;; esac; done <<EOF
$_MNT
EOF
        fi
    done; done
    IFS=$IFS_OLD
    if [ "$_there" = 0 ]; then
        # "Not here" is only true if the folder above may be read.
        _up=$(dirname "${_path%%[*?]*}x"); [ -e "$_R$_up" ] && [ ! -x "$_R$_up" ] && printf '%s\tFailed\tthe folder above may not be read%s\n' "$_ln" "$([ "$IS_ROOT" = 1 ] || echo ': needs root')" >> "$_T/state"
        continue
    fi
    export -f _find; export _printf _OUTABS _T
    _errs=$(wc -c < "$_T/err" 2>/dev/null | tr -d ' ')
    _limit "$_SECS" bash -c '_find "$@"' _ "${_roots[@]}" </dev/null > "$_T/one"; _x=$?
    awk -v n="$_ln" 'BEGIN { FS = OFS = "\t" } NF == 2 { print n, $0 }' "$_T/one" >> "$_T/found"
    _st=There; _why=""
    if [ "$_x" = 124 ]; then _st=Cut; _why="the search stopped after $_SECS seconds"
    elif [ "$(wc -c < "$_T/err" | tr -d ' ')" != "${_errs:-0}" ] && [ "$IS_ROOT" != 1 ]; then _st=Cut; _why="a part may not be read: needs root"; fi
    printf '%s\t%s\t%s\n' "$_ln" "$_st" "$_why" >> "$_T/state"
done < "$_T/order"

# -- Program folders: only what differs from its package, or belongs to none --------------------
_pkg=0
if awk -F '\t' -v m="$_MAXP" '$3 == "compare" && $2 <= m { f = 1 } END { exit !f }' "$_T/list"; then
    log_info "Comparing program folders with their packages (this takes some minutes)..."
    _dc="chroot $_R/"; [ -z "$_R" ] && _dc=""
    if [ -d "$_R/var/lib/dpkg/info" ]; then
        _pkg=1; cat "$_R"/var/lib/dpkg/info/*.list > "$_T/owned" 2>/dev/null
        [ -z "$_R" ] && cmd_available dpkg && _limit 600 dpkg --verify > "$DFIR_OUTPUT/package_check_${DFIR_CASE}.txt" 2>&1
    elif [ -z "$_R" ] && cmd_available rpm && rpm -qa >/dev/null 2>&1; then
        _pkg=1; rpm -qal > "$_T/owned" 2>/dev/null; _limit 900 rpm -Va > "$DFIR_OUTPUT/package_check_${DFIR_CASE}.txt" 2>&1
    elif [ -z "$_R" ] && cmd_available apk; then _pkg=1; apk info -qL $(apk info -q) 2>/dev/null | sed 's#^#/#' > "$_T/owned"; apk audit --system > "$DFIR_OUTPUT/package_check_${DFIR_CASE}.txt" 2>&1
    elif [ -z "$_R" ] && cmd_available pacman; then _pkg=1; pacman -Qlq > "$_T/owned" 2>/dev/null; pacman -Qkk > "$DFIR_OUTPUT/package_check_${DFIR_CASE}.txt" 2>&1; fi
    # Size, content or missing in the check = differs. /bin and /usr/bin can be the same folder.
    [ -s "$DFIR_OUTPUT/package_check_${DFIR_CASE}.txt" ] && awk '/^(..5|missing|[AXU] |M )/ { p = $NF; if (p !~ /^\//) p = "/" p; print p }' "$DFIR_OUTPUT/package_check_${DFIR_CASE}.txt" > "$_T/differ"
    touch "$_T/owned" "$_T/differ"
    awk -F '\t' -v root="$_R" -v pkg="$_pkg" '
        function key(p) { if (root != "" && index(p, root) == 1) p = substr(p, length(root) + 1); sub(/^\/usr\/(bin|sbin|lib|lib32|lib64|libx32)\//, "/&", p); sub(/^\/\/usr/, "", p); return p }
        FILENAME == ARGV[1] { own[key($0)] = 1; next } FILENAME == ARGV[2] { dif[key($0)] = 1; next }
        FILENAME == ARGV[3] { if ($3 == "compare") cmp[FNR] = 1; next }
        !($1 in cmp) { print; next }
        { k = key($3); if (pkg == 1 && (k in own) && !(k in dif)) same[$1]++; else if (k ~ /\.py[co]$/ || k ~ /\/(mime|locale|icons)\/|\.cache$/) same[$1]++; else print }
        END { for (n in same) print n "\t" same[n] > "'"$_T"'/same" }' "$_T/owned" "$_T/differ" "$_T/order" "$_T/found" > "$_T/f2"; mv "$_T/f2" "$_T/found"
fi
touch "$_T/same"

# -- Already saved by other collectors ------------------------------------------------------
{ for _a in "$DFIR_OUTPUT"/RawFiles_"$DFIR_CASE"*/raw_files_*.tar.gz; do [ -s "$_a" ] && tar -tzf "$_a" 2>/dev/null | sed 's#^#24_26\t/#'; done
  [ -s "$DFIR_OUTPUT/RawLogs_${DFIR_CASE}/var_log_${DFIR_CASE}.tar.gz" ] && tar -tzf "$DFIR_OUTPUT/RawLogs_${DFIR_CASE}/var_log_${DFIR_CASE}.tar.gz" 2>/dev/null | sed 's#^#16\t/#'
  [ -s "$DFIR_OUTPUT/RawLogs_${DFIR_CASE}/external_logs_inventory_${DFIR_CASE}.txt" ] && sed -E 's/^[^ ]+  [0-9]+  /16\t/' "$DFIR_OUTPUT/RawLogs_${DFIR_CASE}/external_logs_inventory_${DFIR_CASE}.txt"; } > "$_T/had"
# Collecting again: what the first collection saved, and what has not changed since, is not copied twice.
if [ -n "${DFIR_PATHS_BEFORE:-}" ]; then
    { cat "$DFIR_PATHS_BEFORE"/PathFiles_*/earlier_files.tsv 2>/dev/null
      cat "$DFIR_PATHS_BEFORE"/PathFiles_*/path_files_inventory.tsv 2>/dev/null | awk -F '\t' '$8 ~ /^[0-9a-f]+$/ && length($8) == 64 { print $2 "\t" $3 "\t" $9 }'; } | sort -u > "$_DIR/earlier_files.tsv"
    ( cd "$_BASE" && cut -f3- "$_DIR/earlier_files.tsv" | sed 's#^/##' | tr '\n' '\000' | xargs -0 stat -c '%s	%y	/%n' -- 2>/dev/null ) |
        awk -F '\t' 'NR == FNR { was[$0] = 1; next } ($0 in was) { print "first\t" $3 }' "$_DIR/earlier_files.tsv" - >> "$_T/had"
fi

# -- Secrets: the lines marked S, and names that always are ------------------------------------
_SECRET='(^|/)etc/(g?shadow|security/opasswd|krb5\.keytab|sssd/|ssl/private/|pki/tls/private/|wireguard/|openvpn/.*\.(key|ovpn|p12)|ppp/(chap|pap)-secrets|ipsec\.secrets|NetworkManager/system-connections/|wpa_supplicant/|netplan/|rndc\.key|bind/.*\.key|letsencrypt/(archive|live|keys|accounts)/|ssh/ssh_host_[^/]*key)|\.(p12|pfx|jks|kdbx|keytab|ppk)(\.copy)?$|(^|/)(id_(rsa|dsa|ecdsa|ed25519)[^/.]*|\.netrc|\.pgpass|\.git-credentials|\.my\.cnf|\.vault-token)$|/\.(gnupg|aws|azure|kube|password-store)/|/\.docker/config\.json$|/(\.credentials\.json|oauth_creds\.json|\.claude\.json|claude_desktop_config\.json|mcp_config\.json|\.?mcp\.json)$|/\.(claude|gemini)/settings[^/]*\.json$|/\.codex/(auth\.json|config\.toml)$|/keyrings/|/user-data|/\.config/(gcloud|rclone|filezilla)/|krb5cc_|/var/lib/cloud/.*/(obj\.pkl|sem/)|(^|/)run/(secrets|credentials|keys)/|/((Login|Web) Data[^/]*|logins[^/]*\.json|key[34]\.db[^/]*)$|kubernetes/(pki/.*\.key|.*\.conf)$'
# Marked in the list, but not secret as a whole: the rules above pick the keys out of them.
# Handed to awk as text: [.] and [*], because awk drops the backslash of \. and \*.
_WIDE='^/(etc/ssl|home/[*]/[.]ssh|root/[.]ssh|var/log/.*|home/[*]/[.]docker)/?$|[.]pub$|[.]log$'
awk -F '\t' -v w="$_WIDE" '$4 ~ /S/ && $6 !~ w { p = $6; f = (p ~ /\/$/ || $4 ~ /F/); sub(/\/$/, "", p); gsub(/[.+(){}|^$\[\]\\]/, "\\\\&", p); gsub(/\*/, "[^/]*", p); gsub(/\?/, "[^/]", p); print "^" p (f ? "(/|$)" : "$") }' "$_T/order" > "$_T/secre"
[ -s "$_T/secre" ] || printf '%s\n' '^$' > "$_T/secre"
cut -f3- "$_T/found" | awk -v r="$_R" '!s[$0]++ { print (r != "" && index($0, r "/") == 1) ? substr($0, length(r) + 1) : $0 }' > "$_T/names"
{ grep -E "$_SECRET" "$_T/names"; grep -E -f "$_T/secre" "$_T/names"; } | sort -u > "$_T/secret"
# Files with a private key inside, whatever their name is. Program folders and large files are not searched.
( cd "$_BASE" && awk -F '\t' -v r="$_R" '$2 > 60 && $2 < 262144 { p = (r != "" && index($3, r "/") == 1) ? substr($3, length(r) + 1) : $3; if (p !~ /^\/(usr|bin|sbin|lib)/ && !s[p]++) print substr(p, 2) }' "$_T/found" | tr '\n' '\000' | _limit 300 xargs -0 grep -lIsE -e '-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY( BLOCK)?-----|PuTTY-User-Key-File' -- 2>/dev/null ) | sed 's#^#/#' >> "$_T/secret"

# -- Decide for each file, in the order of the list --------------------------------------------
# want: files to copy; seal: secrets; counts per row. Within a priority the files up to 1 MB come first:
# with little room a few large logs must not push out many small files.
awk -F '\t' 'FILENAME == ARGV[1] { prio[FNR] = $2; next } { print prio[$1] "\t" ($2 > 1048576) "\t" $0 }' "$_T/order" "$_T/found" | sort -t "$_TAB" -k1,1n -k2,2n -k3,3n -s | cut -f3- > "$_T/f2"; mv "$_T/f2" "$_T/found"
awk -F '\t' -v root="$_R" -v fmax="$_FILE_B" -v max="$_MAX_KB" -v dir="$_T" '
    FILENAME == ARGV[1] { had[$2] = $1; next }
    FILENAME == ARGV[2] { sec[$0] = 1; next }
    FILENAME == ARGV[3] { prio[FNR] = $2; next }
    { n = $1; b = $2; p = substr($0, length($1) + length($2) + 3); if (root != "" && index(p, root "/") == 1) p = substr(p, length(root) + 1)
      if (n != now) { now = n; left = max * 1024 - total; cap = (prio[n] == 1) ? left : left / 3; mine = 0 }
      if (p in had) { e[n]++; next }
      if (p in mineof) { if (mineof[p] == n) next; if (mineof[p] == "S") s[n]++; else if (mineof[p] == "B") big[n]++; else e[n]++; next }
      if (p in sec) { mineof[p] = "S"; s[n]++; print substr(p, 2) > (dir "/seal"); next }
      if (b > fmax || mine + b > cap) { big[n]++; bb[n] += b; if (b > fmax) mineof[p] = "B"; if (nb++ < 5000) print b "\t" p > (dir "/toolarge"); next }
      mineof[p] = n; mine += b; total += b; print n "\t" b "\t" substr(p, 2) > (dir "/want") }
    END { for (i = 1; i in prio; i++) print i "\t" e[i] + 0 "\t" s[i] + 0 "\t" big[i] + 0 "\t" bb[i] + 0 > (dir "/counts") }' "$_T/had" "$_T/secret" "$_T/order" "$_T/found"
touch "$_T/want" "$_T/seal" "$_T/toolarge" "$_T/counts"

# -- Copy --------------------------------------------------------------------------------------
_want=$(wc -l < "$_T/want" | tr -d ' ')
log_info "Copying ${_want} files that no other collector has saved..."
_tar="$_DIR/path_files_${DFIR_CASE}.tar.gz"; _opt=(); _gnu=0
tar --version 2>/dev/null | grep -q GNU && {
    _gnu=1; _opt=(--ignore-failed-read --no-recursion --verbatim-files-from --warning=no-file-changed --sparse)
    [ "$IS_ROOT" = "1" ] && tar -cf /dev/null --atime-preserve=system /etc/passwd 2>/dev/null && _opt+=(--atime-preserve=system)
}
_inv="$_DIR/path_files_inventory.tsv"; printf 'row\tsize\tmodified\tchanged\taccessed\towner\tmode\tsha256\tname\n' > "$_inv"
: > "$_T/got"; : > "$_T/sha"; : > "$_T/gone"
if [ "$_want" -gt 0 ] && cmd_available tar; then
    cut -f3- "$_T/want" > "$_T/names2"
    # The times are written down before the files are read.
    ( cd "$_BASE" && tr '\n' '\000' < "$_T/names2" | xargs -0 stat -c '%n	%y	%z	%x	%U:%G	%a' -- 2>/dev/null ) > "$_T/stat"
    tar -czf "$_tar" -C "$_BASE" ${_opt[@]+"${_opt[@]}"} -T "$_T/names2" 2>"$_T/tarerr" || true
    # SHA-256 of what is in the archive, so the disk is read only once.
    if cmd_available python3; then
        python3 -IB - "$_tar" > "$_T/sha" 2>/dev/null <<'P'
import hashlib, sys, tarfile
out = open(1, "w", encoding="utf-8", errors="surrogateescape", newline="\n")
with tarfile.open(sys.argv[1], "r|gz", errorlevel=0, encoding="utf-8", errors="surrogateescape") as t:
    for m in t:
        h = "-"
        if m.isfile():
            d = hashlib.sha256(); f = t.extractfile(m)
            for b in iter(lambda: f.read(1 << 20), b""):
                d.update(b)
            h = d.hexdigest()
        elif not (m.issym() or m.islnk()):
            continue
        out.write(h + "\t" + m.name + "\n")
out.flush()
P
    fi
    if [ ! -s "$_T/sha" ] && [ "$_gnu" = 1 ]; then
        tar -xzf "$_tar" --to-command='printf "%s\t%s\n" "$(sha256sum | cut -c1-64)" "$TAR_FILENAME"' > "$_T/sha" 2>/dev/null
        cut -f2- "$_T/sha" > "$_T/hashed"; tar --quoting-style=literal -tzf "$_tar" 2>/dev/null | grep -vxFf "$_T/hashed" | sed 's/^/-\t/' >> "$_T/sha"
    elif [ ! -s "$_T/sha" ]; then
        # A small tar (BusyBox) without Python: the files themselves are read a second time.
        ( cd "$_BASE" && tr '\n' '\000' < "$_T/names2" | xargs -0 sha256sum 2>/dev/null ) | sed -E 's/^\\?([0-9a-f]{64}) [ *]/\1\t/' > "$_T/hashed"
        tar -tzf "$_tar" 2>/dev/null | awk -F '\t' 'FILENAME == ARGV[1] { h[$2] = $1; next } { print (($0 in h) ? h[$0] : "-") "\t" $0 }' "$_T/hashed" - > "$_T/sha"
    fi
    # Files of running programs come and go. What is gone by now is not a gap.
    awk -F '\t' 'FILENAME == ARGV[1] { sha[$2] = 1; next } !($3 in sha) { print $3 }' "$_T/sha" "$_T/want" | while IFS= read -r _f; do [ -e "$_BASE/$_f" ] || [ -L "$_BASE/$_f" ] || printf '%s\n' "$_f"; done > "$_T/gone"
    awk -F '\t' 'BEGIN { OFS = "\t" }
        FILENAME == ARGV[4] { gone[$0] = 1; next }
        FILENAME == ARGV[1] { sha[$2] = $1; next } FILENAME == ARGV[2] { t[$1] = $2 OFS $3 OFS $4 OFS $5 OFS $6; next }
        FILENAME == ARGV[3] { id[FNR] = $1; next }
        ($3 in sha) { print id[$1], $2, t[$3], sha[$3], "/" $3; next } { print id[$1], $2, t[$3], (($3 in gone) ? "GONE" : "NOT READ"), "/" $3 }' "$_T/sha" "$_T/stat" "$_T/order" "$_T/gone" "$_T/want" >> "$_inv"
fi
awk -F '\t' 'FILENAME == ARGV[1] { sha[$2] = 1; next } FILENAME == ARGV[2] { gone[$0] = 1; next } { if ($3 in sha) { ok[$1]++; kb[$1] += $2 } else if (!($3 in gone)) bad[$1]++; seen[$1] = 1 } END { for (n in seen) print n "\t" ok[n] + 0 "\t" int((kb[n] + 1023) / 1024) "\t" bad[n] + 0 }' "$_T/sha" "$_T/gone" "$_T/want" > "$_T/got"

# -- Secrets: listed, or encrypted ------------------------------------------------------------------
cat "$DFIR_OUTPUT"/RawFiles_"$DFIR_CASE"*/left_out_secrets.txt >> "$_T/seal" 2>/dev/null
sort -u "$_T/seal" | grep . > "$_DIR/left_out_secrets.txt"
_ns=$(wc -l < "$_DIR/left_out_secrets.txt" | tr -d ' '); _sealed=0; _snote="only listed: may hold passwords or keys"
if [ -n "${DFIR_SECRETS_PASSWORD:-}" ] && [ "$_ns" -gt 0 ]; then
    _box="${DFIR_OUTPUT}/Sensitive_Files_${DFIR_CASE}.tar.enc"
    if ! cmd_available openssl || ! openssl enc -aes-256-cbc -pbkdf2 -iter 1 -k x -in /dev/null >/dev/null 2>&1; then
        _snote="only listed: this computer has no openssl 1.1.1 or later to encrypt them"; log_warn "Files with passwords were only listed: openssl 1.1.1 or later is needed to encrypt them"
    else
        tar -cf - -C "$_BASE" ${_opt[@]+"${_opt[@]}"} -T "$_DIR/left_out_secrets.txt" 2>/dev/null | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 -pass env:DFIR_SECRETS_PASSWORD -out "$_box" 2>/dev/null
        if [ "${PIPESTATUS[1]}" = 0 ] && [ -s "$_box" ]; then _sealed=1; _snote="in the encrypted file $(basename "$_box")"
        else rm -f "$_box"; _snote="could not be encrypted, only listed"; log_warn "Files with passwords could not be encrypted, they were only listed"; fi
    fi
fi

# -- Logs that are on no list -------------------------------------------------------------------------
_others=""; _no=0
if [ "$_MAXP" -ge 2 ] && [ -z "${DFIR_PATHS_AGAIN:-}" ]; then
    log_info "Looking for logs that are on no list..."
    _others="${DFIR_OUTPUT}/OTHER_LOGS_${DFIR_CASE}.tsv"
    { printf '/\n'; [ -n "$_MNT" ] && printf '%s\n' "$_MNT"; } | sort -u | while IFS= read -r _m; do
        _limit 180 find "$_R$_m" -xdev \( -path "$_OUTABS" -o -path '/proc' -o -path '/sys' \) -prune -o -type f \( -name '*.log' -o -name '*.log.*' -o -name '*.log-*' -o -name '*.journal' -o -name '*_log' -o -name '*.evtx' \) -print 2>/dev/null
    done | awk -v r="$_R" '{ if (r != "" && index($0, r "/") == 1) $0 = substr($0, length(r) + 1); sub(/^\/\//, "/") } !s[$0]++' | head -100000 > "$_T/logs"
    awk -F '\t' 'FILENAME == ARGV[1] { had["/" $2] = 1; next } FILENAME == ARGV[2] { had[$2] = 1; next } !($0 in had)' "$_T/sha" "$_T/had" "$_T/logs" > "$_T/logs2"
    { printf 'size\tmodified\tpath\n'; ( cd "$_BASE" && sed 's#^/##' "$_T/logs2" | tr '\n' '\000' | xargs -0 stat -c '%s	%y	/%n' -- 2>/dev/null ); } > "$_others"
    _no=$(( $(wc -l < "$_others") - 1 ))
fi

# -- One result for each line of the list ----------------------------------------------------------------
awk -F '\t' -v snote="$_snote" -v sealed="$_sealed" 'BEGIN { OFS = "\t" }
    FILENAME == ARGV[1] { st[$1] = $2; why[$1] = $3; next }
    FILENAME == ARGV[2] { e[$1] = $2; s[$1] = $3; b[$1] = $4; bb[$1] = $5; next }
    FILENAME == ARGV[3] { ok[$1] = $2; kb[$1] = $3; bad[$1] = $4; next }
    FILENAME == ARGV[4] { same[$1] = $2; next }
    $3 == "read" { next }
    { n = FNR; r = why[n]; have = ok[n] + e[n] + same[n] + (sealed ? s[n] : 0)
      if (st[n] == "Never" || st[n] == "NotAsked" || st[n] == "Failed") x = st[n]
      else if (st[n] == "") x = "NotHere"
      else {
          cut = (st[n] == "Cut") || bad[n]
          if (bad[n]) r = r (r ? "; " : "") bad[n] " file(s) could not be read"
          if (b[n]) r = r (r ? "; " : "") b[n] " file(s) over the size limits, " int(bb[n] / 1048576) " MB"
          if (same[n]) r = r (r ? "; " : "") same[n] " file(s) are as their package delivered them, not copied"
          if (s[n]) r = r (r ? "; " : "") s[n] " file(s) " snote
          if (e[n]) r = r (r ? "; " : "") e[n] " file(s) already saved for another line, by another collector or in the first collection"
          x = have ? ((cut || b[n]) ? "Partly" : "Collected") : cut ? "Failed" : b[n] ? "TooLarge" : s[n] ? "LeftOut" : "Empty"
      }
      print $1, $2, x, ok[n] + same[n] + 0, kb[n] + 0, e[n] + 0, $6, $7, r }' "$_T/state" "$_T/counts" "$_T/got" "$_T/same" "$_T/order" >> "$_ROWS"
cp "$_T/toolarge" "$_DIR/too_large.tsv"

_sum=$(awk -F '\t' '{ n[$3]++ } END { for (k in n) printf "%s %d, ", k, n[k] }' "$_ROWS" | sed 's/, $//')
_next; add_finding "$_ID" "$CAT" "paths" "Paths of the list: ${_sum}" "false" "info" "$(json_obj result "$(basename "$_ROWS")" priority "$_MAXP" list_sha256 "$(sha256_file "$_LIST_FILE")" other_logs "$_no")" "T1005"
if [ -s "$_tar" ]; then _next; add_finding "$_ID" "$CAT" "archive" "Files of the list saved: $(wc -l < "$_T/sha" | tr -d ' ') of ${_want}" "false" "info" "$(json_obj archive "PathFiles_${DFIR_CASE}/$(basename "$_tar")" sha256 "$(sha256_file "$_tar")" inventory "PathFiles_${DFIR_CASE}/path_files_inventory.tsv" not_readable "$(head -20 "$_T/tarerr" 2>/dev/null)")" "T1005"; fi
[ "$_ns" -gt 0 ] && { _next; add_finding "$_ID" "$CAT" "secrets" "${_ns} file(s) that may hold passwords or keys: ${_snote}" "false" "info" "$(json_obj list "PathFiles_${DFIR_CASE}/left_out_secrets.txt")" ""; }
_nf=$(awk -F '\t' '$3 == "Failed" || $3 == "Partly"' "$_ROWS" | wc -l | tr -d ' ')
[ "$_nf" -gt 0 ] && log_warn "Path list: ${_nf} place(s) could not be read in full. The page COLLECTION_PATHS has the reason for each."
rm -rf "$_T"
_done
