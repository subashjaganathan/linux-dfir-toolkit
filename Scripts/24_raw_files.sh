#!/usr/bin/env bash
# =============================================================================
# 24_raw_files.sh - The original files behind the evidence, in one archive
# Linux DFIR Toolkit
#
# Other collectors read these places and write down what they found. This one keeps the files:
# /etc, systemd units (also the ones made at run time), cron and at jobs, start-up files, histories
# and trash of every user, temporary folders, package lists and scripts, local programs, container
# settings and logs, crash dumps, boot settings and web scripts.
#
# Never copied: password hashes, private keys, saved passwords and mail. What was left out is listed.
# Reading keeps the access times where tar can do that.
#
# Limits: DFIR_RAW_FILEMB (one file, default 50), DFIR_RAW_MAXMB (all, default 4096).
# DFIR_COPY_SWAP=1 also copies swap space. It holds pieces of memory and can be very large.
#
# Honors DFIR_ROOT (collect.sh --root) for dead-disk triage.
#
# MITRE: T1005, T1543, T1053, T1546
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
# 26_temp_files.sh starts this script with DFIR_RAW_PART=temp, early in the collection.
_PART="${DFIR_RAW_PART:-all}"; _SUB=""; CAT="raw_files"
[ "$_PART" = temp ] && { _SUB="_temp"; CAT="temp_files"; }
init_collector "$CAT"

_seq=0
_next() { _seq=$((_seq+1)); _ID=$(printf 'RAW-%03d' "$_seq"); }
_num() { case "$1" in ''|*[!0-9]*) echo "$2" ;; *) echo "$1" ;; esac; }

_DIR="${DFIR_OUTPUT}/RawFiles_${DFIR_CASE}${_SUB}"
_HAVE_TEMP="${DFIR_OUTPUT}/RawFiles_${DFIR_CASE}_temp/raw_files_${DFIR_CASE}_temp.tar.gz"
mkdir -p "$_DIR" 2>/dev/null
_FILE_MB=$(_num "${DFIR_RAW_FILEMB:-}" 50)
_MAX_KB=$(( $(_num "${DFIR_RAW_MAXMB:-}" 4096) * 1024 ))
_free=$(df -Pk "$DFIR_OUTPUT" 2>/dev/null | awk 'NR==2 {print $4}'); _free=$(_num "$_free" 0)
[ "$_free" -gt 0 ] && [ $((_free / 2)) -lt "$_MAX_KB" ] && _MAX_KB=$((_free / 2))
_R="${DFIR_ROOT:-}"; _R="${_R%/}"; _BASE="${_R:-/}"
_OUTABS=$(cd "$DFIR_OUTPUT" && pwd -P)

_HOMES=$(awk -F: '$6 ~ /^\// && $6 != "/" && ($3 == 0 || $3 >= 500) && $6 !~ /^\/(nonexistent|dev|proc|run|var\/run)/ {print $6}' \
    "$(rp /etc/passwd)" 2>/dev/null | sort -u | grep -v '[*?[]' | head -500)

# Paths that hold secrets. Files with a private key inside are dropped below as well.
_SECRET='(^|/)etc/(g?shadow|security/opasswd|krb5\.keytab|sssd/|ssl/private/|pki/tls/private/|wireguard/|openvpn/.*\.(key|ovpn|p12)|ppp/(chap|pap)-secrets|ipsec\.secrets|NetworkManager/system-connections/|wpa_supplicant/|netplan/|rndc\.key|bind/.*\.key|letsencrypt/(archive|live|keys|accounts)/|ssh/ssh_host_[^/]*key)|(^|/)etc/g?shadow|\.(p12|pfx|jks|kdbx|keytab|ppk)(\.copy)?$|(^|/)(id_(rsa|dsa|ecdsa|ed25519)[^/.]*|\.netrc|\.pgpass|\.git-credentials|\.my\.cnf|\.vault-token)$|/\.(gnupg|aws|azure|kube|password-store)/|/\.docker/config\.json$|/(\.credentials\.json|oauth_creds\.json|\.claude\.json|claude_desktop_config\.json|mcp_config\.json|\.?mcp\.json)$|/\.(claude|gemini)/settings[^/]*\.json$|/\.codex/(auth\.json|config\.toml)$|/keyrings/|/user-data|/\.config/(gcloud|rclone|filezilla)/|krb5cc_|/var/lib/cloud/.*/(obj\.pkl|sem/)'

_LIST="$_DIR/.list"; : > "$_LIST"
_groups=""; _big=""
# _take LABEL FIND_TESTS... -- PATH...     (paths may hold wildcards; links are kept as links)
_take() {
    local _label="$1" _p _f _before _after; shift
    local _tests=()
    while [ $# -gt 0 ] && [ "$1" != "--" ]; do _tests+=("$1"); shift; done
    shift
    _before=$(wc -l < "$_LIST")
    for _p in "$@"; do
        for _f in "$_R"$_p; do
            if [ ! -e "$_f" ] && [ ! -L "$_f" ]; then continue; fi
            case "$_f/" in "$_OUTABS"/*) continue ;; esac
            find "$_f" -xdev -path "$_OUTABS" -prune -o \( -type f -o -type l \) ${_tests[@]+"${_tests[@]}"} ! -size +"${_FILE_MB}"M -print 2>/dev/null
            _big="${_big}$(find "$_f" -xdev -path "$_OUTABS" -prune -o -type f ${_tests[@]+"${_tests[@]}"} -size +"${_FILE_MB}"M -print 2>/dev/null | head -50)
"
        done
    done >> "$_LIST"
    _after=$(wc -l < "$_LIST")
    _groups="${_groups}${_label}: $((_after - _before)) file(s)
"
}
_home() { local _h _r; while IFS= read -r _h; do [ -n "$_h" ] || continue; for _r in "$@"; do _paths+=("$_h/$_r"); done; done <<EOF
$_HOMES
EOF
}
IFS_OLD=$IFS; IFS='
'                                  # a space in a folder name is not a separator
log_info "Listing original files..."
if [ "$_PART" = temp ] || [ ! -s "$_HAVE_TEMP" ]; then
    _take "Temporary folders" -- /tmp /var/tmp /dev/shm
    # Other folders that exist only in memory. /run is left to the steps that know its files: it holds secrets.
    [ -z "$_R" ] && _take "Other folders that exist only in memory" -- \
        $(awk '($3 == "tmpfs" || $3 == "ramfs") && $2 !~ "^/(run|sys|dev|proc|tmp|var/run|var/tmp)(/|$)" { print $2 }' /proc/mounts 2>/dev/null | grep -v '[*?[\\]')
fi
if [ "$_PART" != temp ]; then
_take "Run-time units and rules" -- /run/systemd/system /run/systemd/transient '/run/systemd/generator*' '/run/user/*/systemd' /run/udev/rules.d
_take "Scheduled jobs" -- /var/spool/cron /var/spool/at /var/spool/atjobs /var/spool/anacron
_take "System settings" -- /etc /usr/local/etc
_paths=(); _home '.*history*' .bashrc .bash_profile .bash_login .bash_logout .bash_aliases .profile .login .logout .cshrc .tcshrc '.zsh*' .zlogin .zprofile .kshrc .inputrc .xprofile .xinitrc .xsession .xsessionrc .Xauthority.none .viminfo .vimrc .lesshst .wget-hsts .selected_editor .gitconfig .forward .rhosts .shosts .python_startup .pam_environment \
    '.ssh/authorized_keys*' '.ssh/known_hosts*' .ssh/config .ssh/rc .ssh/environment '.ssh/*.pub' .config/autostart .config/autostart-scripts .config/systemd .config/environment.d .config/fish .config/upstart .local/share/systemd .local/share/fish .local/share/recently-used.xbel .local/share/applications .local/share/Trash .local/state .local/share/nano .local/share/mc .config/gtk-3.0/bookmarks '.local/share/gvfs-metadata'
_take "Histories, start-up files and trash of every user" -- ${_paths[@]+"${_paths[@]}"}
_paths=(); _home .local/bin bin
_take "Programs in home folders" -- ${_paths[@]+"${_paths[@]}"}
_take "Units of the system" -- /usr/lib/systemd/system /usr/lib/systemd/user '/usr/lib/systemd/system-*' /lib/systemd/system /usr/local/lib/systemd /usr/lib/udev/rules.d /lib/udev/rules.d
_take "Package lists and scripts" -- /var/lib/dpkg/status /var/lib/dpkg/diversions /var/lib/dpkg/statoverride /var/lib/apt/extended_states /var/lib/rpm /usr/lib/sysimage/rpm /var/lib/dnf /lib/apk/db /var/lib/pacman/local /var/lib/snapd/state.json
_take "Package scripts and checksums" '(' -name '*.md5sums' -o -name '*.preinst' -o -name '*.postinst' -o -name '*.prerm' -o -name '*.postrm' ')' -- /var/lib/dpkg/info
_take "Local programs" -- /usr/local/bin /usr/local/sbin
_take "Added kernel modules" -- '/lib/modules/*/extra' '/lib/modules/*/updates' '/lib/modules/*/weak-updates'
_take "Start of the machine" -- /boot/grub/grub.cfg /boot/grub2/grub.cfg /boot/grub/grubenv /boot/loader '/boot/efi/EFI/*/grub.cfg' /boot/cmdline.txt /boot/config.txt
_take "State of services" -- /var/lib/systemd/timers /var/lib/systemd/linger '/var/lib/dhcp*' /var/lib/NetworkManager/timestamps /var/lib/NetworkManager/seen-bssids '/var/lib/NetworkManager/*.lease' /var/lib/sudo /var/db/sudo /run/sudo/ts /var/lib/logrotate /var/lib/fail2ban /var/lib/upower /var/lib/usbguard
_take "Containers" '(' -name 'config.v2.json' -o -name hostconfig.json -o -name '*-json.log*' -o -name '*.json' ')' -- '/var/lib/docker/containers/*' /var/lib/containers/storage/overlay-containers
_take "Crash dumps" -- /var/crash /var/lib/systemd/coredump /var/spool/abrt /sys/fs/pstore
_take "Web scripts" '(' -name '*.php*' -o -name '*.jsp*' -o -name '*.asp*' -o -name '*.cgi' -o -name '*.pl' -o -name '*.py' -o -name '*.sh' -o -name '.htaccess' -o -name '.user.ini' ')' -- /var/www /srv /usr/share/nginx/html /opt/lampp/htdocs '/opt/tomcat*/webapps' '/var/lib/tomcat*/webapps'
_take "Traces of cloud set-up" -- /var/lib/cloud/instances /var/lib/cloud/scripts
fi
IFS=$IFS_OLD

# -- Leave out secrets, then keep inside the size limit ------------------------------------
# A name with a line break would become two names. Those are counted, not guessed.
sort -u "$_LIST" -o "$_LIST"
[ -n "$_R" ] && { awk -v r="$_R/" 'index($0, r) == 1 {print substr($0, length(r) + 1)}' "$_LIST" > "$_LIST.rel"; } || sed 's#^/##' "$_LIST" > "$_LIST.rel"
grep -E "$_SECRET" "$_LIST.rel" > "$_LIST.secret"; grep -vE "$_SECRET" "$_LIST.rel" > "$_LIST.ok"
( cd "$_BASE" && tr '\n' '\000' < "$_LIST.ok" | xargs -0 grep -lIsE -e '-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY( BLOCK)?-----|PuTTY-User-Key-File' -- 2>/dev/null ) > "$_LIST.keys" 2>/dev/null
if [ -s "$_LIST.keys" ]; then
    cat "$_LIST.keys" >> "$_LIST.secret"; grep -vxFf "$_LIST.keys" "$_LIST.ok" > "$_LIST.ok2"; mv "$_LIST.ok2" "$_LIST.ok"
fi
cp "$_LIST.secret" "$_DIR/left_out_secrets.txt"
_inv="$_DIR/raw_files_inventory.tsv"
( cd "$_BASE" && tr '\n' '\000' < "$_LIST.ok" | xargs -0 stat -c '%s	%y	%z	%x	%U:%G	%a	%N' -- 2>/dev/null ) > "$_LIST.stat"
_kb=0; [ -s "$_LIST.stat" ] && _kb=$(awk -F'\t' '{s += $1} END {printf "%d", s / 1024}' "$_LIST.stat")
_cut=0
if [ "$_kb" -gt "$_MAX_KB" ]; then
    # Smallest first, so that one group of large files cannot push out the rest.
    ( cd "$_BASE" && tr '\n' '\000' < "$_LIST.ok" | xargs -0 stat -c '%s %n' -- 2>/dev/null ) | sort -n | awk -v m="$_MAX_KB" '{s += $1; if (s / 1024 > m) exit; sub(/^[0-9]+ /, ""); print}' > "$_LIST.fit"
    _cut=$(( $(wc -l < "$_LIST.ok") - $(wc -l < "$_LIST.fit") )); mv "$_LIST.fit" "$_LIST.ok"
fi
{ printf 'size\tmodified\tchanged\taccessed\towner\tmode\tname\n'; cat "$_LIST.stat"; } > "$_inv"

log_info "Copying $(wc -l < "$_LIST.ok" | tr -d ' ') original files..."
_tar="$_DIR/raw_files_${DFIR_CASE}${_SUB}.tar.gz"; _opt=()
if cmd_available tar && [ -s "$_LIST.ok" ]; then
    tar --version 2>/dev/null | grep -q GNU && {
        _opt=(--ignore-failed-read --no-recursion --verbatim-files-from --warning=no-file-changed --sparse)
        # Does not touch access times. Allowed for root and for the owner of the file only.
        [ "$IS_ROOT" = "1" ] && tar -cf /dev/null --atime-preserve=system /etc/passwd 2>/dev/null && _opt+=(--atime-preserve=system)
    }
    tar -czf "$_tar" -C "$_BASE" ${_opt[@]+"${_opt[@]}"} -T "$_LIST.ok" 2>"$_LIST.err" || true
fi
_got=0; [ -s "$_tar" ] && _got=$(tar -tzf "$_tar" 2>/dev/null | wc -l | tr -d ' ')
_want=$(wc -l < "$_LIST.ok" | tr -d ' ')
_big=$(printf '%s' "$_big" | grep . | sed "s#^${_R}##" | sort -u | head -200)
_next; add_finding "$_ID" "$CAT" "archive" "Original files saved: ${_got} of ${_want} listed" "false" "info" \
    "$(json_obj archive "$(basename "$_DIR")/$(basename "$_tar")" sha256 "$(sha256_file "$_tar")" size "$(stat_size "$_tar")" groups "$_groups" inventory "$(basename "$_DIR")/raw_files_inventory.tsv" \
        not_readable "$(head -20 "$_LIST.err" 2>/dev/null)")" "T1005"
_nsec=$(wc -l < "$_DIR/left_out_secrets.txt" | tr -d ' ')
[ "$_nsec" -gt 0 ] && { _next; add_finding "$_ID" "$CAT" "left_out" "${_nsec} file(s) with passwords or private keys were left out on purpose" "false" "info" \
    "$(json_obj list "$(basename "$_DIR")/left_out_secrets.txt" first "$(head -40 "$_DIR/left_out_secrets.txt")")" ""; }
if [ -n "$_big" ] || [ "$_cut" -gt 0 ]; then
    _next; add_finding "$_ID" "$CAT" "too_large" "Some original files were not copied because of the size limits" "false" "info" \
        "$(json_obj over_the_limit "$_big" no_room_for "$_cut file(s)" limit "${_FILE_MB} MB per file, $((_MAX_KB / 1024)) MB in all")" ""
fi
rm -f "$_LIST" "$_LIST".*

# -- Swap ---------------------------------------------------------------------------------
if [ "$_PART" != temp ] && [ -z "$_R" ] && [ -r /proc/swaps ]; then
    _sw=$(awk 'NR > 1 {print $1, $3}' /proc/swaps)
    if [ -n "$_sw" ] && [ "${DFIR_COPY_SWAP:-0}" = "1" ] && [ "$IS_ROOT" = "1" ]; then
        while read -r _dev _kb; do
            _free=$(df -Pk "$DFIR_OUTPUT" | awk 'NR==2 {print $4}')
            if [ "$(_num "$_kb" 0)" -ge "$(_num "$_free" 0)" ]; then _st="not enough free space"; _h=""; else
                _dst="$_DIR/swap_$(basename "$_dev").raw"
                if dd if="$_dev" of="$_dst" bs=1M conv=sparse 2>/dev/null; then _st="copied"; _h=$(sha256_file "$_dst"); else _st="could not be read"; _h=""; fi
            fi
            _next; add_finding "$_ID" "$CAT" "swap" "Swap space ${_dev}: ${_st}" "false" "info" "$(json_obj device "$_dev" size_kb "$_kb" sha256 "$_h")" "T1005"
        done <<EOF
$_sw
EOF
    elif [ -n "$_sw" ]; then
        _next; add_finding "$_ID" "$CAT" "swap" "Swap space was not copied (set DFIR_COPY_SWAP=1, needs root)" "false" "info" "$(json_obj swaps "$_sw")" ""
    fi
fi

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
