#!/usr/bin/env bash
# =============================================================================
# 20_attack_patterns.sh - Commands and files that show what an attacker did
# Linux DFIR Toolkit
#
# Reads shell histories, sudo and audit records and running programs as one list
# of commands (with times where the source keeps them) and looks for:
#   password theft      reading or copying the password file, known tools   T1003
#   moving on           remote-command tools, scans, tunnels               T1021
#   data theft          packing with a password, upload tools              T1560, T1567
#   preparation         protection switched off, backups or logs deleted   T1685, T1490
#   mass encryption     many files of many kinds with the same new ending  T1486
#
# One sign can be normal administration: it is reported as a question (medium).
# Two or more kinds together are reported as high or critical.
# Reads only. DFIR_ROOT=/mnt/image reads a mounted image instead of this system.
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
init_collector "attack_patterns"

CAT="attack_patterns"
_seq=0
_next() { _seq=$((_seq+1)); _ID=$(printf 'ATTACK-%03d' "$_seq"); }
_W=$(mktemp -d 2>/dev/null || { mkdir -p "${DFIR_OUTPUT}/.attack_$$" && printf '%s' "${DFIR_OUTPUT}/.attack_$$"; })
trap 'rm -rf "$_W" 2>/dev/null' EXIT
_T=$(printf '\t')

# =============================================================================
# 1. ONE LIST OF COMMANDS:  seconds <tab> user <tab> source <tab> command
# =============================================================================
log_info "Building one list of commands from histories, sudo, audit log and processes..."
: > "$_W/cmds"
while IFS=: read -r _u _ _ _ _ _h _; do
    [ -n "$_h" ] && [ "$_h" != "/" ] || continue
    for _hf in .bash_history .zsh_history .ash_history .history .local/share/fish/fish_history; do
        _hp="$(rp "$_h/$_hf")"
        [ -f "$_hp" ] && [ -r "$_hp" ] && in_image "$_hp" || continue
        tail -n 20000 "$_hp" 2>/dev/null | tr -d '\000' | awk -v u="$_u" -v s="history $_h/$_hf" '
            BEGIN { OFS = "\t" }
            /^#[0-9]+$/ { t = substr($0, 2); next }
            /^- cmd: /  { c = substr($0, 8); next }                       # fish: the time follows
            /^ +when: [0-9]+$/ { print $2, u, s, c; c = ""; next }
            { if (match($0, /^: [0-9]+:[0-9]+;/)) { t = $0; sub(/^: /, "", t); sub(/:.*/, "", t); $0 = substr($0, RLENGTH + 1) }
              gsub(/\t/, " "); if ($0 != "" && $0 !~ /^[ ]*#/) print t, u, s, substr($0, 1, 2000); t = "" }' >> "$_W/cmds"
    done
done < "$(rp /etc/passwd)" 2>/dev/null

# sudo: "... sudo: anna : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow"
_auth=""
for _a in /var/log/auth.log /var/log/secure; do [ -r "$(rp "$_a")" ] && in_image "$(rp "$_a")" && _auth="$(rp "$_a")" && break; done
if [ -n "$_auth" ]; then grep -a 'COMMAND=' "$_auth" 2>/dev/null | tail -n 5000 > "$_W/sudo"
elif [ -z "${DFIR_ROOT:-}" ] && cmd_available journalctl; then journalctl _COMM=sudo -o short-iso --no-pager -n 5000 2>/dev/null | grep 'COMMAND=' > "$_W/sudo"
else : > "$_W/sudo"; fi
while IFS= read -r _l; do
    printf '%s\t%s\tsudo log\t%s\n' "$_l" "$(printf '%s' "$_l" | sed -n 's/.*sudo\(\[[0-9]*\]\)\{0,1\}: *\([^ ]*\) :.*/\2/p')" "${_l#*COMMAND=}"
done < "$_W/sudo" | awk -F'\t' 'BEGIN { OFS = "\t" } { $1 = "log:" $1; print }' >> "$_W/cmds"

# audit log: EXECVE records hold the exact command and time
_al="$(rp /var/log/audit/audit.log)"
if [ -r "$_al" ]; then
    # Reading a machine runs commands too: on a live system, stop where this collection began.
    _until=""; [ -z "${DFIR_ROOT:-}" ] && _until="${DFIR_STARTED:-}"
    grep -a 'type=EXECVE' "$_al" 2>/dev/null | awk -v until="$_until" '
        { t = $0; sub(/.*msg=audit\(/, "", t); sub(/[.:].*/, "", t); if (until != "" && t + 0 >= until + 0) exit; print }' | tail -n 50000 | awk '
        BEGIN { OFS = "\t" }
        { t = $0; sub(/.*msg=audit\(/, "", t); sub(/[.:].*/, "", t); c = ""
          n = split($0, f, / a[0-9]+=/); for (i = 2; i <= n; i++) { gsub(/^"|"$/, "", f[i]); c = c (i > 2 ? " " : "") f[i] }
          gsub(/\t/, " ", c); print t, "", "audit log", substr(c, 1, 2000) }' >> "$_W/cmds"
fi
if [ -z "${DFIR_ROOT:-}" ]; then
    ps -eo pid=,user=,args= 2>/dev/null | awk -v me="$$" 'BEGIN { OFS = "\t" } $1 != me { p = $1; u = $2; $1 = $2 = ""; sub(/^ +/, ""); gsub(/\t/, " "); if ($0 !~ /^\[/) print "pid:" p, u, "running, process " p, substr($0, 1, 2000) }' >> "$_W/cmds"
fi
cut -f4- "$_W/cmds" > "$_W/text"
_total=$(wc -l < "$_W/cmds" | tr -d ' ')

# =============================================================================
# 2. LOOK FOR SIGNS   group | kind | technique | extended regular expression
# =============================================================================
_c='(^|[;&|(/[:space:]])'        # start of a command, with or without a path
# logs that show what people and visitors did, or all logs at once; emptying the log of one own program is ordinary
_l='(\*|[[:space:]]|$|[;&]|audit|auth|secure|syslog|messages|wtmp|btmp|lastlog|faillog|tallylog|cron|kern|mail|sudo|journal|apache2|httpd|nginx|mysql|postgres)'
cat > "$_W/rules" <<RULES
creds|password file read or copied|T1003.008|${_c}(cat|cp|less|more|head|tail|scp|rsync|base64|xxd|tar|dd|strings|awk|grep|unshadow|install|tee)[[:space:]].*/etc/(shadow|gshadow)
creds|password cracking or theft tool|T1003|${_c}(unshadow|john|hashcat|hydra|medusa|mimi[p]enguin|laza[g]ne|linpe[a]s|pspy(32|64)?)(\.sh|\.py)?([[:space:]]|\$)
creds|private keys collected|T1552.004|${_c}(cat|cp|tar|scp|base64|rsync)[[:space:]].*\.ssh/(id_[a-z0-9]+([[:space:]]|\$)|\*)
creds|memory of a sign-in program read|T1003.007|${_c}(gcore|gdb|dd|strings)[[:space:]].*(sshd|gdm|lightdm|/proc/[0-9]+/mem)
move|remote-command tool|T1021|${_c}(psexec|smbexec|wmiexec|atexec|secretsdump)\.py|${_c}(crackmapexec|cme|netexec|nxc|evil-winrm)[[:space:]]
move|sign-in with a password on the command line|T1021.004|${_c}sshpass[[:space:]]+-(p|e|f)
move|network scan|T1046|${_c}(nmap|masscan|zmap|rustscan|fscan)[[:space:]].*[0-9]+\.[0-9]+
move|tunnel into the network|T1572|${_c}(chisel|ligolo(-ng)?|frpc|gost)[[:space:]]|${_c}ssh[[:space:]].*-(f?N?R|D)[[:space:]]*[0-9]
theft|files packed with a password|T1560.001|${_c}(zip[[:space:]].*(-[a-z]*[eP]|--password)|7z[azr]?[[:space:]]+a[[:space:]].*-p|(openssl[[:space:]]+enc|gpg[[:space:]].*(-c|--symmetric)).*(\.tar|\.t?gz|\.zip|\.sql))
theft|upload tool used|T1567.002|${_c}rclone[[:space:]].*(copy|sync|move)|${_c}(mega-put|megaput|megacopy)[[:space:]]|${_c}curl[[:space:]].*((-T|--upload-file)[[:space:]]|-F[[:space:]]*[^[:space:]]*@|--data-binary[[:space:]]+@)|${_c}wget[[:space:]].*--post-file|(transfer\.sh|file\.io|gofile\.io|temp\.sh|0x0\.st)
theft|file sent over a raw connection|T1048|${_c}(nc|ncat|netcat)[[:space:]][^|]*<[[:space:]]*[^[:space:]]|(tar|cat|gzip|dd)[[:space:]].*\|[[:space:]]*(nc|ncat|netcat)[[:space:]]|>[[:space:]]*/dev/tcp/
prep|protection switched off|T1685|systemctl[[:space:]]+(stop|disable|mask)[[:space:]].*(auditd|falcon|mdatp|clamav|crowdsec|wazuh|ossec|sentinel|osquery|fail2ban)|${_c}(setenforce[[:space:]]+0|auditctl[[:space:]]+-(e[[:space:]]*0|D)|ufw[[:space:]]+disable|iptables[[:space:]]+-F)
prep|backups or snapshots deleted|T1490|${_c}rm[[:space:]]+-[a-z]*r[a-z]*[[:space:]].*(backup|snapshot|\.snap)|${_c}(btrfs[[:space:]]+subvolume[[:space:]]+delete|zfs[[:space:]]+destroy|lvremove|vgremove|snapper[[:space:]]+delete|borg[[:space:]]+delete|restic[[:space:]]+forget)
prep|logs deleted|T1685.006|${_c}(rm|shred|truncate)[[:space:]].*/var/log/?${_l}|>[[:space:]]*/var/log/${_l}|journalctl[[:space:]].*--vacuum-(time|size)=(1s|1[^0-9]|0)
prep|databases or virtual machines stopped|T1489|systemctl[[:space:]]+stop[[:space:]].*(mysql|mariadb|postgres|mongod|docker|libvirt|veeam)|${_c}virsh[[:space:]]+destroy
crypt|files encrypted in a loop|T1486|(find|for)[[:space:]].*(openssl[[:space:]]+enc|gpg[[:space:]].*(-c|-e|--encrypt|--symmetric)|${_c}age[[:space:]]+-)
RULES
: > "$_W/hits"
while IFS="|" read -r _g _k _t _rx; do
    [ -n "$_rx" ] || continue
    # what stands after the third "|" is the expression, "|" included
    grep -aniE -- "$_rx" "$_W/text" 2>/dev/null | cut -d: -f1 | head -200 | while read -r _n; do printf '%s\t%s\t%s\t%s\n' "$_g" "$_k" "$_t" "$_n"; done >> "$_W/hits"
done < "$_W/rules"

# files that speak for themselves
: > "$_W/fhits"
_places=""; for _d in /tmp /var/tmp /dev/shm /home /root /opt /srv; do [ -d "$(rp "$_d")" ] && _places="${_places} $(rp "$_d")"; done
# shellcheck disable=SC2086
if [ -n "$_places" ]; then
    find $_places -xdev -maxdepth 5 \( -name node_modules -o -name .git -o -name .cache \) -prune -o -type f -size -4096k \
        \( -iname '*shadow*' -o -name 'passwd.*' -o -iname 'linpeas*' -o -iname 'mimipenguin*' -o -name 'pspy32' -o -name 'pspy64' \) -print 2>/dev/null | head -500 | while IFS= read -r _f; do
        case "$(basename "$_f")" in
            [lL]inpeas*|mimipenguin*|pspy*) printf 'creds\tpassword cracking or theft tool\tT1003\t%s\n' "$_f" ;;
            *) grep -aqE '^[a-z_][a-z0-9_-]*:\$[0-9a-z]+\$' "$_f" 2>/dev/null && printf 'creds\tcopy of the password file\tT1003.008\t%s\n' "$_f" ;;
        esac
    done >> "$_W/fhits"
fi

_when_of() {        # column 1 of a command -> WHEN for add_finding / seconds
    case "$1" in ''|pid:*|log:*) printf '%s' "$1" ;; *) printf 'at:%s' "$1" ;; esac
}
_report() {         # GROUP TITLE ADVICE
    local _g="$1" _title="$2" _advice="$3" _kinds _n _sev _tech _lines="" _best="" _best_when="" _users _line _w
    _kinds=$(awk -F'\t' -v g="$_g" '$1 == g && !($2 in s) { s[$2] = 1; print $2 }' "$_W/hits" "$_W/fhits")
    [ -n "$_kinds" ] || return 0
    _n=$(printf '%s\n' "$_kinds" | wc -l | tr -d ' ')
    _tech=$(awk -F'\t' -v g="$_g" '$1 == g && !($3 in s) { s[$3] = 1; printf "%s%s", (c++ ? "," : ""), $3 }' "$_W/hits" "$_W/fhits")
    while IFS= read -r _line; do
        [ -n "$_line" ] || continue
        _w=$(_when_of "$(printf '%s' "$_line" | cut -f1)"); _event_time "$_w"
        _lines="${_lines}${_EVT_ISO:-time not recorded} $(printf '%s' "$_line" | awk -F'\t' '{ print ($2 != "" ? "by " $2 " " : "") "(" $3 "): " substr($4, 1, 300) }')
"
        # the earliest real event; the start of a running program only if there is nothing better
        if [ -n "$_EVT_ISO" ] && { [ -z "$_best" ] || [ "$_EVT_ISO" \< "$_best" ]; }; then _best="$_EVT_ISO"; _best_when="$_w"; fi
    done <<LINES_EOF
$(awk -F'\t' -v g="$_g" '$1 == g && !($4 in s) { s[$4] = 1; print $4 }' "$_W/hits" | sort -n | head -40 | while read -r _i; do sed -n "${_i}p" "$_W/cmds"; done)
LINES_EOF
    while IFS="$_T" read -r _ _k _ _f; do
        [ -n "$_f" ] || continue
        _event_time "file:$_f"; _lines="${_lines}${_EVT_ISO:-time not recorded} (file last changed): $(_logical "$_f")
"
        [ -z "$_best_when" ] && _best_when="file:$_f"
    done <<FILES_EOF
$(awk -F'\t' -v g="$_g" '$1 == g' "$_W/fhits" | head -20)
FILES_EOF
    _users=$(awk -F'\t' -v g="$_g" 'NR == FNR { if ($1 == g) want[$4] = 1; next } (FNR in want) && $2 != "" && !($2 in s) { s[$2] = 1; printf "%s%s", (c++ ? ", " : ""), $2 }' "$_W/hits" "$_W/cmds")
    _sev=medium
    [ "$_n" -ge 2 ] && _sev=high
    [ "$_n" -ge 3 ] && _sev=critical
    case "$_g:$_kinds" in creds:*tool*|move:*remote-command*|crypt:*) [ "$_sev" = medium ] && _sev=high ;; esac
    case "$_g:$_n:$_kinds" in prep:[2-9]:*backups*) _sev=critical ;; esac
    _next; add_finding "$_ID" "$CAT" "$_g" \
        "${_title}: $(printf '%s' "$_kinds" | tr '\n' ',' | sed 's/,/, /g')${_users:+ (account: ${_users})}" "true" "$_sev" \
        "$(json_obj signs "$_kinds" users "$_users" evidence "$_lines" next_step "$_advice")" "$_tech" "$_best_when"
}
_report creds "Signs of password theft" "Ask who did this. If nobody did, change the passwords and keys of every account on this machine."
_report move  "Signs of moving to other machines" "Check the machines named in these commands next."
_report theft "Signs of data leaving this machine" "Check the firewall or proxy for that time to learn where the data went."
_report prep  "Signs of preparing an attack or hiding it" "Compare the time with other findings. Protect the backups that are left."
_report crypt "Files were encrypted by a command" "Disconnect the machine and keep the command and one encrypted file."

# =============================================================================
# 3. MASS ENCRYPTION: report.xlsx -> report.xlsx.locked, in many folders
# =============================================================================
log_info "Looking for many files with the same new ending..."
_roots=""; for _d in /home /root /srv /var/www /opt /data /var/lib /mnt /media /backup; do [ -d "$(rp "$_d")" ] && _roots="${_roots} $(rp "$_d")"; done
# shellcheck disable=SC2086
if [ -n "$_roots" ] && find /dev/null -printf '' 2>/dev/null; then
    timeout 120 find $_roots -xdev \( -name node_modules -o -name .git -o -name .cache -o -name site-packages -o -path '*/var/lib/docker' -o -path '*/var/lib/dpkg' -o -path '*/snap/*' \) -prune -o \
        -type f -ctime -60 -printf '%C@\t%h\t%f\n' 2>/dev/null | head -n 1000000 > "$_W/files"
    awk -F'\t' -v hours=24 '
        BEGIN {
            n = split("doc docx xls xlsx ppt pptx odt ods pdf rtf csv txt xml html php jpg jpeg png gif bmp tif mp3 mp4 avi mov zip rar 7z tar gz sql db mdb sqlite bak conf cfg ini log json yml yaml pst eml msg vmdk vhd qcow2 dwg psd key pem crt", a, " "); for (i in a) doc[a[i]] = 1
            n = split("gz bz2 xz zst zip bak old orig tmp swp part new save dist in tmpl tpl template sample example erb twig j2 jinja jinja2 ejs hbs liquid mustache map md md5 sha1 sha256 sha512 asc sig sum license po pot meta lock info properties br dpkg-old dpkg-new dpkg-dist rpmsave rpmnew import disabled gpg crdownload url json xml html txt log csv js py", b, " "); for (i in b) if (b[i] != "") plain[b[i]] = 1
        }
        NR == FNR {
            k = split($3, p, "."); if (k < 3) next
            last = tolower(p[k]); inner = tolower(p[k - 1]); if (!(inner in doc) || (last in plain) || last ~ /^[0-9]+$/ || length(last) > 40) next
            c[last]++; if (!((last, inner) in ki)) { ki[last, inner] = 1; kinds[last]++ } if (!((last, $2) in di)) { di[last, $2] = 1; dirs[last]++ }
            if (!(last in lo) || $1 < lo[last]) { lo[last] = $1; ex[last] = $2 "/" $3 } if ($1 > hi[last]) hi[last] = $1
            next
        }
        # second reading: the same text file put in many of those folders
        tolower($3) ~ /\.(txt|html|hta|rtf)$/ { for (e in c) if (c[e] >= 100 && kinds[e] >= 4 && ((e, $2) in di) && $1 >= lo[e] - 3600 && $1 <= hi[e] + 86400) note[e, $3]++ }
        END {
            for (e in c) if (c[e] >= 100 && kinds[e] >= 4 && dirs[e] >= 3) {
                best = ""; bn = 0; for (x in note) { split(x, q, SUBSEP); if (q[1] == e && note[x] > bn) { bn = note[x]; best = q[2] } }
                if (bn < 3 || bn < dirs[e] / 4) { best = ""; bn = 0 }
                printf "%s\t%d\t%d\t%d\t%d\t%d\t%s\t%s\t%d\n", e, c[e], kinds[e], dirs[e], lo[e], hi[e], ex[e], best, bn
            }
        }' "$_W/files" "$_W/files" 2>/dev/null | sort -t"$_T" -k2,2nr | head -5 > "$_W/enc"
    while IFS="$_T" read -r _ext _cnt _kn _dn _lo _hi _ex _note _nn; do
        [ -n "$_ext" ] || continue
        _event_time "at:$_hi"; _until="$_EVT_ISO"
        _next; add_finding "$_ID" "$CAT" "mass_encryption" \
            "${_cnt} files of ${_kn} kinds in ${_dn} folders now end in .${_ext}$([ -n "${_note:-}" ] && [ "${_nn:-0}" -gt 0 ] && echo ", with the note ${_note}")" \
            "true" "$([ "${_nn:-0}" -gt 0 ] && echo critical || echo high)" \
            "$(json_obj extension ".${_ext}" files "$_cnt" kinds "$_kn" folders "$_dn" last_change "$_until" example "$(_logical "$_ex")" note "${_note:-}" note_folders "${_nn:-0}")" \
            "T1486" "at:${_lo}"
    done < "$_W/enc"
fi

_next; add_finding "$_ID" "$CAT" "commands_read" "${_total} commands read from histories, sudo, audit log and running programs" "false" "info" \
    "$(json_obj commands "$_total" limit "A shell history has times only if the system keeps them. A user can edit it. Commands of programs that were never logged are not seen.")" ""

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
