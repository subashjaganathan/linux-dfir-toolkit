#!/usr/bin/env bash
# =============================================================================
# 19_forensic_paths.sh - Less-checked autostart locations and user traces
# Linux DFIR Toolkit
#
# Covers places the other collectors do not read: module autoload rules, systemd
# generators and sleep hooks, network, package-manager and login-banner hooks,
# polkit and D-Bus rules, boot image hooks, cloud-init, Python start-up files,
# SSH client and server configuration, git hooks, firewall and share settings,
# remote-control tools, tunnels, crash dumps, USB history and recent user files.
#
# Every autostart file is listed with its SHA256, owner and time, so two
# collections can be compared. Private keys are never copied: files that may hold
# them are listed, not quoted.
#
# Honors DFIR_ROOT (collect.sh --root) for dead-disk triage.
#
# MITRE: T1547.006, T1543.002, T1546, T1548, T1037, T1098.004, T1219, T1572,
#        T1686, T1052.001, T1083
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
init_collector "forensic_paths"

CAT="forensic_paths"
_seq=0
_next() { _seq=$((_seq+1)); _ID=$(printf 'PATH-%03d' "$_seq"); }   # not in $(): keeps the count

_MAX_FILES=300          # per group
_SHELLISH='(curl|wget)[[:space:]].*(\||-o|-O|&&|;)|base64[[:space:]]+(-d|--decode)|/dev/(tcp|udp)/|(^|[^A-Za-z0-9_])/(tmp|var/tmp|dev/shm)/[^[:space:]"]*|mkfifo|[^A-Za-z]nc(at)?[[:space:]]+-|eval[[:space:]].*\$\(|python[23]?[[:space:]]+-c|LD_PRELOAD='

_logical() { if [ -n "${DFIR_ROOT:-}" ]; then printf '%s' "${1#"$DFIR_ROOT"}"; else printf '%s' "$1"; fi; }

# List regular files (and links) for a set of patterns below the evidence root.
_files() {
    local _p _f
    set +f
    for _p in "$@"; do
        _p="$(rp "$_p")"
        # Unquoted on purpose: the fixed patterns below use wildcards.
        # shellcheck disable=SC2086
        for _f in $_p; do
            if [ -d "$_f" ]; then
                find "$_f" -maxdepth 3 \( -type f -o -type l \) 2>/dev/null
            elif [ -e "$_f" ] || [ -L "$_f" ]; then
                printf '%s\n' "$_f"
            fi
        done
    done | sort -u | head -n "$_MAX_FILES"
    set -f
}

# Is this file exactly what its package installed?  -> clean | changed | unowned
# "clean" is the only state that is trusted. The package list of this machine says
# nothing about a mounted image, so there every file counts as unowned.
_VERIFIED=" "; _CHANGED=""
_pkg_state() {
    local _f="$1" _own _pkg
    if [ -n "${DFIR_ROOT:-}" ]; then _STATE=unowned; return; fi
    _own=$(check_pkg_owned "$_f")
    # A link made by an install script: judge the program it points to.
    if [ "$_own" = "unowned" ] && [ -L "$_f" ]; then
        _f=$(readlink -f "$_f" 2>/dev/null); [ -n "$_f" ] && _own=$(check_pkg_owned "$_f")
    fi
    if [ "$_own" = "unowned" ]; then _STATE=unowned; return; fi
    _pkg="${_own#*:}"
    case "$_VERIFIED" in
        *" $_pkg "*) ;;
        *)  _VERIFIED="${_VERIFIED}${_pkg} "
            case "$_own" in
                dpkg:*) _CHANGED="${_CHANGED}
$(dpkg -V "$_pkg" 2>/dev/null | grep -E '^..5' | sed 's/^.\{9\}[[:space:]]*\(c \)\{0,1\}[[:space:]]*//')" ;;
                rpm:*)  _CHANGED="${_CHANGED}
$(rpm -V --nodeps "$_pkg" 2>/dev/null | grep -E '^..5' | sed 's/^.\{9\}[[:space:]]*\([a-z] \)\{0,1\}[[:space:]]*//')" ;;
            esac ;;
    esac
    if printf '%s\n' "$_CHANGED" | grep -qxF "$_f"; then _STATE=changed; else _STATE=clean; fi
}

# One inventory line per file: path | sha256 | owner | mtime
_describe() {
    local _f="$1" _h="-"
    # -f follows links; a link to a device or pipe must not be read.
    [ -f "$_f" ] && [ -r "$_f" ] && _h=$(sha256_file "$_f")
    printf '%s | %s | %s | %s\n' "$(_logical "$_f")" "$_h" \
        "$(stat -c '%U:%G %a' "$_f" 2>/dev/null || echo '?')" \
        "$(stat -c '%y' "$_f" 2>/dev/null | cut -d. -f1)"
}

# _group SUBCATEGORY LABEL MITRE MODE PATTERNS...
#   MODE hooks = everything here runs by itself: also flag files no package owns
#        conf  = only flag suspicious content
#        list  = list only, never quote content (may hold keys)
_group() {
    local _sub="$1" _label="$2" _tid="$3" _mode="$4"; shift 4
    local _list _f _lines="" _n=0 _bad _owner _perm _why
    _list=$(_files "$@")
    [ -z "$_list" ] && return 0
    while IFS= read -r _f; do
        [ -z "$_f" ] && continue
        _n=$((_n+1))
        _lines="${_lines}$(_describe "$_f")
"
        [ "$_mode" = "list" ] && continue
        [ -f "$_f" ] && [ -r "$_f" ] || continue
        case "$(basename "$_f")" in README*|*.dpkg-*|.placeholder) continue ;; esac
        _perm=$(stat -c '%a' "$_f" 2>/dev/null); _owner=$(stat -c '%u' "$_f" 2>/dev/null); _why=""
        case "$_perm" in *[2367]) [ -L "$_f" ] || _why="anyone can change it" ;; esac
        # User files belong to users; system hooks must belong to root.
        case "$(_logical "$_f")" in
            /home/*|/root/*) ;;
            *) [ "${_owner:-0}" != "0" ] && [ "$_mode" = "hooks" ] && _why="${_why:+$_why; }it is not owned by root" ;;
        esac
        # Skip comments; look at the first 256 KB of text files only.
        if head -c 4096 "$_f" 2>/dev/null | LC_ALL=C tr -d '\000' | head -c 4 | grep -q 'ELF'; then
            _bad=""
        else
            _bad=$(head -c 262144 "$_f" 2>/dev/null | tr -d '\000' | grep -vE '^[[:space:]]*(#|;|//)' | grep -E "$_SHELLISH" | head -5 | cut -c1-300)
        fi
        if [ -n "$_why" ]; then
            _next; add_finding "$_ID" "$CAT" "$_sub" \
                "${_label}: $(_logical "$_f") starts by itself and ${_why}" "true" "high" \
                "$(json_obj path "$(_logical "$_f")" details "$(_describe "$_f")")" "$_tid"
        fi
        # Package files use temporary folders legitimately, so an unchanged one is trusted.
        if [ -n "$_bad" ] || [ "$_mode" = "hooks" ]; then
            _pkg_state "$(_logical "$_f")"
            [ "$_STATE" = "clean" ] && continue
            if [ -n "$_bad" ]; then
                _next; add_finding "$_ID" "$CAT" "$_sub" \
                    "${_label}: suspicious command in $(_logical "$_f")" "true" "high" \
                    "$(json_obj path "$(_logical "$_f")" matched "$_bad" package_state "$_STATE" details "$(_describe "$_f")")" "$_tid"
            elif [ "$_STATE" = "changed" ]; then
                _next; add_finding "$_ID" "$CAT" "$_sub" \
                    "${_label}: $(_logical "$_f") was changed after its package installed it" "true" "medium" \
                    "$(json_obj path "$(_logical "$_f")" details "$(_describe "$_f")")" "$_tid"
            elif [ "${PKG_MGR:-unknown}" != "unknown" ] && [ -z "${DFIR_ROOT:-}" ]; then
                _next; add_finding "$_ID" "$CAT" "$_sub" \
                    "${_label}: $(_logical "$_f") does not belong to any package (check that an administrator added it)" \
                    "true" "low" "$(json_obj path "$(_logical "$_f")" details "$(_describe "$_f")")" "$_tid"
            fi
        fi
    done <<LIST_EOF
$_list
LIST_EOF
    _next; add_finding "$_ID" "$CAT" "$_sub" "${_label}: ${_n} file(s) listed" "false" "info" \
        "$(json_obj files "$_lines")" "$_tid"
}

# Home folders from the evidence passwd file (real accounts only)
_HOMES=$(awk -F: '$6 ~ /^\// && $6 != "/" && ($3 == 0 || $3 >= 500) && $6 !~ /^\/(nonexistent|dev|proc|run|var\/run)/ {print $6}' \
    "$(rp /etc/passwd)" 2>/dev/null | sort -u | grep -v '[*?[ ]' | head -200)
_home_patterns() {      # _home_patterns REL...  -> one pattern per home and name
    local _h _r
    for _h in $_HOMES; do for _r in "$@"; do printf '%s/%s\n' "$_h" "$_r"; done; done
}
_home_group() {         # SUB LABEL MITRE MODE REL...
    local _s="$1" _l="$2" _t="$3" _m="$4"; shift 4
    local _pats; _pats=$(_home_patterns "$@")
    [ -n "$_pats" ] || return 0
    # shellcheck disable=SC2086
    _group "$_s" "$_l" "$_t" "$_m" $_pats
}
set -f                  # wildcards are expanded only inside _files

log_info "Checking autostart hooks..."
_group module_autoload "Kernel module autoload" "T1547.006" conf \
    /etc/modules '/etc/modules-load.d/*' '/usr/lib/modules-load.d/*' '/etc/modprobe.d/*'
_group systemd_generator "systemd generator or shutdown/sleep hook" "T1543.002" hooks \
    /etc/systemd/system-generators /usr/local/lib/systemd/system-generators /etc/systemd/user-generators \
    /usr/lib/systemd/system-generators /usr/lib/systemd/system-shutdown /usr/lib/systemd/system-sleep /etc/systemd/system-sleep
_group anacron "anacron and at jobs" "T1053.003" conf /etc/anacrontab /var/spool/anacron /var/spool/at /var/spool/cron/atjobs
_group network_hook "Network event hook" "T1546" hooks \
    /etc/NetworkManager/dispatcher.d /etc/networkd-dispatcher /etc/network/if-up.d /etc/network/if-down.d \
    /etc/network/if-pre-up.d /etc/network/if-post-down.d /etc/dhcp/dhclient-exit-hooks.d /etc/dhcp/dhclient-enter-hooks.d \
    /etc/ppp/ip-up.d /etc/ppp/ip-down.d
_group package_hook "Package manager hook" "T1546" conf \
    '/etc/apt/apt.conf.d/*' /etc/apt/apt.conf /etc/yum/pluginconf.d /etc/dnf/plugins /etc/pacman.d/hooks /etc/apk/protected_paths.d
_group login_banner "Login banner script" "T1037" hooks /etc/update-motd.d
_group polkit_rule "Polkit rule" "T1548" conf /etc/polkit-1/rules.d /etc/polkit-1/localauthority /usr/local/share/polkit-1
_group dbus_service "D-Bus service" "T1543" conf /etc/dbus-1/system.d /usr/local/share/dbus-1
_group binfmt "Binary format handler" "T1546" conf /etc/binfmt.d
_group boot_hook "Boot image or kernel install hook" "T1542" hooks \
    /etc/initramfs-tools/hooks /etc/initramfs-tools/scripts /etc/kernel/postinst.d /etc/kernel/install.d /etc/grub.d /etc/dracut.conf.d
_group cloud_init "cloud-init script" "T1059.004" conf \
    /var/lib/cloud/scripts '/var/lib/cloud/instances/*/user-data.txt' '/var/lib/cloud/instances/*/scripts' /etc/cloud/cloud.cfg.d
_group ssh_config "SSH configuration" "T1098.004" conf \
    /etc/ssh/sshd_config '/etc/ssh/sshd_config.d/*' /etc/ssh/ssh_config '/etc/ssh/ssh_config.d/*' /etc/ssh/sshrc
_home_group ssh_config "SSH user configuration" "T1098.004" conf .ssh/config .ssh/rc .ssh/environment
_home_group git_config "Git configuration and hooks" "T1546" conf .gitconfig .config/git/config .config/git/hooks .git-templates/hooks
_group python_startup "Python start-up file" "T1546.018" conf \
    '/usr/lib/python3*/sitecustomize.py' '/usr/local/lib/python3*/*-packages/*.pth' '/usr/lib/python3/dist-packages/*.pth' \
    '/usr/local/lib/python3*/*-packages/sitecustomize.py' '/usr/local/lib/python3*/*-packages/usercustomize.py'
_home_group python_startup "Python user start-up file" "T1546.018" conf \
    '.local/lib/python3*/site-packages/*.pth' '.local/lib/python3*/site-packages/usercustomize.py' \
    '.local/lib/python3*/site-packages/sitecustomize.py'

# --- specific settings that the generic pattern cannot judge ------------------
_flag_lines() {         # SUB SEVERITY MITRE DESCRIPTION REGEX PATTERNS...
    local _sub="$1" _sev="$2" _tid="$3" _desc="$4" _rx="$5"; shift 5
    local _f _hit _skip='^$'
    # "install NAME /bin/true" only switches a module off.
    [ "$_sub" = "module_autoload" ] && _skip='[[:space:]](/(usr/)?s?bin/)?(true|false)[[:space:]]*$'
    while IFS= read -r _f; do
        [ -n "$_f" ] && [ -f "$_f" ] && [ -r "$_f" ] || continue
        _hit=$(head -c 262144 "$_f" 2>/dev/null | tr -d '\000' | grep -vE '^[[:space:]]*(#|;|//)' | grep -iE "$_rx" \
            | grep -vE "$_skip" | head -5 | cut -c1-300)
        [ -n "$_hit" ] || continue
        _pkg_state "$(_logical "$_f")"
        [ "$_STATE" = "clean" ] && continue
        _next; add_finding "$_ID" "$CAT" "$_sub" "${_desc}: $(_logical "$_f")" "true" "$_sev" \
            "$(json_obj path "$(_logical "$_f")" matched "$_hit")" "$_tid"
    done <<FLAG_EOF
$(_files "$@")
FLAG_EOF
}
_flag_lines module_autoload medium "T1547.006" "A module rule runs a command" \
    '^[[:space:]]*install[[:space:]]+[^[:space:]]+[[:space:]]+' '/etc/modprobe.d/*'
_flag_lines polkit_rule medium "T1548" "A local polkit rule grants rights without asking" \
    'polkit\.Result\.YES|Result(Any|Inactive|Active)=yes' /etc/polkit-1/rules.d /etc/polkit-1/localauthority
_flag_lines package_hook medium "T1546" "A package manager hook runs a command" \
    '(Pre|Post)-Invoke' '/etc/apt/apt.conf.d/*' /etc/apt/apt.conf
_flag_lines sshd_setting medium "T1098.004" "The SSH server looks up keys with a command or an unusual file" \
    '^[[:space:]]*AuthorizedKeysCommand[[:space:]]+[^n]|^[[:space:]]*AuthorizedKeysFile[[:space:]]+/' \
    /etc/ssh/sshd_config '/etc/ssh/sshd_config.d/*'
_flag_lines tcp_wrapper high "T1546" "A host access rule starts a program" ':[[:space:]]*(spawn|twist)' /etc/hosts.allow /etc/hosts.deny
_flag_lines share low "T1021.002" "A network share allows root or guest access" \
    'no_root_squash|guest[[:space:]]+ok[[:space:]]*=[[:space:]]*yes|map to guest[[:space:]]*=[[:space:]]*bad' /etc/exports '/etc/exports.d/*' /etc/samba/smb.conf

log_info "Checking firewall, remote-control tools and tunnels..."
_group firewall "Firewall and access rules" "T1686" conf \
    /etc/nftables.conf /etc/iptables /etc/sysconfig/iptables /etc/hosts.allow /etc/hosts.deny \
    '/etc/ufw/*.rules' '/etc/fail2ban/jail.local' '/etc/firewalld/zones/*' /etc/samba/smb.conf /etc/exports

# name | patterns separated by spaces (~ = every home folder)
while IFS='|' read -r _tool _tid _pats; do
    [ -n "$_tool" ] || continue
    _full=""
    for _p in $_pats; do
        case "$_p" in
            "~/"*) for _h in $_HOMES; do _full="$_full $_h/${_p#\~/}"; done ;;
            *)     _full="$_full $_p" ;;
        esac
    done
    # shellcheck disable=SC2086
    _hits=$(_files $_full | head -20)
    [ -n "$_hits" ] || continue
    _rows=""
    while IFS= read -r _f; do _rows="${_rows}$(_describe "$_f")
"; done <<HIT_EOF
$_hits
HIT_EOF
    _next; add_finding "$_ID" "$CAT" "remote_access_tool" \
        "${_tool} traces found: confirm that this tool is allowed here" "true" "medium" \
        "$(json_obj tool "$_tool" files "$_rows")" "$_tid"
done <<'TOOLS_EOF'
AnyDesk|T1219|/etc/anydesk /var/log/anydesk.trace ~/.anydesk/ad.trace ~/.anydesk/connection_trace.txt ~/.anydesk/user.conf
TeamViewer|T1219|/opt/teamviewer/tv_bin/teamviewerd /var/log/teamviewer15 ~/.config/teamviewer
RustDesk|T1219|/usr/bin/rustdesk /usr/share/rustdesk ~/.config/rustdesk
ScreenConnect|T1219|/opt/connectwisecontrol-* /opt/screenconnect-*
MeshCentral agent|T1219|/usr/local/mesh_services /usr/local/mesh
Tactical RMM agent|T1219|/usr/local/bin/tacticalagent /etc/tacticalagent
Splashtop|T1219|/opt/splashtop-streamer
DWService agent|T1219|/usr/share/dwagent
WireGuard tunnel|T1572|/etc/wireguard/*.conf
OpenVPN tunnel|T1572|/etc/openvpn/*.conf /etc/openvpn/client/*.conf /etc/openvpn/client/*.ovpn
Tailscale|T1572|/var/lib/tailscale/tailscaled.state
ZeroTier|T1572|/var/lib/zerotier-one/identity.public
Cloudflare tunnel|T1572|/etc/cloudflared ~/.cloudflared
ngrok tunnel|T1572|~/.config/ngrok/ngrok.yml ~/.ngrok2/ngrok.yml /usr/local/bin/ngrok
Reverse tunnel tool|T1572|/etc/frp /usr/local/bin/frpc /usr/local/bin/chisel /usr/local/bin/ligolo-agent /usr/local/bin/gost
rclone cloud copy|T1567.002|~/.config/rclone/rclone.conf
TOOLS_EOF

log_info "Collecting user traces..."
_home_group user_trace "Recent files, trash and tool history" "T1083" list \
    .local/share/recently-used.xbel .local/share/Trash/info .lesshst .viminfo .wget-hsts .python_history .mysql_history \
    .psql_history .sqlite_history .node_repl_history .rediscli_history .config/mc/history .local/share/mc/history .selected_editor

# Names of recently opened and deleted files (newest first)
for _h in $_HOMES; do
    _x="$(rp "$_h")/.local/share/recently-used.xbel"
    if [ -f "$_x" ] && [ -r "$_x" ]; then
        _rec=$(head -c 2097152 "$_x" | tr -d '\000' | sed -n 's/.*<bookmark href="\([^"]*\)".*modified="\([^"]*\)".*/\2 \1/p' | sort -r | head -200)
        if [ -n "$_rec" ]; then
            _next; add_finding "$_ID" "$CAT" "recent_files" "Recently opened files of ${_h}" "false" "info" \
                "$(json_obj home "$_h" recent "$_rec")" "T1083"
        fi
    fi
    _x="$(rp "$_h")/.local/share/Trash/info"
    if [ -d "$_x" ]; then
        _del=$(find "$_x" -maxdepth 1 -type f -name '*.trashinfo' 2>/dev/null | head -200 | while IFS= read -r _f; do
            printf '%s %s\n' "$(sed -n 's/^DeletionDate=//p' "$_f" | head -1)" "$(sed -n 's/^Path=//p' "$_f" | head -1)"; done | sort -r)
        if [ -n "$_del" ]; then
            _next; add_finding "$_ID" "$CAT" "deleted_files" "Files moved to the trash by ${_h}" "false" "info" \
                "$(json_obj home "$_h" deleted "$_del")" "T1070.004"
        fi
    fi
done

_linger=$(_files /var/lib/systemd/linger | sed 's#.*/##' | sort -u)
if [ -n "$_linger" ]; then
    _next; add_finding "$_ID" "$CAT" "user_linger" "User services keep running without a logon for: $(printf '%s' "$_linger" | tr '\n' ' ')" \
        "false" "low" "$(json_obj users "$_linger")" "T1543.002"
fi
_group crash_dump "Crash dumps (may hold memory of an exploited program)" "T1005" list /var/crash /var/lib/systemd/coredump

# USB devices from the kernel log
_usb=$( { set +f; for _f in "$(rp /var/log)"/syslog* "$(rp /var/log)"/messages* "$(rp /var/log)"/kern.log*; do
        [ -f "$_f" ] && [ -r "$_f" ] || continue
        case "$_f" in *.gz) gzip -cd "$_f" 2>/dev/null ;; *) cat "$_f" 2>/dev/null ;; esac
    done; [ -z "${DFIR_ROOT:-}" ] && cmd_available journalctl && journalctl -k --no-pager -o short-iso 2>/dev/null; } \
    | grep -aE 'usb [0-9.-]+: (New USB device found|Product:|Manufacturer:|SerialNumber:)|usb-storage|Direct-Access' | tail -300 | cut -c1-250)
if [ -n "$_usb" ]; then
    _next; add_finding "$_ID" "$CAT" "usb_history" "USB devices seen by the kernel" "false" "info" \
        "$(json_obj events "$_usb")" "T1052.001"
fi

# Programs that use io_uring can avoid tools that only watch system calls.
if [ -z "${DFIR_ROOT:-}" ] && [ -d /proc/1 ]; then
    _ring=""
    set +f
    for _d in /proc/[0-9]*/fd; do
        # shellcheck disable=SC2012
        ls -l "$_d" 2>/dev/null | grep -q 'io_uring' && _ring="${_ring}$(printf '%s' "$_d" | cut -d/ -f3) $(readlink "${_d%/fd}/exe" 2>/dev/null)
"
    done
    set -f
    if [ -n "$_ring" ]; then
        _next; add_finding "$_ID" "$CAT" "io_uring" "Programs using io_uring (some monitoring tools cannot see their file and network use)" \
            "false" "low" "$(json_obj processes "$_ring" setting "$(cat /proc/sys/kernel/io_uring_disabled 2>/dev/null)")" "T1685"
    fi
fi

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
