#!/usr/bin/env bash
# =============================================================================
# 21_live_state.sh - State that is lost at power-off, and rights that hide in files
# Linux DFIR Toolkit
#
#   tracked connections   /proc/net/nf_conntrack or conntrack
#   local sockets         /proc/net/unix with the program behind each one
#   shared memory         /proc/sysvipc
#   sessions              loginctl, ssh-agent sockets
#   name lookups          resolver settings and statistics
#   disks                 lsblk, LVM, RAID, encrypted volumes
#   known networks        saved Wi-Fi and wired profiles (never the passwords)
#   file rights           Linux capabilities: root powers without a SUID bit  T1548.001
#   system activity       sysstat files that show load and network over past days
#
# Reads only. DFIR_ROOT=/mnt/image reads the stored part of a mounted image.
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
init_collector "live_state"

CAT="live_state"
_seq=0
_next() { _seq=$((_seq+1)); _ID=$(printf 'LIVE-%03d' "$_seq"); }
# One record: SUBCATEGORY TITLE TEXT MITRE. Says so when a source gave nothing.
_missing=""
_record() {
    [ -n "${DFIR_ROOT:-}" ] && set -- "$1" "$2" "${3//"${DFIR_ROOT%/}"/}" "$4" "${5:-600}"
    if [ -z "$3" ]; then _missing="${_missing}${2}
"; return; fi
    _next; add_finding "$_ID" "$CAT" "$1" "$2: $(printf '%s\n' "$3" | wc -l | tr -d ' ') line(s)" "false" "info" \
        "$(json_obj text "$(printf '%s' "$3" | cut -c1-400 | head -n "${5:-600}")")" "$4"
}
_have() { cmd_available "$1"; }

if [ -z "${DFIR_ROOT:-}" ]; then
    log_info "Collecting live state..."
    _x=$(head -2000 /proc/net/nf_conntrack 2>/dev/null); [ -z "$_x" ] && _have conntrack && _x=$(timeout 20 conntrack -L 2>/dev/null | head -2000)
    _record tracked_connections "Connections tracked by the firewall, also ones that just ended" "$_x" "T1049" 2000

    _x=$(_have ss && timeout 20 ss -xap 2>/dev/null | awk 'NR == 1 || /LISTEN/' | head -400)
    [ -z "$_x" ] && _x=$(awk 'NR == 1 || $8 != ""' /proc/net/unix 2>/dev/null | head -400)
    _record local_sockets "Local sockets that wait for connections" "$_x" "T1559"

    _x=$(for _f in shm sem msg; do _n=$(awk 'NR > 1' "/proc/sysvipc/$_f" 2>/dev/null); [ -n "$_n" ] && { echo "== $_f"; head -1 "/proc/sysvipc/$_f"; printf '%s\n' "$_n"; }; done)
    _record shared_memory "Shared memory, semaphores and message queues" "$_x" "T1559"

    _x=$(_have loginctl && timeout 10 loginctl --no-legend --no-pager list-sessions 2>/dev/null | while read -r _s _; do
        timeout 5 loginctl show-session "$_s" -p Id -p Name -p Timestamp -p Remote -p RemoteHost -p Service -p Type -p State -p Leader 2>/dev/null | tr '\n' ' '; echo; done)
    _record sessions "Open sign-in sessions" "$_x" "T1078"

    _x=$(ls -ld /tmp/ssh-*/agent.* /run/user/*/keyring/ssh /run/user/*/ssh-agent* 2>/dev/null)
    if [ -n "$_x" ]; then
        _next; add_finding "$_ID" "$CAT" "ssh_agents" "Open SSH agents: root on this machine can use their keys to sign in elsewhere" "false" "low" \
            "$(json_obj sockets "$_x")" "T1563.001"
    fi

    _x=$( { _have resolvectl && { timeout 10 resolvectl status --no-pager; timeout 10 resolvectl statistics --no-pager; }; } 2>/dev/null)
    _record name_lookups "Resolver state" "$_x" "T1071.004"

    _x=$( { _have lsblk && timeout 20 lsblk -o NAME,KNAME,TYPE,SIZE,FSTYPE,UUID,MOUNTPOINT; _have pvs && timeout 20 pvs; _have lvs && timeout 20 lvs -o +devices; cat /proc/mdstat; ls -l /dev/mapper; } 2>/dev/null)
    _record disks "Disks, volumes and encryption" "$_x" "T1082"
fi

log_info "Collecting saved networks..."
_x=$( { set +f; for _f in "$(rp /etc/NetworkManager/system-connections)"/* "$(rp /etc/wpa_supplicant)"/*.conf "$(rp /etc/netplan)"/*.y*ml "$(rp /var/lib/iwd)"/*.psk; do
        [ -f "$_f" ] && [ -r "$_f" ] || continue
        printf '== %s (changed %s)\n' "$(_logical "$_f")" "$(stat -c '%y' "$_f" 2>/dev/null | cut -c1-19)"
        # Everything that can be a secret is left out.
        head -c 65536 "$_f" | tr -d '\000' | grep -viE 'psk|password|secret|key|token|pin' | grep -vE '^[[:space:]]*(#|$)' | head -40
    done; } 2>/dev/null)
_record saved_networks "Saved networks (passwords left out)" "$_x" "T1016"
_x=$(ls -l "$(rp /var/lib/NetworkManager/timestamps)" "$(rp /var/lib/NetworkManager/seen-bssids)" 2>/dev/null; sed 's/^/last used (seconds since 1970): /' "$(rp /var/lib/NetworkManager/timestamps)" 2>/dev/null)
_record network_use "When saved networks were last used" "$_x" "T1016"
_x=$(ls -l --time-style=long-iso "$(rp /var/log/sysstat)" "$(rp /var/log/sa)" 2>/dev/null)
_record system_activity "System activity files (sar -A -f FILE shows load and network of that day)" "$_x" "T1082"

# -- File capabilities: a program can have root powers without being SUID -----------------
log_info "Looking for file capabilities..."
if _have getcap; then
    _roots=""; for _d in / /usr /opt /home /root /tmp /var /srv /dev/shm; do [ -d "$(rp "$_d")" ] && _roots="${_roots} $(rp "$_d")"; done
    # One file system at a time, so network and other mounted disks are not walked.
    # shellcheck disable=SC2086
    _caps=$(for _d in $_roots; do timeout 120 find "$_d" -xdev -type f -perm /111 -exec getcap {} + 2>/dev/null; done | sort -u | head -500)
    _record file_capabilities "Programs with special rights (capabilities)" "$_caps" "T1548.001"
    while IFS= read -r _l; do
        [ -n "$_l" ] || continue
        case "$_l" in *cap_setuid*|*cap_setgid*|*cap_sys_admin*|*cap_sys_ptrace*|*cap_dac_override*|*cap_dac_read_search*|*cap_sys_module*|*cap_chown*|*cap_fowner*|*cap_setfcap*|*=ep|*=eip) ;; *) continue ;; esac
        _f=$(printf '%s' "$_l" | sed 's/ = cap_.*//; s/ cap_[a-z_,]*[=+].*//; s/ =e[ip]*$//')
        is_pkg_clean "$_f" && continue
        _sev=medium
        # An interpreter, a shell or a file anyone can replace gives root to every user at once.
        case "$(basename "$_f")" in python*|perl*|ruby*|php*|node|lua*|bash|sh|dash|zsh|vim*|find|tar|gdb|openssl|awk|gawk|mawk) _sev=high ;; esac
        case "$(_logical "$_f")" in /tmp/*|/var/tmp/*|/dev/shm/*|/home/*) _sev=high ;; esac
        _next; add_finding "$_ID" "$CAT" "capability" "This program can act as root without a password: $(_logical "$_f")" "true" "$_sev" \
            "$(json_obj path "$(_logical "$_f")" rights "${_l#"$_f"}" package_state "not from a package, or changed")" "T1548.001" "file:${_f}"
    done <<CAPS_EOF
$_caps
CAPS_EOF
else
    _missing="${_missing}File capabilities (getcap is not installed)
"
fi

if [ -n "$_missing" ]; then
    _next; add_finding "$_ID" "$CAT" "not_available" "Sources that gave nothing on this system" "false" "info" \
        "$(json_obj sources "$_missing" note "Empty, not installed, or root rights needed.")" ""
fi

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
