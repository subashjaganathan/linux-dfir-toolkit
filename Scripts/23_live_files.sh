#!/usr/bin/env bash
# =============================================================================
# 23_live_files.sh - Files that exist only while a program runs, and raw process data
# Linux DFIR Toolkit
#
#   deleted programs     a running program whose file was removed: copied from /proc/PID/exe
#   deleted libraries    the same for code loaded into a program: /proc/PID/map_files
#   deleted open files   files that a program still holds open, and memfd files (never on disk)
#   process data         status, maps, command line, limits, cgroup, mounts, open files, stack
#                        of every process. Values of variables that look like passwords are masked
#   command output       firewall, timers, hardware, boot, security modules, tracing, packages
#
# These files are gone when the program ends or the machine stops, so this runs early.
# Programs are saved without the right to execute and with the ending .deleted.
# Limits: DFIR_LIVE_FILEMB (one file, default 100), DFIR_LIVE_MAXMB (all, default 1024).
#
# MITRE: T1070.004, T1620, T1036, T1055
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
init_collector "live_files"

CAT="live_files"
_seq=0
_next() { _seq=$((_seq+1)); _ID=$(printf 'LVF-%03d' "$_seq"); }
_num() { case "$1" in ''|*[!0-9]*) echo "$2" ;; *) echo "$1" ;; esac; }

if [ -n "${DFIR_ROOT:-}" ]; then
    _next; add_finding "$_ID" "$CAT" "not_available" "Live files exist only on a running machine, not in an image" "false" "info" '{}' ""
    _output_file=$(emit_json) || exit 1; printf '%s\n' "$_output_file"; exit 0
fi

_DIR="${DFIR_OUTPUT}/LiveFiles_${DFIR_CASE}"
mkdir -p "$_DIR/deleted" "$_DIR/commands" 2>/dev/null
_FILE_MAX=$(( $(_num "${DFIR_LIVE_FILEMB:-}" 100) * 1048576 ))
_LEFT=$(( $(_num "${DFIR_LIVE_MAXMB:-}" 1024) * 1048576 ))
_free=$(df -Pk "$DFIR_OUTPUT" 2>/dev/null | awk 'NR==2 {print $4}'); _free=$(_num "$_free" 0)
[ "$_free" -gt 0 ] && [ $((_free / 4)) -lt $((_LEFT / 1024)) ] && _LEFT=$((_free / 4 * 1024))

# -- Deleted files that a program keeps alive ---------------------------------------------
log_info "Saving deleted files that are still in use..."
_seen=" "; _rows=""; _progs=""; _count=0; _not=""
# _save PROC_PATH LINK_TARGET PID KIND
_save() {
    local _key _size _name _dst _sha _what
    _key=$(stat -Lc '%d:%i' "$1" 2>/dev/null) || return 0
    case "$_seen" in *" $_key "*) return 0 ;; esac
    [ "$(stat -Lc '%F' "$1" 2>/dev/null)" = "regular file" ] || return 0      # never a device or pipe
    _seen="${_seen}${_key} "
    _size=$(stat -Lc '%s' "$1" 2>/dev/null); _size=$(_num "$_size" 0)
    [ "$_size" -gt 0 ] || return 0
    _what="${2% (deleted)}"
    if [ "$_size" -gt "$_FILE_MAX" ] || [ "$_size" -gt "$_LEFT" ]; then
        _not="${_not}${_what} (PID $3, ${_size} bytes)
"; return 0
    fi
    _name=$(basename "$_what" | tr -c 'A-Za-z0-9._\n-' '_' | cut -c1-60)
    _dst="$_DIR/deleted/$3_$4_${_name}.deleted"
    [ -e "$_dst" ] && _dst="$_DIR/deleted/$3_$4_${_key#*:}_${_name}.deleted"
    head -c "$_size" "$1" > "$_dst" 2>/dev/null      # a file that grows while it is read cannot fill the disk
    [ -s "$_dst" ] || { rm -f "$_dst"; _not="${_not}${_what} (PID $3, not readable)
"; return 0; }
    chmod 600 "$_dst" 2>/dev/null
    _sha=$(sha256_file "$_dst"); _LEFT=$((_LEFT - _size)); _count=$((_count + 1))
    _rows="${_rows}PID $3 $4 ${_size} bytes sha256:${_sha} ${_what} -> $(basename "$_dst")
"
    [ "$4" = "program" ] && _progs="${_progs}$3|${_size}|${_sha}|$(basename "$_dst")|${_what}
"
    return 0
}
for _p in /proc/[0-9]*; do
    _pid=${_p#/proc/}
    [ "$_pid" = "$$" ] && continue
    _t=$(readlink "$_p/exe" 2>/dev/null) || continue
    case "$_t" in *" (deleted)"|/memfd:*) _save "$_p/exe" "$_t" "$_pid" program ;; esac
    if grep -q '(deleted)$' "$_p/maps" 2>/dev/null; then
        while read -r _range _perm _ _ _ _path; do
            case "$_perm" in *x*) ;; *) continue ;; esac
            case "$_path" in *"(deleted)") _save "$_p/map_files/$_range" "$_path" "$_pid" library ;; esac
        done < "$_p/maps" 2>/dev/null
    fi
    for _f in "$_p"/fd/*; do
        _t=$(readlink "$_f" 2>/dev/null) || continue
        case "$_t" in *" (deleted)"|/memfd:*) _save "$_f" "$_t" "$_pid" open ;; esac
    done
done
while IFS='|' read -r _pid _size _sha _saved _path; do
    [ -n "$_pid" ] || continue
    # After an update many services run the old, removed file: only odd places are a warning.
    _sus=false; _sev=info
    case "$_path" in /tmp/*|/var/tmp/*|/dev/shm/*|/run/user/*|/home/*|/root/*|*/.*) _sus=true; _sev=high ;; /memfd:*) _sus=true; _sev=medium ;; esac
    _next; add_finding "$_ID" "$CAT" "deleted_program_saved" "Program saved although its file was deleted: ${_path} (PID ${_pid})" "$_sus" "$_sev" \
        "$(json_obj path "$_path" pid "$_pid" command "$(tr '\000' ' ' < "/proc/$_pid/cmdline" 2>/dev/null | cut -c1-500)" size "$_size" sha256 "$_sha" saved_as "LiveFiles_${DFIR_CASE}/deleted/$_saved")" "T1070.004,T1620"
done <<EOF
$_progs
EOF
_next; add_finding "$_ID" "$CAT" "deleted_in_use" "Deleted files that were still in use: ${_count} saved" "false" "info" \
    "$(json_obj saved "$_rows" not_saved "$_not" folder "LiveFiles_${DFIR_CASE}/deleted")" "T1070.004"

# -- Raw data of every process ------------------------------------------------------------
log_info "Saving raw process data..."
_PROC="$_DIR/processes"; mkdir -p "$_PROC"; _n=0
for _p in /proc/[0-9]*; do
    _pid=${_p#/proc/}; [ -d "$_p" ] || continue
    {
        for _k in status maps limits cgroup mountinfo stack wchan sched io oom_score loginuid sessionid uid_map net/dev; do
            [ -r "$_p/$_k" ] || continue
            [ "$_k" = mountinfo ] && [ "$(readlink "$_p/ns/mnt" 2>/dev/null)" = "$(readlink /proc/1/ns/mnt 2>/dev/null)" ] && [ "$_pid" != 1 ] && continue
            printf '===== %s\n' "$_k"; head -c 1048576 "$_p/$_k" 2>/dev/null; echo
        done
        printf '===== cmdline\n'; tr '\000' ' ' < "$_p/cmdline" 2>/dev/null; echo
        printf '===== environ (values that look like secrets are masked)\n'
        tr '\000' '\n' < "$_p/environ" 2>/dev/null | sed -E 's/^([^=]*([Pp][Aa][Ss][Ss]|[Pp][Ww][Dd]?_|[Ss][Ee][Cc][Rr][Ee][Tt]|[Tt][Oo][Kk][Ee][Nn]|[Kk][Ee][Yy]|[Cc][Rr][Ee][Dd]|[Aa][Uu][Tt][Hh])[^=]*)=.*/\1=[masked]/; s#(://[^:/@]*):[^@/]*@#\1:[masked]@#g'
        printf '===== links\n'; ls -l "$_p/exe" "$_p/cwd" "$_p/root" 2>/dev/null
        printf '===== namespaces\n'; ls -l "$_p/ns" 2>/dev/null
        printf '===== open files\n'; ls -l "$_p/fd" 2>/dev/null
        printf '===== threads\n'; ls "$_p/task" 2>/dev/null | tr '\n' ' '; echo
    } > "$_PROC/$_pid.txt" 2>/dev/null
    _n=$((_n + 1))
done
_arc=""
if cmd_available tar && tar -czf "$_DIR/processes.tar.gz" -C "$_DIR" processes 2>/dev/null; then
    rm -rf "$_PROC"; _arc=$(sha256_file "$_DIR/processes.tar.gz")
fi
_next; add_finding "$_ID" "$CAT" "process_data" "Raw data of ${_n} processes saved" "false" "info" \
    "$(json_obj file "LiveFiles_${DFIR_CASE}/processes.tar.gz" sha256 "$_arc")" "T1057"

# -- Output of system commands ------------------------------------------------------------
log_info "Saving the output of system commands..."
_ran=""; _none=""
_cmd() {      # NAME COMMAND...   only programs that are installed; nothing here changes the system
    local _o="$_DIR/commands/$1.txt" _nm="$1"; shift
    cmd_available "$1" || { _none="${_none}$1 "; return 0; }
    timeout 30 "$@" </dev/null 2>/dev/null | head -c 20971520 > "$_o"
    if [ -s "$_o" ]; then _ran="${_ran}${_nm}: $*
"; else rm -f "$_o"; fi
}
_cat() {      # NAME FILE...
    local _o="$_DIR/commands/$1.txt" _nm="$1" _f; shift
    for _f in "$@"; do [ -r "$_f" ] && { printf '===== %s\n' "$_f"; head -c 4194304 "$_f" 2>/dev/null; echo; }; done > "$_o"
    if [ -s "$_o" ]; then _ran="${_ran}${_nm}: $*
"; else rm -f "$_o"; fi
}
_cmd date date -u; _cmd clock timedatectl; _cmd uptime uptime
_cmd processes_tree ps -eo pid,ppid,user,lstart,etimes,stat,tty,rss,args --forest
_cmd top top -b -n 1; _cmd vmstat vmstat -s
_cmd sockets ss -anpeito; _cmd addresses ip -d address; _cmd links ip -s -d link; _cmd neighbours ip neigh
_cmd routes ip route show table all; _cmd route_rules ip rule; _cmd tunnels ip -d tunnel; _cmd net_namespaces ip netns; _cmd xfrm ip xfrm policy
_cmd nftables nft list ruleset; _cmd iptables iptables-save -c; _cmd ip6tables ip6tables-save -c; _cmd ipsets ipset list
_cmd firewalld firewall-cmd --list-all-zones; _cmd ufw ufw status verbose; _cmd traffic_control tc -s qdisc; _cmd bridges bridge link
_cmd wifi nmcli device; _cmd bpf_programs bpftool prog; _cmd bpf_net bpftool net; _cmd bpf_maps bpftool map
_cmd units systemctl list-units --all --no-pager --plain; _cmd unit_files systemctl list-unit-files --no-pager --plain
_cmd timers systemctl list-timers --all --no-pager; _cmd systemd_sockets systemctl list-sockets --all --no-pager; _cmd unit_overrides systemd-delta --no-pager
_cmd boots journalctl --list-boots --no-pager; _cmd crashes coredumpctl list --no-pager; _cmd sessions loginctl list-sessions --no-pager
_cmd open_files lsof -nP; _cmd mounts findmnt -A; _cmd block_devices lsblk -O; _cmd block_ids blkid; _cmd space df -aT; _cmd inodes df -i
_cmd raid mdadm --detail --scan; _cmd volumes lvs -a -o +devices; _cmd volume_groups vgs; _cmd crypt dmsetup table; _cmd zfs zpool status; _cmd btrfs btrfs subvolume list /
_cmd pci lspci -vnn; _cmd usb lsusb -v; _cmd hardware dmidecode; _cmd cpu lscpu; _cmd boot_entries efibootmgr -v; _cmd secure_boot mokutil --sb-state; _cmd machine_keys mokutil --list-enrolled
_cmd selinux sestatus -v; _cmd apparmor aa-status; _cmd audit_rules auditctl -l; _cmd audit_state auditctl -s
_cmd modules lsmod; _cmd kernel_settings sysctl -a; _cmd kernel_log dmesg -T
_cmd accounting lastcomm; _cmd snaps snap list --all; _cmd flatpaks flatpak list; _cmd at_jobs atq; _cmd print_jobs lpstat -t
_cmd nfs_exports exportfs -v; _cmd nfs_mounts showmount -a; _cmd samba smbstatus; _cmd virtual_machines virsh list --all; _cmd tmux tmux ls; _cmd screen screen -ls
_cat kernel_state /proc/version /proc/cmdline /proc/sys/kernel/tainted /proc/modules /proc/filesystems /proc/swaps /proc/meminfo /proc/interrupts /proc/iomem /proc/ioports /proc/crypto /proc/locks /proc/key-users /proc/sys/kernel/random/boot_id
_cat kernel_symbols /proc/kallsyms
_cat network_state /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 /proc/net/raw /proc/net/raw6 /proc/net/packet /proc/net/unix /proc/net/icmp /proc/net/arp /proc/net/route /proc/net/ipv6_route /proc/net/netlink /proc/net/snmp /proc/net/protocols
_cat hidden_starters /proc/sys/fs/binfmt_misc/* /proc/sys/kernel/core_pattern /proc/sys/kernel/modprobe /sys/kernel/uevent_helper /proc/sys/kernel/poweroff_cmd
_cat kernel_tracing /sys/kernel/debug/kprobes/list /sys/kernel/tracing/kprobe_events /sys/kernel/tracing/uprobe_events /sys/kernel/tracing/enabled_functions /sys/kernel/tracing/current_tracer
_cat shared_memory /proc/sysvipc/shm /proc/sysvipc/sem /proc/sysvipc/msg
_cat crash_store /sys/fs/pstore/*
# The last screen of each text console
_cat consoles /dev/vcs1 /dev/vcs2 /dev/vcs3 /dev/vcs4 /dev/vcs5 /dev/vcs6
[ -n "$_ran" ] && _next && add_finding "$_ID" "$CAT" "command_output" "Output of $(printf '%s' "$_ran" | grep -c .) system commands and state files saved" "false" "info" \
    "$(json_obj folder "LiveFiles_${DFIR_CASE}/commands" saved "$_ran" not_installed "$_none")" "T1082"

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
