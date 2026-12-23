#!/usr/bin/env bash
# =============================================================================
# 01_system_info.sh - System Information Collector
# Linux DFIR Toolkit v1.2.0
#
# Collects:
#   - Kernel version and boot parameters
#   - Distribution identity
#   - Uptime, load average, system time
#   - Hostname and FQDN
#   - Environment variables (current process + PID 1 if root)
#   - Mounted filesystems
#   - dmesg tail (last 100 lines)
#   - CPU and memory inventory
#   - Disk layout (lsblk)
#
# Detects:
#   - Disabled KASLR / SMEP / PTI in kernel cmdline (T1082)
#   - Unusual tmpfs mounts in sensitive directories (T1564)
#   - Suspicious or encoded environment variables (T1574)
#   - Dangerous sysctl values: ASLR off, ptrace unrestricted (T1082)
#   - PID 1 environment anomalies (possible container escape or injection)
#
# MITRE ATT&CK: T1082, T1614, T1564, T1574
# Standards: RFC 3227 (volatility order), NIST SP 800-86
# Output: JSON with embedded chain of custody + SHA256 findings hash
# =============================================================================

set -u

# =============================================================================
# BOOTSTRAP: locate the toolkit root regardless of where the script is called from
# =============================================================================
SCRIPT_PATH="$(cd "$(dirname "$0")" && pwd)"
TOOLKIT_ROOT="$(cd "${SCRIPT_PATH}/.." && pwd)"
TOOLS_DIR="${TOOLKIT_ROOT}/Tools"

# Source foundation libraries
# shellcheck source=../Tools/lib_common.sh
if [ ! -f "${TOOLS_DIR}/lib_common.sh" ]; then
    echo "[ERROR] lib_common.sh not found at ${TOOLS_DIR}/lib_common.sh" >&2
    exit 1
fi
# shellcheck source=../Tools/lib_detect.sh
if [ ! -f "${TOOLS_DIR}/lib_detect.sh" ]; then
    echo "[ERROR] lib_detect.sh not found at ${TOOLS_DIR}/lib_detect.sh" >&2
    exit 1
fi

# Export DFIR_SCRIPT_DIR so lib_common.sh can use it for the default output path
export DFIR_SCRIPT_DIR="$TOOLKIT_ROOT"

. "${TOOLS_DIR}/lib_common.sh"
. "${TOOLS_DIR}/lib_detect.sh"

# =============================================================================
# ARGUMENT PARSING
# Supports: --case, --investigator, --output, --debug
# Env fallbacks: DFIR_CASE, DFIR_INV, DFIR_OUTPUT
# If args missing and stdin is a tty, prompt interactively
# =============================================================================
_ARG_CASE=""
_ARG_INV=""
_ARG_OUTPUT=""

while [ $# -gt 0 ]; do
    case "$1" in
        --case)         _ARG_CASE="$2";    shift 2 ;;
        --case=*)       _ARG_CASE="${1#*=}"; shift  ;;
        --investigator) _ARG_INV="$2";     shift 2 ;;
        --investigator=*) _ARG_INV="${1#*=}"; shift ;;
        --output)       _ARG_OUTPUT="$2";  shift 2 ;;
        --output=*)     _ARG_OUTPUT="${1#*=}"; shift ;;
        --debug)        export DFIR_DEBUG=1; shift   ;;
        -h|--help)
            printf 'Usage: %s [--case CASE_ID] [--investigator NAME] [--output DIR] [--debug]\n' "$0" >&2
            printf 'Env vars: DFIR_CASE, DFIR_INV, DFIR_OUTPUT\n' >&2
            exit 0
            ;;
        *)
            log_warn "Unknown argument: $1 (ignored)"
            shift
            ;;
    esac
done

# Resolve with priority: CLI arg > env var > interactive prompt > default
DFIR_CASE=$(resolve_case_number "$_ARG_CASE")
DFIR_INV=$(resolve_investigator "$_ARG_INV")
DFIR_OUTPUT=$(resolve_output_dir "$_ARG_OUTPUT")
export DFIR_CASE DFIR_INV DFIR_OUTPUT

# =============================================================================
# PRE-FLIGHT CHECKS
# =============================================================================
detect_distro
check_privilege

if ! init_output_dir "$DFIR_OUTPUT"; then
    exit 1
fi

# =============================================================================
# COLLECTOR INIT
# =============================================================================
init_collector "system_info"

COLLECTOR_CAT="system_info"
_seq=0          # Finding sequence counter
_next_id() {
    _seq=$((_seq + 1))
    printf 'SYSINFO-%03d' "$_seq"
}

# =============================================================================
# HELPER: run a command, capture output, return empty string on failure
# =============================================================================
_run() {
    local out
    out=$(eval "$*" 2>/dev/null) || out=""
    printf '%s' "$out"
}

# =============================================================================
# SECTION 1: KERNEL VERSION AND BOOT PARAMETERS
# Most volatile system state first (RFC 3227)
# =============================================================================
log_info "Collecting kernel information..."

_uname_a=$(_run 'uname -a')
_kernel_release=$(_run 'uname -r')
_kernel_version=$(_run 'uname -v')
_machine=$(_run 'uname -m')
_os_name=$(_run 'uname -s')
_cmdline=""
[ -r /proc/cmdline ] && _cmdline=$(cat /proc/cmdline 2>/dev/null) || _cmdline=""

# Build structured data object
_kernel_data=$(printf \
    '{"uname_a":"%s","kernel_release":"%s","kernel_version":"%s","machine":"%s","os_name":"%s","cmdline":"%s"}' \
    "$(json_escape "$_uname_a")" \
    "$(json_escape "$_kernel_release")" \
    "$(json_escape "$_kernel_version")" \
    "$(json_escape "$_machine")" \
    "$(json_escape "$_os_name")" \
    "$(json_escape "$_cmdline")")

add_finding "$(_next_id)" "$COLLECTOR_CAT" "kernel" \
    "Kernel: ${_kernel_release} (${_machine})" \
    "false" "info" \
    "$_kernel_data" \
    "T1082"

# Detect suspicious kernel boot parameters
# nokaslr / nopti disable mitigations; debug params may indicate tampering
_cmdline_suspicious="false"
_cmdline_severity="info"
_cmdline_reasons=""

if printf '%s' "$_cmdline" | grep -qE '(nokaslr|nopti|nosmep|nosmap|nospectre|mitigations=off)'; then
    _cmdline_suspicious="true"
    _cmdline_severity="high"
    _cmdline_reasons="Security mitigations disabled in kernel cmdline"
fi
if printf '%s' "$_cmdline" | grep -qE '(init=/bin/bash|init=/bin/sh|single|emergency|rescue)'; then
    _cmdline_suspicious="true"
    _cmdline_severity="high"
    _cmdline_reasons="${_cmdline_reasons:+$_cmdline_reasons; }Emergency/single-user boot mode detected"
fi
if printf '%s' "$_cmdline" | grep -qiE '(rd\.break|systemd\.debug|break=mount|break=init)'; then
    _cmdline_suspicious="true"
    _cmdline_severity="medium"
    _cmdline_reasons="${_cmdline_reasons:+$_cmdline_reasons; }Initrd debug break parameter present"
fi

if [ "$_cmdline_suspicious" = "true" ]; then
    add_finding "$(_next_id)" "$COLLECTOR_CAT" "kernel_cmdline" \
        "Suspicious kernel boot parameters: ${_cmdline_reasons}" \
        "true" "$_cmdline_severity" \
        "$(printf '{"cmdline":"%s","reasons":"%s"}' "$(json_escape "$_cmdline")" "$(json_escape "$_cmdline_reasons")")" \
        "T1082,T1601"
fi

# =============================================================================
# SECTION 2: DISTRIBUTION AND OS IDENTITY
# =============================================================================
log_info "Collecting distribution information..."

_os_release=""
[ -r /etc/os-release ] && _os_release=$(cat /etc/os-release 2>/dev/null)
_issue=""
[ -r /etc/issue ] && _issue=$(cat /etc/issue 2>/dev/null | head -3)

_distro_data=$(printf \
    '{"distro_name":"%s","distro_version":"%s","distro_id":"%s","distro_pretty":"%s","pkg_manager":"%s","init_system":"%s","os_release_raw":"%s","issue":"%s"}' \
    "$(json_escape "$DISTRO_NAME")" \
    "$(json_escape "$DISTRO_VERSION")" \
    "$(json_escape "$DISTRO_ID")" \
    "$(json_escape "$DISTRO_PRETTY")" \
    "$(json_escape "$PKG_MGR")" \
    "$(json_escape "$INIT_SYSTEM")" \
    "$(json_escape "$_os_release")" \
    "$(json_escape "$_issue")")

add_finding "$(_next_id)" "$COLLECTOR_CAT" "distro" \
    "Distribution: ${DISTRO_PRETTY}" \
    "false" "info" \
    "$_distro_data" \
    "T1082,T1614"

# =============================================================================
# SECTION 3: UPTIME, LOAD, SYSTEM TIME
# =============================================================================
log_info "Collecting uptime and system time..."

_uptime=$(_run 'uptime')
_uptime_seconds=""
[ -r /proc/uptime ] && _uptime_seconds=$(awk '{print $1}' /proc/uptime 2>/dev/null)
_date_utc=$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null)
_date_local=$(date '+%Y-%m-%d %H:%M:%S %Z' 2>/dev/null)
_timezone=$(timedatectl show --property=Timezone --value 2>/dev/null || \
            cat /etc/timezone 2>/dev/null || \
            readlink /etc/localtime 2>/dev/null | sed 's|.*/zoneinfo/||' || \
            echo "unknown")
_loadavg=""
[ -r /proc/loadavg ] && _loadavg=$(cat /proc/loadavg 2>/dev/null)

_uptime_data=$(printf \
    '{"uptime_string":"%s","uptime_seconds":"%s","date_utc":"%s","date_local":"%s","timezone":"%s","loadavg":"%s"}' \
    "$(json_escape "$_uptime")" \
    "$(json_escape "$_uptime_seconds")" \
    "$(json_escape "$_date_utc")" \
    "$(json_escape "$_date_local")" \
    "$(json_escape "$_timezone")" \
    "$(json_escape "$_loadavg")")

add_finding "$(_next_id)" "$COLLECTOR_CAT" "uptime" \
    "System uptime: ${_uptime}" \
    "false" "info" \
    "$_uptime_data" \
    "T1082"

# Very short uptime on a server may indicate reboot to clear logs
_uptime_suspicious="false"
if [ -n "$_uptime_seconds" ]; then
    _short_uptime=$(awk -v u="$_uptime_seconds" 'BEGIN { print (u+0 < 300) ? "yes" : "no" }')
    if [ "$_short_uptime" = "yes" ]; then
        add_finding "$(_next_id)" "$COLLECTOR_CAT" "uptime" \
            "This machine started less than 5 minutes ago, so earlier memory contents are gone" \
            "false" "low" \
            "$(printf '{"uptime_seconds":"%s"}' "$(json_escape "$_uptime_seconds")")" \
            "T1070,T1529"
    fi
fi

# =============================================================================
# SECTION 4: HOSTNAME AND NETWORK IDENTITY
# =============================================================================
log_info "Collecting hostname information..."

_hostname=$(hostname 2>/dev/null || cat /etc/hostname 2>/dev/null || echo "unknown")
_fqdn=$(hostname -f 2>/dev/null || echo "unknown")
_hostname_file=""
[ -r /etc/hostname ] && _hostname_file=$(cat /etc/hostname 2>/dev/null)

# Mismatch between runtime hostname and /etc/hostname can indicate tampering
_hostname_suspicious="false"
_hostname_severity="info"
if [ -n "$_hostname_file" ] && [ "$_hostname" != "$_hostname_file" ]; then
    _hostname_suspicious="true"
    _hostname_severity="medium"
fi

_hostname_data=$(printf \
    '{"hostname":"%s","fqdn":"%s","etc_hostname":"%s","mismatch":%s}' \
    "$(json_escape "$_hostname")" \
    "$(json_escape "$_fqdn")" \
    "$(json_escape "$_hostname_file")" \
    "$_hostname_suspicious")

add_finding "$(_next_id)" "$COLLECTOR_CAT" "hostname" \
    "Hostname: ${_hostname} (FQDN: ${_fqdn})" \
    "$_hostname_suspicious" "$_hostname_severity" \
    "$_hostname_data" \
    "T1082"

# =============================================================================
# SECTION 5: ENVIRONMENT VARIABLES
# Collected for current process + PID 1 (if root - high value for container detect)
# =============================================================================
log_info "Collecting environment variables..."

# Current process environment
_env_current=$(env 2>/dev/null | sort)

# Build JSON array of all env vars, flag suspicious ones
_env_findings_buf=""
_env_susp_count=0

while IFS= read -r _env_line; do
    [ -z "$_env_line" ] && continue
    _env_name=$(printf '%s' "$_env_line" | cut -d= -f1)
    _env_value=$(printf '%s' "$_env_line" | cut -d= -f2-)

    if check_suspicious_env_var "$_env_name" "$_env_value"; then
        _env_susp_count=$((_env_susp_count + 1))
        add_finding "$(_next_id)" "$COLLECTOR_CAT" "environment" \
            "Suspicious environment variable: ${_env_name}" \
            "true" "medium" \
            "$(printf '{"name":"%s","value":"%s","source":"current_process"}' \
                "$(json_escape "$_env_name")" "$(json_escape "$_env_value")")" \
            "T1574,T1055"
    fi
done <<EOF
$_env_current
EOF

# Store full env dump as a single info finding (raw capture)
add_finding "$(_next_id)" "$COLLECTOR_CAT" "environment" \
    "Current process environment variables captured (${_env_susp_count} suspicious)" \
    "false" "info" \
    "$(printf '{"env_dump":"%s","suspicious_count":%d}' \
        "$(json_escape "$_env_current")" "$_env_susp_count")" \
    "T1082"

# PID 1 environment (requires root + readable /proc/1/environ)
if [ "$IS_ROOT" = "1" ] && [ -r /proc/1/environ ]; then
    # /proc/1/environ is NUL-delimited; convert to newlines
    _pid1_env=$(tr '\0' '\n' < /proc/1/environ 2>/dev/null | sort)
    _pid1_suspicious="false"

    # Check for unusual env vars in init/systemd that hint at compromise.
    # ERE has no lookahead, so test the two conditions separately:
    #   (a) any LD_PRELOAD set in PID 1, or
    #   (b) LD_LIBRARY_PATH set to a value NOT beginning with /
    _pid1_ld_hijack="false"
    if printf '%s' "$_pid1_env" | grep -qE '^LD_PRELOAD='; then
        _pid1_ld_hijack="true"
    fi
    _llp_val=$(printf '%s' "$_pid1_env" | grep '^LD_LIBRARY_PATH=' | head -1 | cut -d= -f2-)
    if [ -n "$_llp_val" ]; then
        case "$_llp_val" in
            /*) : ;;                       # absolute path = expected
            *)  _pid1_ld_hijack="true" ;;  # relative/empty = suspicious
        esac
    fi
    if [ "$_pid1_ld_hijack" = "true" ]; then
        _pid1_suspicious="true"
        add_finding "$(_next_id)" "$COLLECTOR_CAT" "environment" \
            "LD_PRELOAD or non-standard LD_LIBRARY_PATH found in PID 1 environment -- library hijack indicator" \
            "true" "high" \
            "$(printf '{"pid":1,"env_dump":"%s"}' "$(json_escape "$_pid1_env")")" \
            "T1574.006"
    fi

    add_finding "$(_next_id)" "$COLLECTOR_CAT" "environment" \
        "PID 1 (init/systemd) environment variables captured" \
        "$_pid1_suspicious" "info" \
        "$(printf '{"pid":1,"env_dump":"%s"}' "$(json_escape "$_pid1_env")")" \
        "T1082"
else
    [ "$IS_ROOT" != "1" ] && \
        log_skip "PID 1 environment requires root -- skipping /proc/1/environ"
fi

# =============================================================================
# SECTION 6: MOUNTED FILESYSTEMS
# =============================================================================
log_info "Collecting mounted filesystem information..."

_mounts=$(cat /proc/mounts 2>/dev/null || mount 2>/dev/null)
_mount_cmd=$(mount 2>/dev/null)
_df_output=$(_run 'df -h')

add_finding "$(_next_id)" "$COLLECTOR_CAT" "filesystems" \
    "Mounted filesystems captured" \
    "false" "info" \
    "$(printf '{"proc_mounts":"%s","df_output":"%s"}' \
        "$(json_escape "$_mounts")" "$(json_escape "$_df_output")")" \
    "T1082"

# Detection: tmpfs in sensitive locations (common for in-memory malware staging)
_suspicious_mounts=""
_is_wsl=no; grep -qi microsoft /proc/version 2>/dev/null && _is_wsl=yes
while IFS= read -r _mount_line; do
    [ -z "$_mount_line" ] && continue
    _mdev=$(printf '%s' "$_mount_line" | awk '{print $1}')
    _mpoint=$(printf '%s' "$_mount_line" | awk '{print $2}')
    _mtype=$(printf '%s' "$_mount_line" | awk '{print $3}')

    # tmpfs outside expected locations. Modern systemd creates many legitimate
    # tmpfs mounts under /run (credentials, service private dirs, snapd) -- these
    # are normal and must not be flagged.
    if [ "$_mtype" = "tmpfs" ]; then
        case "$_mpoint" in
            /tmp|/run|/dev/shm|/run/lock|/sys/fs/cgroup*|/run/user/*) : ;;  # expected
            /run/credentials/*|/run/systemd/*|/run/snapd/*|/run/qemu/*|/var/lib/*/shm) : ;;
            /dev|/run/user|/run/shm|/proc/*|/sys/firmware) : ;;       # containers and older systems
            /mnt/wsl|/mnt/wslg|/mnt/wslg/*|/tmp/.X11-unix)            # made by Windows Subsystem for Linux
                [ "$_is_wsl" = yes ] || _suspicious_mounts="${_suspicious_mounts}${_mount_line}|" ;;
            *)
                _suspicious_mounts="${_suspicious_mounts}${_mount_line}|"
                ;;
        esac
    fi

    # Bind mount of / or /etc (rootkit installation vector)
    if [ "$_mtype" = "bind" ] && printf '%s' "$_mpoint" | grep -qE '^(/etc|/bin|/usr/bin|/sbin)'; then
        _suspicious_mounts="${_suspicious_mounts}${_mount_line}|"
    fi
done <<EOF
$_mounts
EOF

if [ -n "$_suspicious_mounts" ]; then
    add_finding "$(_next_id)" "$COLLECTOR_CAT" "filesystems" \
        "Unusual filesystem mount detected: ${_suspicious_mounts}" \
        "true" "high" \
        "$(printf '{"mounts":"%s"}' "$(json_escape "${_suspicious_mounts%|}")")" \
        "T1564,T1036"
fi

# =============================================================================
# SECTION 6b: INSTALLED PACKAGE INVENTORY
# Full package list for LOLBins / initial-access / supply-chain analysis.
# (merged from the standalone InstalledPackages collector)
# =============================================================================
log_info "Collecting installed package inventory..."
_pkg_list=""
_pkg_count=0
case "$PKG_MGR" in
    dpkg)
        if cmd_available dpkg-query; then
            _pkg_list=$(dpkg-query -W -f='${Package} ${Version} ${Status}\n' 2>/dev/null)
        elif cmd_available dpkg; then
            _pkg_list=$(dpkg -l 2>/dev/null)
        fi
        ;;
    rpm)
        cmd_available rpm && _pkg_list=$(rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n' 2>/dev/null | sort)
        ;;
    apk)
        cmd_available apk && _pkg_list=$(apk info -v 2>/dev/null | sort)
        ;;
    pacman)
        cmd_available pacman && _pkg_list=$(pacman -Q 2>/dev/null)
        ;;
esac
[ -n "$_pkg_list" ] && _pkg_count=$(printf '%s\n' "$_pkg_list" | grep -c . )

add_finding "$(_next_id)" "$COLLECTOR_CAT" "packages" \
    "Installed package inventory captured (${_pkg_count} packages via ${PKG_MGR})" \
    "false" "info" \
    "$(printf '{"pkg_manager":"%s","package_count":%s,"packages":"%s"}' \
        "$(json_escape "$PKG_MGR")" "${_pkg_count:-0}" "$(json_escape "$_pkg_list")")" \
    "T1518"

# Recently installed packages (last 5 on dpkg) -- possible attacker tooling
if [ "$PKG_MGR" = "dpkg" ] && [ -r /var/log/dpkg.log ]; then
    _recent_pkgs=$(grep ' install ' /var/log/dpkg.log 2>/dev/null | tail -15)
    if [ -n "$_recent_pkgs" ]; then
        add_finding "$(_next_id)" "$COLLECTOR_CAT" "packages" \
            "Recently installed packages (dpkg.log) captured" \
            "false" "low" \
            "$(printf '{"recent_installs":"%s"}' "$(json_escape "$_recent_pkgs")")" \
            "T1518"
    fi
fi

# =============================================================================
# SECTION 7: SYSCTL (KERNEL PARAMETERS)
# Focus on security-relevant parameters; check for attacker-friendly values
# =============================================================================
log_info "Collecting sysctl parameters..."

if cmd_available sysctl; then
    _sysctl_all=$(sysctl -a 2>/dev/null | sort)

    add_finding "$(_next_id)" "$COLLECTOR_CAT" "sysctl" \
        "Kernel sysctl parameters captured" \
        "false" "info" \
        "$(printf '{"sysctl_dump":"%s"}' "$(json_escape "$_sysctl_all")")" \
        "T1082"

    # NOTE: per-value security analysis of sysctl is performed by 08_kernel.sh
    # (collector "kernel"). It is intentionally NOT duplicated here -- this
    # collector only preserves the full sysctl dump above. This avoids the same
    # finding being reported twice and double-counting in the risk score.
    :
else
    log_skip "sysctl not available"
fi

# =============================================================================
# SECTION 8: CPU AND MEMORY INVENTORY
# Useful for anomaly detection (unexpected CPU count = possible VM escape)
# =============================================================================
log_info "Collecting hardware inventory..."

_cpuinfo_summary=""
if [ -r /proc/cpuinfo ]; then
    _cpu_count=$(grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo "unknown")
    _cpu_model=$(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2 | sed 's/^ *//')
    _cpuinfo_summary="${_cpu_count}x ${_cpu_model}"
fi

_meminfo=""
if [ -r /proc/meminfo ]; then
    _memtotal=$(grep MemTotal /proc/meminfo 2>/dev/null | awk '{print $2, $3}')
    _memfree=$(grep MemAvailable /proc/meminfo 2>/dev/null | awk '{print $2, $3}')
    _meminfo="Total: ${_memtotal}, Available: ${_memfree}"
fi

_hw_data=$(printf \
    '{"cpu_summary":"%s","memory_summary":"%s"}' \
    "$(json_escape "$_cpuinfo_summary")" \
    "$(json_escape "$_meminfo")")

add_finding "$(_next_id)" "$COLLECTOR_CAT" "hardware" \
    "Hardware: ${_cpuinfo_summary} | ${_meminfo}" \
    "false" "info" \
    "$_hw_data" \
    "T1082"

# =============================================================================
# SECTION 9: BLOCK DEVICE LAYOUT
# lsblk provides physical disk map; useful for hidden partition detection
# =============================================================================
log_info "Collecting disk layout..."

_lsblk=""
if cmd_available lsblk; then
    _lsblk=$(_run 'lsblk -o NAME,SIZE,TYPE,MOUNTPOINT,LABEL,UUID,FSTYPE')
else
    log_skip "lsblk not available -- using /proc/partitions"
    _lsblk=$(cat /proc/partitions 2>/dev/null)
fi

add_finding "$(_next_id)" "$COLLECTOR_CAT" "disk_layout" \
    "Block device layout captured" \
    "false" "info" \
    "$(printf '{"lsblk":"%s"}' "$(json_escape "$_lsblk")")" \
    "T1082"

# =============================================================================
# SECTION 10: DMESG TAIL (kernel ring buffer)
# Last 100 lines -- recent module loads, errors, security subsystem messages
# =============================================================================
log_info "Collecting dmesg output..."

_dmesg_raw=""
if cmd_available dmesg; then
    if [ "$IS_ROOT" = "1" ]; then
        _dmesg_raw=$(dmesg 2>/dev/null | tail -100)
    else
        # Non-root may still work if kernel.dmesg_restrict=0
        _dmesg_raw=$(dmesg 2>/dev/null | tail -100)
        [ -z "$_dmesg_raw" ] && log_skip "dmesg restricted to root (kernel.dmesg_restrict=1)"
    fi
fi

if [ -n "$_dmesg_raw" ]; then
    add_finding "$(_next_id)" "$COLLECTOR_CAT" "dmesg" \
        "Kernel ring buffer (last 100 lines) captured" \
        "false" "info" \
        "$(printf '{"dmesg_tail":"%s"}' "$(json_escape "$_dmesg_raw")")" \
        "T1082"

    # Detect suspicious dmesg indicators: module taint, SELinux/AppArmor denials
    _dmesg_issues=""
    if printf '%s' "$_dmesg_raw" | grep -qiE '(Tainted:|Out of memory.*Killed process|segfault at|general protection fault|BUG:|WARNING:.*kernel)'; then
        _dmesg_issues="kernel taint or stability issues detected"
        add_finding "$(_next_id)" "$COLLECTOR_CAT" "dmesg" \
            "Kernel taint or critical error in dmesg: ${_dmesg_issues}" \
            "true" "medium" \
            "$(printf '{"relevant_lines":"%s"}' \
                "$(json_escape "$(printf '%s' "$_dmesg_raw" | grep -iE '(Tainted:|Out of memory.*Killed|segfault|general protection fault|BUG:|WARNING:.*kernel)' | head -20)")")" \
            "T1082,T1014"
    fi
    if printf '%s' "$_dmesg_raw" | grep -qiE '(audit:.*denied|apparmor.*DENIED|SELinux.*avc.*denied)'; then
        add_finding "$(_next_id)" "$COLLECTOR_CAT" "dmesg" \
            "Security subsystem (SELinux/AppArmor/audit) denial messages in dmesg" \
            "true" "low" \
            "$(printf '{"relevant_lines":"%s"}' \
                "$(json_escape "$(printf '%s' "$_dmesg_raw" | grep -iE '(audit.*denied|apparmor.*DENIED|SELinux.*avc.*denied)' | head -20)")")" \
            "T1685"
    fi
fi

# =============================================================================
# SECTION 11: RUNNING CONTAINERS DETECTION (lightweight check)
# Full container analysis is in 10_containers.sh; this just notes presence
# =============================================================================
log_info "Checking container runtime presence..."

_container_indicators=""
cmd_available docker  && _container_indicators="${_container_indicators}docker "
cmd_available podman  && _container_indicators="${_container_indicators}podman "
cmd_available containerd-shim && _container_indicators="${_container_indicators}containerd "
[ -S /var/run/docker.sock ] && _container_indicators="${_container_indicators}docker.sock "

# Check if WE are inside a container (affects evidence interpretation)
_in_container="false"
if [ -f /.dockerenv ] || grep -qa 'docker\|lxc\|containerd' /proc/1/cgroup 2>/dev/null; then
    _in_container="true"
    add_finding "$(_next_id)" "$COLLECTOR_CAT" "container_context" \
        "DFIR collection is running INSIDE a container -- host-level evidence will be limited" \
        "true" "high" \
        "$(printf '{"in_container":true,"dockerenv_present":%s}' \
            "$([ -f /.dockerenv ] && echo true || echo false)")" \
        "T1610,T1611"
fi

if [ -n "$_container_indicators" ]; then
    add_finding "$(_next_id)" "$COLLECTOR_CAT" "container_context" \
        "Container runtimes present: ${_container_indicators}" \
        "false" "info" \
        "$(printf '{"runtimes":"%s","in_container":%s}' \
            "$(json_escape "${_container_indicators%% }")" "$_in_container")" \
        "T1610"
fi

# =============================================================================
# EMIT OUTPUT
# =============================================================================
log_info "Writing output JSON..."
_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }

# Print the output path to stdout for the master runner to capture
printf '%s\n' "$_output_file"
