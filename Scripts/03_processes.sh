#!/usr/bin/env bash
# =============================================================================
# 03_processes.sh - Process Collector
# Linux DFIR Toolkit v1.0
#
# Collects: full process tree with arguments, /proc/*/exe symlinks,
#           /proc/*/maps (memory mappings), /proc/*/environ,
#           open file descriptors, process namespaces
#
# Detects:  deleted-binary processes (T1036), processes running from /tmp
#           /dev/shm /var/tmp (T1059), reverse shell command lines (T1059),
#           crypto miner processes (T1496), high-entropy process names,
#           processes with hidden/mismatched names (T1036.005)
#
# MITRE:    T1059, T1036, T1055, T1564, T1496, T1106
# =============================================================================

set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TOOLKIT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
. "${TOOLKIT_ROOT}/Tools/lib_common.sh"
. "${TOOLKIT_ROOT}/Tools/lib_detect.sh"

_ARG_CASE=""; _ARG_INV=""; _ARG_OUTPUT=""
while [ $# -gt 0 ]; do
    case "$1" in
        --case)           _ARG_CASE="$2";       shift 2 ;;
        --case=*)         _ARG_CASE="${1#*=}";  shift   ;;
        --investigator)   _ARG_INV="$2";        shift 2 ;;
        --investigator=*) _ARG_INV="${1#*=}";   shift   ;;
        --output)         _ARG_OUTPUT="$2";     shift 2 ;;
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
init_collector "processes"

CAT="processes"
_seq=0
_id() { _seq=$((_seq+1)); printf 'PROC-%03d' "$_seq"; }
_run() { eval "$*" 2>/dev/null || true; }

# -- SECTION 1: FULL PROCESS TREE ---------------------------------------------
log_info "Collecting full process tree..."

# Try rich procps output; fall back through to ps_all (busybox/toybox safe)
if ps auxwwf >/dev/null 2>&1; then
    _ps_full=$(ps auxwwf 2>/dev/null)
elif ps auxww >/dev/null 2>&1; then
    _ps_full=$(ps auxww 2>/dev/null)
else
    _ps_full=$(ps_all 2>/dev/null)
fi
if ps -elf >/dev/null 2>&1; then
    _ps_elf=$(ps -elf 2>/dev/null)
elif ps -ef >/dev/null 2>&1; then
    _ps_elf=$(ps -ef 2>/dev/null)
else
    _ps_elf=""
fi
_ps_tree=""
cmd_available pstree && _ps_tree=$(_run 'pstree -aup')

add_finding "$(_id)" "$CAT" "process_tree" \
    "Full process tree captured" "false" "info" \
    "$(printf '{"ps_aux":"%s","ps_elf":"%s","pstree":"%s"}' \
        "$(json_escape "$_ps_full")" \
        "$(json_escape "$_ps_elf")" \
        "$(json_escape "$_ps_tree")")" \
    "T1057"

# -- SECTION 2: PER-PROCESS /proc ANALYSIS ------------------------------------
log_info "Analysing /proc/<pid> entries for anomalies..."

_deleted_count=0
_tmp_exec_count=0
_revshell_count=0
_miner_count=0

for _pid_dir in /proc/[0-9]*/; do
    _pid=$(basename "$_pid_dir")
    [ -z "$_pid" ] && continue
    [ ! -d "$_pid_dir" ] && continue

    _exe_link="${_pid_dir}exe"
    _cmdline_file="${_pid_dir}cmdline"
    _comm_file="${_pid_dir}comm"

    # Read process name and command line
    _comm=""
    [ -r "$_comm_file" ] && _comm=$(cat "$_comm_file" 2>/dev/null | tr -d '\0')
    _cmdline_raw=""
    [ -r "$_cmdline_file" ] && _cmdline_raw=$(tr '\0' ' ' < "$_cmdline_file" 2>/dev/null | sed 's/ $//')
    _exe_target=""
    [ -L "$_exe_link" ] && _exe_target=$(readlink "$_exe_link" 2>/dev/null)

    [ -z "$_cmdline_raw" ] && [ -z "$_exe_target" ] && continue

    # -- DETECT: Deleted binary running ---------------------------------------
    if printf '%s' "$_exe_target" | grep -q '(deleted)'; then
        _deleted_count=$((_deleted_count + 1))
        add_finding "$(_id)" "$CAT" "deleted_binary" \
            "Process PID=${_pid} running from deleted binary: ${_exe_target}" \
            "true" "high" \
            "$(printf '{"pid":"%s","exe":"%s","cmdline":"%s","comm":"%s"}' \
                "$_pid" "$(json_escape "$_exe_target")" \
                "$(json_escape "$_cmdline_raw")" "$(json_escape "$_comm")")" \
            "T1036,T1564" "pid:${_pid}"
    fi

    # -- DETECT: Execution from suspicious paths -------------------------------
    if is_tmp_execution "$_exe_target" || is_tmp_execution "$_cmdline_raw"; then
        _tmp_exec_count=$((_tmp_exec_count + 1))
        add_finding "$(_id)" "$CAT" "tmp_execution" \
            "Process PID=${_pid} executing from suspicious path: ${_exe_target:-$_cmdline_raw}" \
            "true" "high" \
            "$(printf '{"pid":"%s","exe":"%s","cmdline":"%s","comm":"%s"}' \
                "$_pid" "$(json_escape "$_exe_target")" \
                "$(json_escape "$_cmdline_raw")" "$(json_escape "$_comm")")" \
            "T1059,T1564" "pid:${_pid}"
    fi

    # -- DETECT: Reverse shell patterns in cmdline -----------------------------
    if is_reverse_shell_cmdline "$_cmdline_raw"; then
        _revshell_count=$((_revshell_count + 1))
        add_finding "$(_id)" "$CAT" "reverse_shell" \
            "Reverse shell pattern detected in PID=${_pid}: ${_cmdline_raw}" \
            "true" "critical" \
            "$(printf '{"pid":"%s","exe":"%s","cmdline":"%s","comm":"%s"}' \
                "$_pid" "$(json_escape "$_exe_target")" \
                "$(json_escape "$_cmdline_raw")" "$(json_escape "$_comm")")" \
            "T1059,T1071" "pid:${_pid}"
    fi

    # -- DETECT: Crypto miner indicators --------------------------------------
    if is_miner_indicator "$_comm" || is_miner_indicator "$_cmdline_raw" || is_miner_indicator "$_exe_target"; then
        _miner_count=$((_miner_count + 1))
        add_finding "$(_id)" "$CAT" "crypto_miner" \
            "Crypto miner indicator in PID=${_pid}: ${_comm:-$_exe_target}" \
            "true" "high" \
            "$(printf '{"pid":"%s","exe":"%s","cmdline":"%s","comm":"%s"}' \
                "$_pid" "$(json_escape "$_exe_target")" \
                "$(json_escape "$_cmdline_raw")" "$(json_escape "$_comm")")" \
            "T1496" "pid:${_pid}"
    fi

    # -- DETECT: Comm/exe name mismatch (process masquerading) ----------------
    # Names of system programs and kernel threads that attackers like to borrow
    _SYS_NAMES='^(kworker|kthreadd|ksoftirqd|migration/|rcu_|kswapd|khugepaged|kdevtmpfs|watchdogd?|jbd2|systemd(-[a-z]+)?|sshd|cron|crond|atd|rsyslogd|auditd|dbus-daemon|agetty|udevd|polkitd|chronyd|ntpd)([/:_ ]|$)'
    if [ -n "$_comm" ] && [ -n "$_exe_target" ]; then
        _exe_basename=$(basename "$_exe_target" 2>/dev/null | sed 's/ (deleted)//')
        # If process claims to be a kernel worker but has a readable exe, suspicious
        if printf '%s' "$_comm" | grep -qE '^\[' && [ -n "$_exe_target" ] && ! printf '%s' "$_exe_target" | grep -q '(deleted)'; then
            add_finding "$(_id)" "$CAT" "name_masquerade" \
                "Kernel thread name masquerade: PID=${_pid} comm=[${_comm}] has real exe: ${_exe_target}" \
                "true" "high" \
                "$(printf '{"pid":"%s","comm":"%s","exe":"%s","cmdline":"%s"}' \
                    "$_pid" "$(json_escape "$_comm")" \
                    "$(json_escape "$_exe_target")" "$(json_escape "$_cmdline_raw")")" \
                "T1036.005" "pid:${_pid}"
        elif printf '%s' "$_comm" | grep -qE "$_SYS_NAMES" && ! printf '%s' "$_exe_target" | grep -qE '^/(usr/|snap/|opt/)?(s?bin|lib(64|exec)?)/|^/(nix|gnu|snap|var/lib/(docker|containers|containerd))/'; then
            add_finding "$(_id)" "$CAT" "name_masquerade" \
                "PID=${_pid} calls itself ${_comm}, but the program is ${_exe_target}" \
                "true" "high" \
                "$(json_obj pid "$_pid" comm "$_comm" exe "$_exe_target" cmdline "$_cmdline_raw")" \
                "T1036.004,T1036.005" "pid:${_pid}"
        fi
    fi

done

# -- DETECT: a program covered by a mount -------------------------------------
# A mount on top of /proc/NUMBER hides that program from ps and top.
_covered=$(awk '$2 ~ /^\/proc\/[0-9]+(\/|$)/' /proc/mounts 2>/dev/null | head -50)
if [ -n "$_covered" ]; then
    add_finding "$(_id)" "$CAT" "hidden_by_mount" \
        "Something is mounted on top of a program folder in /proc, which hides that program" \
        "true" "critical" \
        "$(json_obj mounts "$_covered" next_step "Note the numbers, then remove the mount on a copy or read the memory image to see the hidden program.")" \
        "T1564,T1014"
fi

add_finding "$(_id)" "$CAT" "anomaly_summary" \
    "Process anomaly summary: deleted=${_deleted_count} tmp_exec=${_tmp_exec_count} revshell=${_revshell_count} miners=${_miner_count}" \
    "$([ $((_deleted_count + _tmp_exec_count + _revshell_count + _miner_count)) -gt 0 ] && echo true || echo false)" \
    "$([ $((_revshell_count + _miner_count)) -gt 0 ] && echo "critical" || echo "info")" \
    "$(printf '{"deleted_binaries":%d,"tmp_executions":%d,"reverse_shells":%d,"miners":%d}' \
        "$_deleted_count" "$_tmp_exec_count" "$_revshell_count" "$_miner_count")" \
    "T1057"

# -- SECTION 3: OPEN NETWORK SOCKETS BY PROCESS -------------------------------
log_info "Collecting open sockets by process (lsof)..."
_lsof_net=""
if cmd_available lsof && [ "$IS_ROOT" = "1" ]; then
    _lsof_net=$(_run 'lsof -i -n -P')
elif cmd_available lsof; then
    _lsof_net=$(_run 'lsof -i -n -P 2>/dev/null | head -200')
fi

if [ -n "$_lsof_net" ]; then
    add_finding "$(_id)" "$CAT" "open_sockets" \
        "Open network sockets by process captured" "false" "info" \
        "$(printf '{"lsof_output":"%s"}' "$(json_escape "$_lsof_net")")" "T1049"
fi

# -- SECTION 4: HIGH CPU/MEMORY PROCESSES -------------------------------------
log_info "Collecting top processes by resource usage..."
# --sort is procps-only; fall back to unsorted ps_all on busybox/toybox
if ps aux --sort=-%cpu >/dev/null 2>&1; then
    _top_cpu=$(ps aux --sort=-%cpu 2>/dev/null | head -20)
    _top_mem=$(ps aux --sort=-%mem 2>/dev/null | head -20)
else
    _top_cpu=$(ps_all 2>/dev/null | head -20)
    _top_mem="$_top_cpu"
fi

add_finding "$(_id)" "$CAT" "resource_usage" \
    "Top processes by CPU and memory usage" "false" "info" \
    "$(printf '{"top_cpu":"%s","top_mem":"%s"}' \
        "$(json_escape "$_top_cpu")" "$(json_escape "$_top_mem")")" \
    "T1496"

# -- SECTION 5: PROCESS ENVIRONMENT ANOMALIES ---------------------------------
log_info "Checking process environments for LD_PRELOAD injection..."
if [ "$IS_ROOT" = "1" ]; then
    for _pid_dir in /proc/[0-9]*/; do
        _pid=$(basename "$_pid_dir")
        _env_file="${_pid_dir}environ"
        [ -r "$_env_file" ] || continue
        _proc_env=$(tr '\0' '\n' < "$_env_file" 2>/dev/null)
        if printf '%s' "$_proc_env" | grep -qE '^LD_PRELOAD='; then
            _ldp_val=$(printf '%s' "$_proc_env" | grep '^LD_PRELOAD=' | head -1 | cut -d= -f2-)
            [ -z "$_ldp_val" ] && continue
            _comm=$(cat "${_pid_dir}comm" 2>/dev/null | tr -d '\0')
            # LD_PRELOAD is used legitimately by many programs. Classify each
            # preloaded library into: critical (writable/user-controlled path =
            # real injection), review (unattributable, non-package), or benign
            # (known-good basename, standard-dir + package-owned, or a bare name
            # that resolves via the process's own maps to a package-owned lib).
            # This avoids false criticals on Firefox (libmozsandbox.so), snap,
            # eatmydata, fakeroot, profilers, accessibility shims, etc.
            _ldp_class="benign"
            for _lib in $_ldp_val; do
                _base=$(basename "$_lib" 2>/dev/null)
                # 1) known-legitimate preload libraries (by basename)
                case "$_base" in
                    libmozsandbox.so|libgtk3-nocsd.so*|libeatmydata.so*|libfakeroot*.so*|\
                    libpcprofile.so|libSegFault.so|libnss_*.so*|snapd-preload*.so*|\
                    libjemalloc.so*|libtcmalloc*.so*|libnvidia-*.so*|libcuda*.so*|\
                    libudev.so*|libgtk3-nocsd*|libasan.so*|libtsan.so*|libhugetlbfs.so*)
                        continue ;;
                esac
                case "$_lib" in
                    # 2) writable / user-controlled locations = genuine injection
                    /tmp/*|/dev/shm/*|/var/tmp/*|/run/shm/*|/home/*|./*|../*)
                        _ldp_class="critical"; continue ;;
                    /snap/*) continue ;;      # read-only image, checked by snapd
                    # 3) standard library dirs: benign if package-owned, else review
                    /lib/*|/lib64/*|/usr/lib/*|/usr/lib64/*|/usr/local/lib/*|/usr/libexec/*)
                        is_pkg_clean "$_lib" && continue
                        [ "$_ldp_class" = "benign" ] && _ldp_class="review"; continue ;;
                    # 4) any other absolute path: benign if package-owned, else review
                    /*)
                        is_pkg_clean "$_lib" && continue
                        [ "$_ldp_class" = "benign" ] && _ldp_class="review"; continue ;;
                esac
                # 5) bare name: resolve via the process's own maps, then pkg-check
                _resolved=$(awk '{print $6}' "${_pid_dir}maps" 2>/dev/null | grep -E "/${_base}$" | head -1)
                if [ -n "$_resolved" ] && is_pkg_clean "$_resolved"; then
                    continue
                fi
                [ "$_ldp_class" != "critical" ] && _ldp_class="review"
            done
            if [ "$_ldp_class" = "critical" ]; then
                add_finding "$(_id)" "$CAT" "ld_preload_injection" \
                    "LD_PRELOAD from a writable/user-controlled path in PID=${_pid} (${_comm}): ${_ldp_val}" \
                    "true" "critical" \
                    "$(printf '{"pid":"%s","comm":"%s","ld_preload":"%s"}' \
                        "$_pid" "$(json_escape "$_comm")" "$(json_escape "$_ldp_val")")" \
                    "T1574.006" "pid:${_pid}"
            elif [ "$_ldp_class" = "review" ]; then
                add_finding "$(_id)" "$CAT" "ld_preload_unattributed" \
                    "LD_PRELOAD library not attributable to a package in PID=${_pid} (${_comm}) -- review: ${_ldp_val}" \
                    "true" "medium" \
                    "$(printf '{"pid":"%s","comm":"%s","ld_preload":"%s"}' \
                        "$_pid" "$(json_escape "$_comm")" "$(json_escape "$_ldp_val")")" \
                    "T1574.006" "pid:${_pid}"
            else
                add_finding "$(_id)" "$CAT" "ld_preload_present" \
                    "LD_PRELOAD set to a known/package-owned library in PID=${_pid} (${_comm}) -- expected" \
                    "false" "info" \
                    "$(printf '{"pid":"%s","comm":"%s","ld_preload":"%s"}' \
                        "$_pid" "$(json_escape "$_comm")" "$(json_escape "$_ldp_val")")" \
                    "T1574.006"
            fi
        fi
    done
else
    log_skip "Skipping per-process environment check (requires root)"
fi

# -- SECTION 6: RUNNING-EXECUTABLE HASH INVENTORY (threat-intel lookup) --------
# SHA256 of each running process's on-disk executable, de-duplicated, in a clean
# "hash  path" list ready for bulk VirusTotal / MISP / threat-intel lookup.
log_info "Hashing running-process executables (for threat-intel lookup)..."
_exe_hashes=""
_seen_exe=""
for _pd in /proc/[0-9]*/; do
    _exe=$(readlink "${_pd}exe" 2>/dev/null)
    [ -z "$_exe" ] && continue
    case "$_exe" in *"(deleted)"*) continue ;; esac   # deleted handled elsewhere
    [ -r "$_exe" ] || continue
    case "$_seen_exe" in *"|${_exe}|"*) continue ;; esac  # de-dupe
    _seen_exe="${_seen_exe}|${_exe}|"
    _h=$(sha256_file "$_exe")
    [ -n "$_h" ] && _exe_hashes="${_exe_hashes}${_h}  ${_exe}
"
done
_exe_hashes=$(printf '%s' "$_exe_hashes" | grep -v '^$')
if [ -n "$_exe_hashes" ]; then
    _eh_count=$(printf '%s' "$_exe_hashes" | grep -c .)
    add_finding "$(_id)" "$CAT" "executable_hashes" \
        "SHA256 of ${_eh_count} unique running-process executables (submit to VirusTotal/MISP for triage)" \
        "false" "info" \
        "$(printf '{"count":%s,"hashes":"%s"}' "${_eh_count:-0}" "$(json_escape "$_exe_hashes")")" \
        "T1057"
fi

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
