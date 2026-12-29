#!/usr/bin/env bash
# =============================================================================
# 08_kernel.sh - Kernel Module and Integrity Collector
# Linux DFIR Toolkit v1.3.1
#
# Collects: loaded modules (lsmod), /proc/modules, /proc/kallsyms (root),
#           module metadata (modinfo), sysctl security values,
#           /proc inconsistencies
#
# Detects:  module name mismatches between lsmod and /proc/modules (rootkit),
#           hidden modules (present in /proc/modules but not lsmod),
#           known rootkit module names, dangerous sysctl values,
#           kernel symbol address exposure, unsigned modules (T1014)
#
# MITRE:    T1014, T1547.006, T1082, T1685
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
init_collector "kernel"

CAT="kernel"
_seq=0
_id() { _seq=$((_seq+1)); printf 'KERN-%03d' "$_seq"; }
_run() { eval "$*" 2>/dev/null || true; }

# Known rootkit module names (overridable via signatures.conf SIG_ROOTKIT_MODULES)
_ROOTKIT_MODULES="${SIG_ROOTKIT_MODULES:-diamorphine reptile adore azazel necurs umbreon rkbreeder enyelkm kbeast suterusu modhide modhide_hide_module}"

# -- SECTION 1: LOADED MODULES (lsmod) ----------------------------------------
log_info "Collecting loaded kernel modules..."
_lsmod=""
cmd_available lsmod && _lsmod=$(_run 'lsmod')

add_finding "$(_id)" "$CAT" "loaded_modules" \
    "Loaded kernel modules captured" "false" "info" \
    "$(printf '{"lsmod":"%s"}' "$(json_escape "$_lsmod")")" \
    "T1082"

# -- SECTION 2: /proc/modules (raw kernel data) -------------------------------
log_info "Collecting /proc/modules..."
_proc_modules=""
[ -r /proc/modules ] && _proc_modules=$(cat /proc/modules 2>/dev/null)

add_finding "$(_id)" "$CAT" "proc_modules" \
    "/proc/modules captured" "false" "info" \
    "$(printf '{"raw":"%s"}' "$(json_escape "$_proc_modules")")" \
    "T1082"

# -- SECTION 3: ROOTKIT MODULE DETECTION --------------------------------------
log_info "Checking for known rootkit module names..."

# Check lsmod output for known rootkit names
# Match module name as first whitespace-delimited field (portable; no \b which is GNU-only).
for _rk_mod in $_ROOTKIT_MODULES; do
    if printf '%s' "$_lsmod" | awk -v m="$_rk_mod" 'tolower($1)==tolower(m){f=1} END{exit !f}'; then
        add_finding "$(_id)" "$CAT" "rootkit_module" \
            "Known rootkit module loaded: ${_rk_mod}" \
            "true" "critical" \
            "$(printf '{"module":"%s","source":"lsmod"}' "$(json_escape "$_rk_mod")")" \
            "T1014"
    fi
    if printf '%s' "$_proc_modules" | awk -v m="$_rk_mod" 'tolower($1)==tolower(m){f=1} END{exit !f}'; then
        add_finding "$(_id)" "$CAT" "rootkit_module_proc" \
            "Known rootkit module in /proc/modules: ${_rk_mod}" \
            "true" "critical" \
            "$(printf '{"module":"%s","source":"/proc/modules"}' "$(json_escape "$_rk_mod")")" \
            "T1014"
    fi
done

# -- SECTION 4: HIDDEN MODULE DETECTION (lsmod vs /proc/modules mismatch) -----
log_info "Checking for hidden modules (lsmod vs /proc/modules mismatch)..."
if [ -n "$_lsmod" ] && [ -n "$_proc_modules" ]; then
    # Extract module names from lsmod (col 1, skip header)
    _lsmod_names=$(printf '%s' "$_lsmod" | tail -n +2 | awk '{print $1}' | sort)
    # Extract module names from /proc/modules (col 1)
    _proc_mod_names=$(printf '%s' "$_proc_modules" | awk '{print $1}' | sort)

    # Modules in /proc/modules but NOT in lsmod = hidden.
    # Use temp files + grep -vxF (no process substitution; works without /dev/fd).
    _tmp_lsmod="${DFIR_OUTPUT}/.kern_lsmod_$$"
    _tmp_proc="${DFIR_OUTPUT}/.kern_proc_$$"
    printf '%s\n' "$_lsmod_names" > "$_tmp_lsmod" 2>/dev/null
    printf '%s\n' "$_proc_mod_names" > "$_tmp_proc" 2>/dev/null
    # Lines in proc-modules not present in lsmod
    _hidden_mods=$(grep -vxF -f "$_tmp_lsmod" "$_tmp_proc" 2>/dev/null | grep -v '^$')
    rm -f "$_tmp_lsmod" "$_tmp_proc" 2>/dev/null

    if [ -n "$_hidden_mods" ]; then
        add_finding "$(_id)" "$CAT" "hidden_modules" \
            "Modules present in /proc/modules but NOT in lsmod output -- rootkit hiding indicator" \
            "true" "critical" \
            "$(printf '{"hidden_modules":"%s"}' "$(json_escape "$_hidden_mods")")" \
            "T1014"
    fi
fi

# -- SECTION 5: MODULE DETAILS (modinfo) --------------------------------------
log_info "Collecting module metadata..."
if cmd_available modinfo && [ -n "$_lsmod" ]; then
    _unsigned_mods=""
    printf '%s' "$_lsmod" | tail -n +2 | awk '{print $1}' | while IFS= read -r _mod; do
        [ -z "$_mod" ] && continue
        _minfo=$(modinfo "$_mod" 2>/dev/null)
        # Check for unsigned modules (signer field absent or "(builtin)")
        if printf '%s' "$_minfo" | grep -q 'signer:'; then
            _signer=$(printf '%s' "$_minfo" | grep '^signer:' | head -1)
        else
            _signer="UNSIGNED"
            # Only flag modules not from standard paths
            _modpath=$(printf '%s' "$_minfo" | grep '^filename:' | awk '{print $2}')
            if ! printf '%s' "$_modpath" | grep -qE '^(/lib/modules|/usr/lib/modules)'; then
                printf '%s\n' "$_mod:${_modpath}" >> "${DFIR_OUTPUT}/.kern_unsigned_tmp_$$" 2>/dev/null
            fi
        fi
    done

    if [ -f "${DFIR_OUTPUT}/.kern_unsigned_tmp_$$" ]; then
        _unsigned_mods=$(cat "${DFIR_OUTPUT}/.kern_unsigned_tmp_$$" 2>/dev/null)
        rm -f "${DFIR_OUTPUT}/.kern_unsigned_tmp_$$"
        if [ -n "$_unsigned_mods" ]; then
            # Legitimate out-of-tree modules (VirtualBox/VMware guest additions,
            # NVIDIA, DKMS-built drivers) are commonly unsigned, so this is a
            # review item (medium) rather than an automatic high. The known
            # rootkit-module-name check above remains the high/critical signal.
            add_finding "$(_id)" "$CAT" "unsigned_modules" \
                "Unsigned / out-of-tree kernel modules present (review; often VM additions, NVIDIA, DKMS)" \
                "true" "medium" \
                "$(printf '{"modules":"%s"}' "$(json_escape "$_unsigned_mods")")" \
                "T1014,T1547.006"
        fi
    fi
fi

# -- SECTION 6: /proc/kallsyms (kernel symbol table) --------------------------
log_info "Checking /proc/kallsyms (requires root for addresses)..."
if [ -r /proc/kallsyms ]; then
    _kallsyms_lines=$(wc -l < /proc/kallsyms 2>/dev/null)
    # Check if addresses are exposed (non-zero) -- info leak
    _first_addr=$(head -1 /proc/kallsyms 2>/dev/null | awk '{print $1}')
    _addr_exposed="false"
    if [ "$_first_addr" != "0000000000000000" ] && [ -n "$_first_addr" ]; then
        _addr_exposed="true"
    fi
    add_finding "$(_id)" "$CAT" "kallsyms" \
        "/proc/kallsyms: ${_kallsyms_lines} symbols, addresses_exposed=${_addr_exposed}" \
        "$_addr_exposed" \
        "$([ "$_addr_exposed" = "true" ] && echo "medium" || echo "info")" \
        "$(printf '{"symbol_count":"%s","addresses_exposed":%s}' \
            "$_kallsyms_lines" "$_addr_exposed")" \
        "T1082"

    # Look for rootkit-specific symbol names. The symbol is the 3rd field of a
    # kallsyms line; match it specifically (not anywhere on the line) and use
    # rootkit-distinctive names to avoid matching benign symbols that merely
    # contain a substring like "hide". This is a REVIEW item (medium), since a
    # loose match should not auto-escalate to critical.
    if [ "$IS_ROOT" = "1" ]; then
        _susp_syms=$(awk '{print $3}' /proc/kallsyms 2>/dev/null | \
            grep -iE "${SIG_ROOTKIT_SYMBOLS:-(diamorphine|reptile_|^azazel|rootkit_|(^|_)backdoor_(shell|exec|cmd|init|hide)|hide_pid|hide_tcp|hide_file|hacked_|h4x|give_root|module_hide)}" | head -10)
        if [ -n "$_susp_syms" ]; then
            add_finding "$(_id)" "$CAT" "suspicious_kallsyms" \
                "Rootkit-pattern symbol name(s) in /proc/kallsyms -- review" "true" "medium" \
                "$(printf '{"symbols":"%s"}' "$(json_escape "$_susp_syms")")" \
                "T1014"
        fi
    fi
fi

# -- SECTION 7: SYSCTL SECURITY VALUES ----------------------------------------
log_info "Collecting security-relevant sysctl values..."
if cmd_available sysctl; then
    _sec_sysctl_keys="kernel.randomize_va_space kernel.kptr_restrict kernel.dmesg_restrict kernel.perf_event_paranoid kernel.yama.ptrace_scope kernel.sysrq net.core.bpf_jit_harden net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.rp_filter kernel.unprivileged_bpf_disabled kernel.unprivileged_userns_clone"

    _sysctl_results=""
    for _sk in $_sec_sysctl_keys; do
        _sv=$(sysctl -n "$_sk" 2>/dev/null)
        [ -z "$_sv" ] && continue
        _sysctl_results="${_sysctl_results}${_sk}=${_sv};"
        if check_suspicious_sysctl "$_sk" "$_sv"; then
            # Hardening-posture observation (e.g., ip_forward=1 is normal on
            # routers/VMs/containers; ASLR/kptr settings are config choices).
            # Low severity -- a review item, not an active-compromise indicator.
            add_finding "$(_id)" "$CAT" "insecure_sysctl" \
                "Weak kernel parameter (hardening review): ${_sk}=${_sv}" "true" "low" \
                "$(printf '{"key":"%s","value":"%s"}' \
                    "$(json_escape "$_sk")" "$(json_escape "$_sv")")" \
                "T1082,T1685"
        fi
    done

    add_finding "$(_id)" "$CAT" "sysctl_security_summary" \
        "Security sysctl values captured" "false" "info" \
        "$(printf '{"values":"%s"}' "$(json_escape "$_sysctl_results")")" \
        "T1082"
fi

# -- SECTION 8: KERNEL TAINT STATUS -------------------------------------------
log_info "Checking kernel taint status..."
_taint=0
[ -r /proc/sys/kernel/tainted ] && _taint=$(cat /proc/sys/kernel/tainted 2>/dev/null)
_taint_suspicious="false"
[ "$_taint" != "0" ] && _taint_suspicious="true"

add_finding "$(_id)" "$CAT" "kernel_taint" \
    "Kernel taint value: ${_taint} $([ "$_taint" != "0" ] && echo "(TAINTED)" || echo "(clean)")" \
    "$_taint_suspicious" \
    "$([ "$_taint" != "0" ] && echo "medium" || echo "info")" \
    "$(printf '{"taint_value":"%s","clean":%s}' \
        "$_taint" "$([ "$_taint" = "0" ] && echo true || echo false)")" \
    "T1014"

# -- SECTION 9: ROOTKIT FILE TRIPWIRES ----------------------------------------
log_info "Checking known rootkit file tripwires..."
_rk_present=$(check_rootkit_tripwires)
if [ -n "$_rk_present" ]; then
    add_finding "$(_id)" "$CAT" "rootkit_tripwires" \
        "Known rootkit artifact paths present on filesystem" \
        "true" "critical" \
        "$(printf '{"paths":"%s"}' "$(json_escape "$_rk_present")")" \
        "T1014"
fi

# -- SECTION 10: /proc INTEGRITY -----------------------------------------------
log_info "Checking /proc integrity..."
# Count PIDs visible in /proc vs ps output (discrepancy = hidden processes)
# Count /proc numeric entries portably (no GNU-only grep -c assumptions)
_proc_pid_count=$(ls /proc 2>/dev/null | grep -E '^[0-9]+$' | wc -l | tr -d ' ')
[ -z "$_proc_pid_count" ] && _proc_pid_count=0
# ps PID count: try procps syntax, fall back to busybox 'ps', then to /proc
if ps -A -o pid= >/dev/null 2>&1; then
    _ps_pid_count=$(ps -A -o pid= 2>/dev/null | grep -E '[0-9]' | wc -l | tr -d ' ')
elif ps -e >/dev/null 2>&1; then
    _ps_pid_count=$(ps -e 2>/dev/null | grep -cE '^[[:space:]]*[0-9]+' || true); _ps_pid_count=${_ps_pid_count:-0}
else
    # busybox ps: count data rows (minus header)
    _ps_pid_count=$(ps 2>/dev/null | grep -cE '^[[:space:]]*[0-9]+' || true); _ps_pid_count=${_ps_pid_count:-0}
fi
[ -z "$_ps_pid_count" ] && _ps_pid_count=0
_pid_diff=$(( _proc_pid_count - _ps_pid_count ))
# Allow some variance (kernel threads etc.)
_proc_suspicious="false"
[ "$_pid_diff" -gt 10 ] 2>/dev/null && _proc_suspicious="true"

add_finding "$(_id)" "$CAT" "proc_pid_count" \
    "/proc PIDs: ${_proc_pid_count}, ps PIDs: ${_ps_pid_count}, diff: ${_pid_diff}$([ "$_proc_suspicious" = "true" ] && echo " -- DISCREPANCY (hidden processes?)" || echo "")" \
    "$_proc_suspicious" \
    "$([ "$_proc_suspicious" = "true" ] && echo "high" || echo "info")" \
    "$(printf '{"proc_pids":%s,"ps_pids":%s,"difference":%s}' \
        "$_proc_pid_count" "$_ps_pid_count" "$_pid_diff")" \
    "T1014,T1057"

# -- SECTION 11: eBPF PROGRAMS (modern rootkit / C2 / hiding vector) ----------
# eBPF is increasingly used by rootkits and stealth C2 (e.g. TripleCross, BPFDoor).
# Enumerate loaded eBPF programs and maps via bpftool when present.
log_info "Enumerating eBPF programs/maps..."
if cmd_available bpftool && [ "$IS_ROOT" = "1" ]; then
    _bpf_progs=$(_run 'bpftool prog show')
    _bpf_maps=$(_run 'bpftool map show')
    if [ -n "$_bpf_progs" ]; then
        _bpf_count=$(printf '%s' "$_bpf_progs" | grep -cE '^[0-9]+:' 2>/dev/null || true); _bpf_count=${_bpf_count:-0}
        # Programs of type kprobe/tracepoint/xdp/sockops with a named tag can be
        # legitimate (systemd, cilium) OR stealth malware -- record for review.
        _bpf_susp="false"
        printf '%s' "$_bpf_progs" | grep -qiE '(bpfdoor|triplecross|rootkit|hide)' && _bpf_susp="true"
        add_finding "$(_id)" "$CAT" "ebpf_programs" \
            "Loaded eBPF programs: ${_bpf_count} (review -- eBPF is used by modern rootkits/C2 e.g. BPFDoor)" \
            "$_bpf_susp" \
            "$([ "$_bpf_susp" = "true" ] && echo "critical" || echo "low")" \
            "$(printf '{"count":%s,"programs":"%s","maps":"%s"}' \
                "${_bpf_count:-0}" "$(json_escape "$_bpf_progs")" "$(json_escape "$_bpf_maps")")" \
            "T1014,T1205"
    fi
elif ! cmd_available bpftool; then
    add_finding "$(_id)" "$CAT" "ebpf_programs" \
        "bpftool not available -- eBPF program enumeration skipped (install bpftool/linux-tools for eBPF rootkit visibility)" \
        "false" "info" '{"bpftool":false}' "T1014"
fi

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
