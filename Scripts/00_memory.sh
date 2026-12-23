#!/usr/bin/env bash
# =============================================================================
# 00_memory.sh - Volatile Memory Acquisition Collector
# Linux DFIR Toolkit v1.1.1
#
# RUNS FIRST (RFC 3227: RAM is the most volatile evidence after CPU registers).
#
# Collects (always, no tools needed):
#   - /proc/meminfo, /proc/vmstat, /proc/swaps
#   - Per-process memory maps summary, RSS leaders
#   - Kernel memory: /proc/iomem, /proc/slabinfo (root)
#   - Loaded shared libraries in memory
#   - tmpfs / ramfs contents inventory (in-memory filesystems)
#   - /dev/shm contents (shared memory segments, IPC)
#   - Memory-backed deleted-but-open files
#
# Full RAM capture (only if a tool is present AND --full-memory given):
#   - AVML (Microsoft, static binary)  -> .lime   put it in Tools/ or install it
#   - LiME kernel module               -> .lime
#   - /proc/kcore copy (fallback)      -> raw
#
# Detects: large anonymous memory in deleted-binary procs, executable+writable
#          memory mappings (shellcode/injection), memory-only processes
#
# MITRE: T1055 (Process Injection), T1620 (Reflective Loading), T1003 (memory creds)
# =============================================================================

set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TOOLKIT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
. "${TOOLKIT_ROOT}/Tools/lib_common.sh"
. "${TOOLKIT_ROOT}/Tools/lib_detect.sh"

_ARG_CASE=""; _ARG_INV=""; _ARG_OUTPUT=""; _FULL_MEMORY=0
while [ $# -gt 0 ]; do
    case "$1" in
        --case)           _ARG_CASE="$2";       shift 2 ;;
        --case=*)         _ARG_CASE="${1#*=}";  shift   ;;
        --investigator)   _ARG_INV="$2";        shift 2 ;;
        --investigator=*) _ARG_INV="${1#*=}";   shift   ;;
        --output)         _ARG_OUTPUT="$2";     shift 2 ;;
        --output=*)       _ARG_OUTPUT="${1#*=}"; shift  ;;
        --full-memory)    _FULL_MEMORY=1;       shift   ;;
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
init_collector "memory"

CAT="memory"
_seq=0
_id() { _seq=$((_seq+1)); printf 'MEM-%03d' "$_seq"; }
_run() { eval "$*" 2>/dev/null || true; }

# -- SECTION 1: MEMORY STATISTICS (always available) --------------------------
log_info "Collecting memory statistics..."
_meminfo=""
[ -r /proc/meminfo ] && _meminfo=$(cat /proc/meminfo 2>/dev/null)
_vmstat=""
[ -r /proc/vmstat ] && _vmstat=$(cat /proc/vmstat 2>/dev/null)
_swaps=""
[ -r /proc/swaps ] && _swaps=$(cat /proc/swaps 2>/dev/null)

add_finding "$(_id)" "$CAT" "memory_stats" \
    "Memory statistics captured" "false" "info" \
    "$(printf '{"meminfo":"%s","vmstat":"%s","swaps":"%s"}' \
        "$(json_escape "$_meminfo")" "$(json_escape "$_vmstat")" "$(json_escape "$_swaps")")" \
    "T1082"

# -- SECTION 2: TOP MEMORY CONSUMERS (portable) -------------------------------
log_info "Collecting top memory consumers..."
if ps aux --sort=-%mem >/dev/null 2>&1; then
    _top_mem=$(ps aux --sort=-%mem 2>/dev/null | head -20)
else
    _top_mem=$(ps_all 2>/dev/null | head -20)
fi
add_finding "$(_id)" "$CAT" "top_memory" \
    "Top memory-consuming processes captured" "false" "info" \
    "$(printf '{"top_mem":"%s"}' "$(json_escape "$_top_mem")")" \
    "T1082"

# -- SECTION 3: WRITABLE+EXECUTABLE MEMORY MAPPINGS (injection indicator) ------
# Only TRUE rwx (write AND execute simultaneously) is a W^X violation worth
# flagging. Anonymous r-x mappings are normal (JIT, shared libs) and were a
# major false-positive source, so they are NOT flagged. Known managed runtimes
# (Java/Node/.NET/browsers/Python JIT) legitimately use rwx, so they are noted
# but excluded from the suspicious count to avoid false positives on dev/app hosts.
log_info "Scanning process memory maps for true RWX (W^X) regions..."
_rwx_hits=""           # genuinely suspicious (non-runtime) rwx
_rwx_count=0
_rwx_runtime=""        # rwx attributable to known JIT/runtimes (informational)
_rwx_runtime_count=0
# comm values of runtimes that legitimately allocate rwx (JIT / GC / browsers)
_RUNTIME_RE='^(java|node|nodejs|mono|dotnet|python[0-9.]*|chrome|chromium|firefox|deno|bun|wine[a-z0-9-]*|qemu[a-z0-9-]*|mongod|redis-server)$'
for _pid_dir in /proc/[0-9]*/; do
    _pid=$(basename "$_pid_dir")
    _maps="${_pid_dir}maps"
    [ -r "$_maps" ] || continue
    # Match ONLY the permission field "rwx" (write+execute set together)
    _rwx=$(awk '$2 ~ /^rwx/ {print}' "$_maps" 2>/dev/null | head -5)
    if [ -n "$_rwx" ]; then
        _comm=$(cat "${_pid_dir}comm" 2>/dev/null | tr -d '\0')
        if printf '%s' "$_comm" | grep -qE "$_RUNTIME_RE"; then
            _rwx_runtime_count=$((_rwx_runtime_count + 1))
            _rwx_runtime="${_rwx_runtime}PID ${_pid} (${_comm});"
        else
            _rwx_count=$((_rwx_count + 1))
            _rwx_hits="${_rwx_hits}PID ${_pid} (${_comm}): $(printf '%s' "$_rwx" | tr '\n' ';')|"
        fi
    fi
done

# Informational note for runtime-attributed rwx (NOT suspicious)
if [ "$_rwx_runtime_count" -gt 0 ]; then
    add_finding "$(_id)" "$CAT" "rwx_memory_runtime" \
        "RWX memory in ${_rwx_runtime_count} known managed-runtime process(es) (JIT/GC -- expected, not flagged)" \
        "false" "info" \
        "$(printf '{"count":%d,"processes":"%s"}' "$_rwx_runtime_count" "$(json_escape "${_rwx_runtime%;}")")" \
        "T1055"
fi

# Only NON-runtime rwx is flagged, and as medium (needs analyst confirmation,
# not an automatic high) to avoid over-scoring.
if [ "$_rwx_count" -gt 0 ]; then
    add_finding "$(_id)" "$CAT" "rwx_memory" \
        "Non-runtime processes with writable+executable (rwx) memory: ${_rwx_count} -- review for code injection" \
        "true" "medium" \
        "$(printf '{"count":%d,"regions":"%s"}' "$_rwx_count" "$(json_escape "${_rwx_hits%|}")")" \
        "T1055,T1620"
fi

# -- SECTION 4: /dev/shm AND tmpfs CONTENTS (in-memory filesystems) -----------
log_info "Inventorying in-memory filesystems (/dev/shm, tmpfs)..."
_shm_contents=""
[ -d /dev/shm ] && _shm_contents=$(ls -la /dev/shm 2>/dev/null)
# Find all tmpfs/ramfs mount points and list non-trivial contents
_tmpfs_mounts=$(awk '$3=="tmpfs" || $3=="ramfs" {print $2}' /proc/mounts 2>/dev/null)
_tmpfs_files=""
for _tm in $_tmpfs_mounts; do
    case "$_tm" in
        /run|/run/lock|/sys/*|/dev) continue ;;  # expected, usually empty of evidence
    esac
    _found=$(find "$_tm" -type f 2>/dev/null | head -50)
    [ -n "$_found" ] && _tmpfs_files="${_tmpfs_files}=== ${_tm} ===
${_found}
"
done

# Files there are normal. Programs there are not: they leave no trace on disk.
_tmpfs_exec=""
for _tm in $_tmpfs_mounts; do
    case "$_tm" in /run|/run/*|/sys/*|/dev|/mnt/wslg*) continue ;; esac
    while IFS= read -r _tf; do
        [ -n "$_tf" ] || continue
        case "$(head -c 4 "$_tf" 2>/dev/null | od -An -c 2>/dev/null | tr -d ' ')" in
            '177ELF'*|'#!'*) _tmpfs_exec="${_tmpfs_exec}${_tf}
" ;;
        esac
    done <<EOF_TMPFS
$(find "$_tm" -xdev -type f 2>/dev/null | head -500)
EOF_TMPFS
done

add_finding "$(_id)" "$CAT" "in_memory_fs" \
    "$([ -n "$_tmpfs_exec" ] && echo "Program or script kept in memory only: $(printf '%s' "$_tmpfs_exec" | head -3 | tr '\n' ' ')" || echo "In-memory filesystem contents captured (/dev/shm + tmpfs)")" \
    "$([ -n "$_tmpfs_exec" ] && echo true || echo false)" \
    "$([ -n "$_tmpfs_exec" ] && echo medium || echo info)" \
    "$(printf '{"dev_shm":"%s","tmpfs_files":"%s"}' \
        "$(json_escape "$_shm_contents")" "$(json_escape "$_tmpfs_files")")" \
    "T1055,T1564"

# -- SECTION 5: DELETED-BUT-OPEN FILES (live only in memory) ------------------
log_info "Finding deleted-but-still-open files (memory-resident)..."
_deleted_open=""
if cmd_available lsof; then
    _deleted_open=$(lsof +L1 2>/dev/null | head -100)
else
    # /proc fallback: scan fd symlinks for "(deleted)"
    for _fd_dir in /proc/[0-9]*/fd; do
        [ -r "$_fd_dir" ] || continue
        _pid=$(basename "$(dirname "$_fd_dir")")
        for _fd in "$_fd_dir"/*; do
            _tgt=$(readlink "$_fd" 2>/dev/null)
            case "$_tgt" in
                *"(deleted)"*) _deleted_open="${_deleted_open}PID ${_pid}: ${_tgt}
" ;;
            esac
        done
    done
fi

# Deleted-but-open files are extremely common and usually benign: memfd
# allocations, SysV shared memory, browser/app cache, and files under temp/cache
# dirs that apps delete while keeping open. Filter those out; only the remainder
# (deleted files held open from persistent/system locations) is worth review.
_deleted_susp=$(printf '%s' "$_deleted_open" | \
    grep -vE '(memfd:|/SYSV[0-9a-f]+|/dev/zero|/dev/shm/|/\.cache/|/\.config/|/\.mozilla/|/\.org\.chromium|/\.com\.google|/tmp/|/var/tmp/|/run/|/var/cache/|/var/lib/|\.gnupg/|aio$|/dev/dri/|anon_inode)' | grep -v '^$')

if [ -n "$_deleted_open" ]; then
    if [ -n "$_deleted_susp" ]; then
        add_finding "$(_id)" "$CAT" "deleted_open_files" \
            "Deleted-but-open file(s) held from persistent locations -- review (recoverable from memory)" \
            "true" "medium" \
            "$(printf '{"files":"%s"}' "$(json_escape "$_deleted_susp")")" \
            "T1070.004,T1055"
    else
        add_finding "$(_id)" "$CAT" "deleted_open_files" \
            "Deleted-but-open files present (all in common temp/cache/memfd locations -- expected)" \
            "false" "info" \
            "$(printf '{"files":"%s"}' "$(json_escape "$_deleted_open")")" \
            "T1070.004"
    fi
fi

# -- SECTION 6: KERNEL MEMORY LAYOUT (root) -----------------------------------
if [ "$IS_ROOT" = "1" ]; then
    log_info "Collecting kernel memory layout..."
    _iomem=""
    [ -r /proc/iomem ] && _iomem=$(cat /proc/iomem 2>/dev/null)
    _slabtop=""
    [ -r /proc/slabinfo ] && _slabtop=$(head -40 /proc/slabinfo 2>/dev/null)
    add_finding "$(_id)" "$CAT" "kernel_memory" \
        "Kernel memory layout captured" "false" "info" \
        "$(printf '{"iomem":"%s","slabinfo":"%s"}' \
            "$(json_escape "$_iomem")" "$(json_escape "$_slabtop")")" \
        "T1082"
fi

# -- SECTION 7: FULL RAM ACQUISITION (opt-in, requires tool + root) -----------
# Memory imaging is heavy. Only attempt with --full-memory AND root AND a tool.
_mem_image=""
_mem_method="none"
if [ "$_FULL_MEMORY" = "1" ]; then
    if [ "$IS_ROOT" != "1" ]; then
        log_warn "Full memory capture requested but requires root -- skipping image"
        add_finding "$(_id)" "$CAT" "ram_capture" \
            "Full RAM capture requested but not root -- only volatile metadata collected" \
            "false" "info" "{}" "T1003"
    else
        _ram_dir="${DFIR_OUTPUT}/RAM_$(hostname 2>/dev/null)_$(date -u '+%Y%m%dT%H%M%SZ' 2>/dev/null)"
        mkdir -p "$_ram_dir" 2>/dev/null
        # Prefer AVML (Microsoft static binary, no kernel module needed)
        # A tool that fails must not stop the next one from being tried.
        _avml_sha=""
        if find_avml "${TOOLKIT_ROOT}/Tools"; then
            _mem_method="avml"
            _avml_sha=$(sha256_file "$_AVML")
            log_info "Capturing RAM via AVML from ${_AVML_FROM} (this may take several minutes)..."
            _mem_image="${_ram_dir}/memory.lime"
            run_avml "$_mem_image" || { log_warn "AVML failed: $(printf '%s' "$_AVML_ERR" | tr '\n' ' ' | cut -c1-300)"; rm -f "$_mem_image"; _mem_image=""; }
            [ -n "$_AVML_TMP" ] && rm -rf "$_AVML_TMP"
        elif [ -n "$_AVML_NOTE" ]; then
            log_warn "$_AVML_NOTE"
        fi
        if [ -n "$_mem_image" ]; then
            :
        elif [ -e /dev/lime ] || lsmod 2>/dev/null | grep -q '^lime'; then
            _mem_method="lime"
            log_info "LiME module present; capturing via /dev/lime..."
            _mem_image="${_ram_dir}/memory.lime"
            cat /dev/lime > "$_mem_image" 2>/dev/null || _mem_image=""
        elif [ -r /proc/kcore ]; then
            _mem_method="kcore"
            log_warn "No working AVML/LiME (put avml in ${TOOLKIT_ROOT}/Tools) -- falling back to /proc/kcore (partial, kernel view only)"
            _mem_image="${_ram_dir}/kcore.raw"
            # kcore is an ELF of physical memory; copy with size cap for safety
            dd if=/proc/kcore of="$_mem_image" bs=1M count=2048 2>/dev/null || _mem_image=""
        fi

        if [ -n "$_mem_image" ] && [ -s "$_mem_image" ]; then
            _mem_hash=$(sha256_file "$_mem_image")
            _mem_size=$(stat_size "$_mem_image")
            add_finding "$(_id)" "$CAT" "ram_capture" \
                "RAM image captured via ${_mem_method}: ${_mem_image}" \
                "false" "info" \
                "$(printf '{"image":"%s","method":"%s","size_bytes":%s,"sha256":"%s","tool":"%s","tool_sha256":"%s"}' \
                    "$(json_escape "$_mem_image")" "$_mem_method" "$_mem_size" "$(json_escape "$_mem_hash")" \
                    "$([ "$_mem_method" = avml ] && json_escape "$_AVML_FROM")" "$([ "$_mem_method" = avml ] && json_escape "$_avml_sha")")" \
                "T1003"
            log_info "RAM image: ${_mem_image} (sha256: ${_mem_hash})"
        else
            add_finding "$(_id)" "$CAT" "ram_capture" \
                "Full RAM capture attempted (${_mem_method}) but produced no image -- put AVML in the Tools folder for reliable acquisition" \
                "false" "info" "{}" "T1003"
        fi
    fi
else
    # Note tool availability so the analyst knows full capture is possible
    _avail=""
    find_avml "${TOOLKIT_ROOT}/Tools" && _avail="${_avail}avml "
    [ -n "$_AVML_TMP" ] && rm -rf "$_AVML_TMP"
    { [ -e /dev/lime ] || lsmod 2>/dev/null | grep -q '^lime'; } && _avail="${_avail}lime "
    [ -r /proc/kcore ] && _avail="${_avail}/proc/kcore "
    add_finding "$(_id)" "$CAT" "ram_capture_available" \
        "Full RAM capture NOT performed (use --full-memory). Available methods: ${_avail:-none-found}" \
        "false" "info" \
        "$(printf '{"full_capture":false,"available_methods":"%s"}' "$(json_escape "${_avail:-none}")")" \
        "T1003"
fi

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
