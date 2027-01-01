#!/usr/bin/env bash
# =============================================================================
# 12_ai_detection.sh - AI/LLM Threat Detection Collector
# Linux DFIR Toolkit v1.0
#
# Collects: running LLM inference processes (ollama, llama.cpp, localai etc.),
#           model files (.gguf, .safetensors, .ggml, .pth, .bin),
#           LLM API proxy listeners, GPU memory usage,
#           AI-generated script patterns, prompt injection indicators,
#           AI-assisted credential attack velocity
#
# Context-aware classification:
#   - Dev box vs production server vs cloud instance
#   - Models in expected ML paths vs unexpected locations (/tmp, /dev/shm)
#   - Legitimate LLM tools vs covert inference
#
# Detects:  Covert LLM processes in /tmp (T1496, T1059),
#           AI-assisted brute force (>100 unique usernames) (T1110),
#           Model files outside expected ML directories (T1074),
#           Prompt injection in configuration files (T1565),
#           LLM proxies on non-standard ports (T1571)
#
# MITRE:    T1496, T1059, T1110, T1071, T1074, T1565, T1571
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
init_collector "ai_detection"

CAT="ai_detection"
_seq=0
_id() { _seq=$((_seq+1)); printf 'AI-%03d' "$_seq"; }
_run() { eval "$*" 2>/dev/null || true; }

# -- Context detection: what kind of system is this? --------------------------
_system_context="server"
# Dev box indicators: conda, pip, jupyter, venv (explicit if-block avoids
# &&/|| precedence pitfalls that mis-set the context).
if cmd_available conda || cmd_available jupyter || [ -d "$HOME/.conda" ] || cmd_available pip3; then
    _system_context="dev"
fi
# Cloud instance (overrides if DMI vendor matches a known cloud provider)
if [ -f /sys/class/dmi/id/chassis_vendor ]; then
    if grep -qiE '(amazon|google|microsoft|alibaba|openstack)' \
        /sys/class/dmi/id/chassis_vendor 2>/dev/null; then
        _system_context="cloud"
    fi
fi

add_finding "$(_id)" "$CAT" "system_context" \
    "System context classification: ${_system_context}" "false" "info" \
    "$(printf '{"context":"%s"}' "$_system_context")" \
    "T1082"

# -- SECTION 1: RUNNING LLM PROCESSES -----------------------------------------
log_info "Scanning for running LLM inference processes..."

# portable ps via ps_all; tgi(space|/|$) instead of GNU-only \b
_llm_procs=$(ps_all 2>/dev/null | grep -iE '(ollama|llama[_.]cpp|llama-server|llama-cpp|localai|koboldcpp|text.generation.webui|oobabooga|lmstudio|vllm|triton-inference|tgi([[:space:]]|/|$)|deepspeed|stable.diffusion|comfyui|stable_diffusion|automatic1111|webui\.py)' | grep -v grep)

if [ -n "$_llm_procs" ]; then
    # Count instances
    _llm_count=$(printf '%s' "$_llm_procs" | grep -c .)

    # Determine if suspicious based on context and process location
    _llm_suspicious="false"
    _llm_severity="info"

    # LLM process running from /tmp or hidden dir = suspicious regardless of context
    if printf '%s' "$_llm_procs" | grep -qE '(/tmp/|/dev/shm/|/var/tmp/|\./\.|/\.)'; then
        _llm_suspicious="true"
        _llm_severity="critical"
    elif [ "$_system_context" = "server" ]; then
        # LLM processes on production servers are unusual
        _llm_suspicious="true"
        _llm_severity="high"
    fi

    add_finding "$(_id)" "$CAT" "llm_processes" \
        "LLM inference process(es) running: ${_llm_count} instance(s) (context=${_system_context})" \
        "$_llm_suspicious" "$_llm_severity" \
        "$(printf '{"processes":"%s","count":%d,"system_context":"%s"}' \
            "$(json_escape "$_llm_procs")" "$_llm_count" "$_system_context")" \
        "T1496,T1059"
fi

# -- SECTION 2: LLM MODEL FILES -----------------------------------------------
log_info "Searching for LLM model files (.gguf, .safetensors, .ggml)..."

# Standard ML paths (expected locations)
_ML_PATHS="/root/.ollama /home/*/.ollama /usr/share/ollama /opt/models /var/lib/ollama \
           /home/*/models /root/models /opt/ml /var/ml /home/*/.local/share/ollama"

# Unexpected locations
_UNEXPECTED_PATHS="/tmp /var/tmp /dev/shm /var/www /srv /opt/app"

# Scan for model files in unexpected locations first (higher priority)
for _upath in $_UNEXPECTED_PATHS; do
    for _upex in $( ls -d $_upath 2>/dev/null ); do
        [ -d "$_upex" ] || continue
        _model_files=$(find "$_upex" -type f \( \
            -name "*.gguf" -o -name "*.ggml" -o -name "*.safetensors" \
            -o -name "*.pth"  -o -name "*.ot"   -o -name "*.bin" \
        \) -size +100M 2>/dev/null)
        if [ -n "$_model_files" ]; then
            while IFS= read -r _mf; do
                [ -z "$_mf" ] && continue
                _msize=$(stat_size "$_mf")
                _msize_mb=$(awk -v s="$_msize" 'BEGIN {printf "%.0f", s/1048576}')
                add_finding "$(_id)" "$CAT" "model_file_unexpected_location" \
                    "LLM model file in unexpected location: ${_mf} (${_msize_mb}MB)" \
                    "true" "high" \
                    "$(printf '{"file":"%s","size_bytes":%s,"size_mb":%s,"location":"%s"}' \
                        "$(json_escape "$_mf")" "$_msize" "$_msize_mb" "$(json_escape "$_upex")")" \
                    "T1074,T1496"
            done <<EOF
$_model_files
EOF
        fi
    done
done

# Inventory model files in expected locations (informational)
_model_inventory=""
for _mlpath in /root/.ollama /home/*/.ollama /usr/share/ollama /opt/models; do
    for _mlex in $( ls -d $_mlpath 2>/dev/null ); do
        [ -d "$_mlex" ] || continue
        _ml_files=$(find "$_mlex" -type f \( \
            -name "*.gguf" -o -name "*.ggml" -o -name "*.safetensors" \
        \) 2>/dev/null | head -20)
        [ -n "$_ml_files" ] && _model_inventory="${_model_inventory}${_ml_files}"$'\n'
    done
done

if [ -n "$_model_inventory" ]; then
    _model_count=$(printf '%s' "$_model_inventory" | grep -c . || true); _model_count=${_model_count:-0}
    add_finding "$(_id)" "$CAT" "model_inventory" \
        "LLM model files in standard ML locations: ${_model_count} file(s)" \
        "false" "info" \
        "$(printf '{"files":"%s","count":%d}' \
            "$(json_escape "$_model_inventory")" "$_model_count")" \
        "T1082"
fi

# -- SECTION 3: LLM API LISTENERS ---------------------------------------------
log_info "Checking for LLM API listeners..."
# Only ports that are STRONGLY LLM-specific. Generic web/dev ports (8080,8000,
# 3000,5000,7860) are excluded -- they caused false positives on normal app and
# dev hosts. 11434/11435 = Ollama; 1234 = LM Studio default.
_LLM_PORTS="${SIG_LLM_PORTS:-11434 11435 1234}"

_llm_listeners=""
if cmd_available ss; then
    for _lp in $_LLM_PORTS; do
        _found=$(ss -tlnp 2>/dev/null | grep ":${_lp}[[:space:]]")
        [ -n "$_found" ] && _llm_listeners="${_llm_listeners}port${_lp}:${_found}|"
    done
elif cmd_available netstat; then
    for _lp in $_LLM_PORTS; do
        _found=$(netstat -tlnp 2>/dev/null | grep ":${_lp}[[:space:]]")
        [ -n "$_found" ] && _llm_listeners="${_llm_listeners}port${_lp}:${_found}|"
    done
fi

if [ -n "$_llm_listeners" ]; then
    # Externally-bound LLM listener is worth noting; localhost-only is expected
    # on a dev box, so it is informational there.
    _external_listener="false"
    printf '%s' "$_llm_listeners" | grep -qvE '(127\.0\.0\.1|::1|localhost)' && \
        _external_listener="true"
    # Suspicious only when externally exposed OR on a non-dev server context
    _llm_susp="false"; _llm_sev="info"
    if [ "$_external_listener" = "true" ]; then
        _llm_susp="true"; _llm_sev="medium"
    elif [ "$_system_context" = "server" ]; then
        _llm_susp="true"; _llm_sev="low"
    fi
    add_finding "$(_id)" "$CAT" "llm_api_listener" \
        "LLM API port listener detected (external=${_external_listener}, context=${_system_context})" \
        "$_llm_susp" "$_llm_sev" \
        "$(printf '{"listeners":"%s","externally_exposed":%s}' \
            "$(json_escape "${_llm_listeners%|}")" "$_external_listener")" \
        "T1071,T1571"
fi

# -- SECTION 4: GPU USAGE INDICATORS ------------------------------------------
log_info "Checking for GPU activity..."
_gpu_info=""
if cmd_available nvidia-smi; then
    _gpu_info=$(_run 'nvidia-smi --query-gpu=name,memory.used,memory.total,utilization.gpu --format=csv')
    _gpu_procs=$(_run 'nvidia-smi --query-compute-apps=pid,used_memory,name --format=csv')

    add_finding "$(_id)" "$CAT" "gpu_usage" \
        "GPU activity detected via nvidia-smi" "false" "info" \
        "$(printf '{"gpu_info":"%s","compute_processes":"%s"}' \
            "$(json_escape "$_gpu_info")" "$(json_escape "$_gpu_procs")")" \
        "T1496"

    # High GPU memory usage
    _high_mem=$(printf '%s' "$_gpu_info" | awk -F',' 'NR>1 {
        used=$2; total=$3
        gsub(/ MiB/, "", used); gsub(/ MiB/, "", total)
        if (total+0 > 0 && used/total > 0.7) print "HIGH_GPU_MEM: " used "/" total " MiB"
    }')
    if [ -n "$_high_mem" ]; then
        add_finding "$(_id)" "$CAT" "high_gpu_memory" \
            "High GPU memory utilization (>70%): ${_high_mem}" "true" "medium" \
            "$(printf '{"usage":"%s"}' "$(json_escape "$_high_mem")")" \
            "T1496"
    fi
elif cmd_available rocm-smi; then
    _gpu_info=$(_run 'rocm-smi --showmemuse')
    add_finding "$(_id)" "$CAT" "gpu_usage" \
        "AMD GPU activity detected via rocm-smi" "false" "info" \
        "$(printf '{"gpu_info":"%s"}' "$(json_escape "$_gpu_info")")" \
        "T1496"
fi

# -- SECTION 5: AI-ASSISTED CREDENTIAL ATTACKS --------------------------------
log_info "Checking for AI-assisted credential attacks in auth logs..."
if [ -n "$AUTH_LOG" ] && [ -r "$AUTH_LOG" ]; then
    if is_ai_credential_attack "$AUTH_LOG"; then
        _unique_users=$(grep -iE '(invalid user|failed password for invalid user)' \
            "$AUTH_LOG" 2>/dev/null | grep -oE 'user [a-zA-Z0-9._@-]+' | sort -u | wc -l | tr -d ' ')
        _total_failures=$(grep -ciE '(failed password|authentication failure|invalid user)' \
            "$AUTH_LOG" 2>/dev/null || true); _total_failures=${_total_failures:-0}
        add_finding "$(_id)" "$CAT" "ai_brute_force" \
            "AI-assisted credential attack: ${_unique_users} unique usernames, ${_total_failures} total failures -- exceeds human-speed enumeration threshold" \
            "true" "high" \
            "$(printf '{"unique_users":%s,"total_failures":%s,"auth_log":"%s","threshold":100}' \
                "$_unique_users" "$_total_failures" "$(json_escape "$AUTH_LOG")")" \
            "T1110,T1589"
    fi
fi

# -- SECTION 6: PROMPT INJECTION IN CONFIG FILES -------------------------------
log_info "Scanning config files for prompt injection patterns..."
# Common prompt injection indicators in files that might be fed to LLMs
_PROMPT_INJECT_PATTERN='(ignore[[:space:]]+previous[[:space:]]+instructions|disregard[[:space:]]+all[[:space:]]+prior|system:[[:space:]]*you[[:space:]]+are[[:space:]]+now|<\|im_start\|>system|<\|system\|>|###[[:space:]]*SYSTEM[[:space:]]*PROMPT|you[[:space:]]+are[[:space:]]+an[[:space:]]+AI[[:space:]]+that|act[[:space:]]+as[[:space:]]+if[[:space:]]+you[[:space:]]+are[[:space:]]+not[[:space:]]+an[[:space:]]+AI)'

_inject_targets="/etc /var/www /opt /home /srv"
for _itarget in $_inject_targets; do
    [ -d "$_itarget" ] || continue
    _inject_found=$(find "$_itarget" -type f \( -name "*.txt" -o -name "*.md" \
        -o -name "*.json" -o -name "*.yaml" -o -name "*.yml" -o -name "*.conf" \
        -o -name "*.env" \) -newer /etc/passwd 2>/dev/null | \
        while IFS= read -r _pif; do
            [ -r "$_pif" ] || continue
            grep -qiE "$_PROMPT_INJECT_PATTERN" "$_pif" 2>/dev/null && printf '%s\n' "$_pif"
        done | head -10)
    if [ -n "$_inject_found" ]; then
        add_finding "$(_id)" "$CAT" "prompt_injection_file" \
            "Prompt injection patterns in recently modified files: ${_inject_found}" \
            "true" "high" \
            "$(printf '{"files":"%s"}' "$(json_escape "$_inject_found")")" \
            "T1565,T1059"
    fi
done

# -- SECTION 7: HIGH-ENTROPY AI-GENERATED SHELL SCRIPTS -----------------------
log_info "Scanning shell scripts for AI-generation indicators..."
# AI-generated scripts tend to have higher entropy than human-written scripts
# AND often contain recognizable structural patterns (long single-line commands, etc.)
_scripts_found=$(find /tmp /var/tmp /dev/shm /home /opt -type f \
    \( -name "*.sh" -o -name "*.bash" -o -name "*.py" \) \
    -newer /etc/passwd -size +1k 2>/dev/null | head -30)

while IFS= read -r _sf; do
    [ -z "$_sf" ] || [ ! -r "$_sf" ] && continue
    classify_entropy "$_sf" "script" >/dev/null; _se_label=$ENTROPY_LAST_LABEL
    if [ "$_se_label" = "script-obfuscated" ]; then
        add_finding "$(_id)" "$CAT" "high_entropy_script" \
            "High-entropy script (obfuscated/AI-generated): ${_sf} (entropy=${ENTROPY_LAST_VALUE})" \
            "true" "high" \
            "$(printf '{"file":"%s","entropy":"%s","label":"%s","sha256":"%s"}' \
                "$(json_escape "$_sf")" "$ENTROPY_LAST_VALUE" \
                "$(json_escape "$_se_label")" "$(json_escape "$(sha256_file "$_sf")")")" \
            "T1027,T1059"
    fi
done <<EOF
$_scripts_found
EOF

# -- SECTION 8: OLLAMA SPECIFIC CHECKS ----------------------------------------
log_info "Checking for ollama installation and configuration..."
if cmd_available ollama || [ -d /usr/local/lib/ollama ] || [ -d /root/.ollama ]; then
    _ollama_version=$(_run 'ollama version 2>/dev/null || ollama --version 2>/dev/null')
    _ollama_list=$(_run 'ollama list 2>/dev/null')
    _ollama_ps=$(_run 'ollama ps 2>/dev/null')

    add_finding "$(_id)" "$CAT" "ollama_inventory" \
        "Ollama installation detected (version: ${_ollama_version:-unknown})" \
        "$([ "$_system_context" = "server" ] && echo true || echo false)" \
        "$([ "$_system_context" = "server" ] && echo "medium" || echo "info")" \
        "$(printf '{"version":"%s","models":"%s","running":"%s","context":"%s"}' \
            "$(json_escape "$_ollama_version")" "$(json_escape "$_ollama_list")" \
            "$(json_escape "$_ollama_ps")" "$_system_context")" \
        "T1496"
fi

# -- SECTION 9: SETTINGS AND RULES OF AI ASSISTANTS ----------------------------
# What an assistant starts by itself and the files that give it orders. Values of keys and tokens are blanked in the copy.
log_info "Copying settings and rules of AI assistants (keys blanked)..."
_AINAME="AI_Settings_${DFIR_CASE}"; _AIDIR="${DFIR_OUTPUT}/${_AINAME}"; _ain=0; _aikeys=""
_mask_keys() {
    LC_ALL=C sed -E -e 's/("[^"]*([Tt][Oo][Kk][Ee][Nn]|[Kk][Ee][Yy]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Pp][Aa][Ss][Ss]|[Cc][Rr][Ee][Dd]|[Aa][Uu][Tt][Hh])[^"]*"[[:space:]]*:[[:space:]]*")[^"]+"/\1[hidden]"/g' \
        -e 's/([A-Za-z0-9_-]*([Tt][Oo][Kk][Ee][Nn]|[Kk][Ee][Yy]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Pp][Aa][Ss][Ss]|[Aa][Uu][Tt][Hh])[A-Za-z0-9_-]*[[:space:]]*=[[:space:]]*")[^"]+"/\1[hidden]"/g' \
        -e 's/([Bb]earer |sk-|ghp_|gho_|github_pat_|glpat-|xox[abp]-|AKIA)[A-Za-z0-9_.-]{8,}/\1[hidden]/g' "$1"
}
_ai_homes=$(awk -F: '$6 ~ /^\// && $6 != "/" && ($3 == 0 || $3 >= 500) && $6 !~ /^\/(nonexistent|dev|proc|run|var\/run)/ {print $6}' /etc/passwd 2>/dev/null | sort -u | head -500)
while IFS= read -r _af; do
    [ -f "$_af" ] && [ -r "$_af" ] && [ ! -L "$_af" ] || continue
    _sz=$(stat_size "$_af"); [ "${_sz:-0}" -le 5242880 ] 2>/dev/null || continue
    [ "$_ain" -lt 500 ] || { log_warn "More than 500 settings and rule files. The rest was left out."; break; }
    _to="${_AIDIR}${_af}"
    mkdir -p "$(dirname "$_to")" 2>/dev/null || continue
    if _mask_keys "$_af" > "$_to" 2>/dev/null; then _ain=$((_ain+1)); touch -r "$_af" "$_to" 2>/dev/null; fi
done <<EOF
$( { printf '%s\n' "$_ai_homes" | while IFS= read -r _h; do
        for _p in .claude.json .claude/settings.json .claude/settings.local.json .cursor/mcp.json .codex/config.toml .gemini/settings.json \
            .config/Claude/claude_desktop_config.json .codeium/windsurf/mcp_config.json .vscode/mcp.json; do printf '%s/%s\n' "$_h" "$_p"; done
    done
    printf '%s\n/srv\n/opt\n/var/www\n/workspace\n' "$_ai_homes" | sort -u | while IFS= read -r _h; do
        [ -d "$_h" ] && find "$_h" -xdev -maxdepth 6 \( -name node_modules -o -name .git -o -name .cache -o -path "$DFIR_OUTPUT" \) -prune -o -type f \( -name .mcp.json -o -name mcp.json \
            -o -name CLAUDE.md -o -name CLAUDE.local.md -o -name AGENTS.md -o -name GEMINI.md -o -name SKILL.md -o -name .cursorrules -o -name .windsurfrules -o -name .clinerules \
            -o -name copilot-instructions.md -o -path '*/.cursor/rules/*' -o -path '*/.claude/settings*.json' \) -print 2>/dev/null
    done; } | awk '!s[$0]++ { if ($0 ~ /\/SKILL\.md$/) late = late $0 "\n"; else print } END { printf "%s", late }' | head -1000)
EOF
while IFS= read -r _h; do
    for _p in .claude/.credentials.json .codex/auth.json .gemini/oauth_creds.json; do [ -f "$_h/$_p" ] && _aikeys="${_aikeys}${_h}/${_p} "; done
done <<EOF
$_ai_homes
EOF
if [ "$_ain" -gt 0 ] || [ -n "$_aikeys" ]; then
    add_finding "$(_id)" "$CAT" "ai_assistant_settings" \
        "AI assistants are in use here: ${_ain} settings and rule file(s) copied, keys blanked" \
        "false" "info" \
        "$(printf '{"folder":"%s","files":%s,"sign_in_files_not_copied":"%s"}' "$_AINAME" "$_ain" "$(json_escape "$_aikeys")")" \
        "T1552.001"
fi

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
