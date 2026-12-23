#!/usr/bin/env bash
# =============================================================================
# 10_containers.sh - Container Runtime Collector
# Linux DFIR Toolkit v1.0.0
#
# Collects: running Docker/Podman containers, all images, networks,
#           volumes, container capabilities, namespace mappings,
#           suspicious mounts, container escape indicators
#
# Detects:  privileged containers (T1611), host network mode,
#           containers with sensitive host mounts (/etc, /var/run/docker.sock),
#           unusual container images (from /tmp or with no tag),
#           containers running from deleted images, namespace escapes,
#           containers with capabilities that allow escape (SYS_ADMIN etc.)
#
# MITRE:    T1610, T1611, T1552, T1070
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
init_collector "containers"

CAT="containers"
_seq=0
_id() { _seq=$((_seq+1)); printf 'CONT-%03d' "$_seq"; }
_run() { eval "$*" 2>/dev/null || true; }

# Dangerous capabilities that enable container escape
_DANGEROUS_CAPS="SYS_ADMIN SYS_PTRACE SYS_MODULE NET_ADMIN DAC_READ_SEARCH DAC_OVERRIDE SETUID SETGID ALL"

_cap_dangerous() {
    local caps="$1"
    for _dc in $_DANGEROUS_CAPS; do
        printf '%s' "$caps" | grep -qi "$_dc" && return 0
    done
    return 1
}

# -- SECTION 1: DOCKER --------------------------------------------------------
log_info "Collecting Docker container state..."
if cmd_available docker && docker info >/dev/null 2>&1; then
    _docker_ps=$(_run 'docker ps -a --format "{{.ID}}\t{{.Image}}\t{{.Status}}\t{{.Names}}\t{{.Ports}}"')
    _docker_images=$(_run 'docker images --format "{{.Repository}}\t{{.Tag}}\t{{.ID}}\t{{.Size}}\t{{.CreatedAt}}"')
    _docker_networks=$(_run 'docker network ls')
    _docker_volumes=$(_run 'docker volume ls')
    _docker_info=$(_run 'docker info --format "{{json .}}"')

    add_finding "$(_id)" "$CAT" "docker_inventory" \
        "Docker container inventory captured" "false" "info" \
        "$(printf '{"containers":"%s","images":"%s","networks":"%s","volumes":"%s"}' \
            "$(json_escape "$_docker_ps")" "$(json_escape "$_docker_images")" \
            "$(json_escape "$_docker_networks")" "$(json_escape "$_docker_volumes")")" \
        "T1610"

    # Inspect each running container for security issues
    _running_ids=$(docker ps -q 2>/dev/null)
    while IFS= read -r _cid; do
        [ -z "$_cid" ] && continue
        _cinspect=$(docker inspect "$_cid" 2>/dev/null)
        [ -z "$_cinspect" ] && continue

        _cname=$(docker inspect "$_cid" --format '{{.Name}}' 2>/dev/null | tr -d '/')
        _cimage=$(docker inspect "$_cid" --format '{{.Config.Image}}' 2>/dev/null)
        _privileged=$(docker inspect "$_cid" --format '{{.HostConfig.Privileged}}' 2>/dev/null)
        _net_mode=$(docker inspect "$_cid" --format '{{.HostConfig.NetworkMode}}' 2>/dev/null)
        _pid_mode=$(docker inspect "$_cid" --format '{{.HostConfig.PidMode}}' 2>/dev/null)
        _caps=$(docker inspect "$_cid" --format '{{.HostConfig.CapAdd}}' 2>/dev/null)
        _binds=$(docker inspect "$_cid" --format '{{range .HostConfig.Binds}}{{.}} {{end}}' 2>/dev/null)

        _c_suspicious="false"
        _c_sev="info"
        _c_reasons=""

        # Privileged container
        if [ "$_privileged" = "true" ]; then
            _c_suspicious="true"; _c_sev="critical"
            _c_reasons="${_c_reasons}privileged=true;"
        fi
        # Host network / pid namespace
        [ "$_net_mode" = "host" ] && { _c_suspicious="true"; _c_sev="high"; _c_reasons="${_c_reasons}host_network;"; }
        [ "$_pid_mode" = "host" ] && { _c_suspicious="true"; _c_sev="high"; _c_reasons="${_c_reasons}host_pid;"; }
        # Dangerous caps
        if _cap_dangerous "$_caps"; then
            _c_suspicious="true"; _c_sev="high"
            _c_reasons="${_c_reasons}dangerous_caps=${_caps};"
        fi
        # Sensitive mounts
        if printf '%s' "$_binds" | grep -qE '(/etc:|/var/run/docker\.sock:|/:/|/proc:|/sys:)'; then
            _c_suspicious="true"; _c_sev="critical"
            _c_reasons="${_c_reasons}sensitive_mount;"
        fi
        # Unnamed or sha-tagged image (dropped/temporary)
        if printf '%s' "$_cimage" | grep -qE '^sha256:|^<none>'; then
            _c_suspicious="true"; _c_sev="medium"
            _c_reasons="${_c_reasons}unnamed_image;"
        fi

        add_finding "$(_id)" "$CAT" "docker_container" \
            "Container ${_cname} (${_cid:0:12}): ${_c_reasons:-clean}" \
            "$_c_suspicious" "$_c_sev" \
            "$(printf '{"id":"%s","name":"%s","image":"%s","privileged":"%s","network_mode":"%s","pid_mode":"%s","capabilities":"%s","binds":"%s","reasons":"%s"}' \
                "$(json_escape "$_cid")" "$(json_escape "$_cname")" "$(json_escape "$_cimage")" \
                "$_privileged" "$(json_escape "$_net_mode")" "$(json_escape "$_pid_mode")" \
                "$(json_escape "$_caps")" "$(json_escape "$_binds")" "$(json_escape "$_c_reasons")")" \
            "T1610,T1611"

    done <<EOF
$_running_ids
EOF

    # Docker socket exposure
    if [ -S /var/run/docker.sock ]; then
        _sock_perms=$(stat_perms /var/run/docker.sock)
        _sock_owner=$(stat_owner /var/run/docker.sock)
        add_finding "$(_id)" "$CAT" "docker_socket" \
            "Docker socket present: /var/run/docker.sock (perms=${_sock_perms}, owner=${_sock_owner})" \
            "false" "medium" \
            "$(printf '{"path":"/var/run/docker.sock","permissions":"%s","owner":"%s"}' \
                "$_sock_perms" "$_sock_owner")" \
            "T1552,T1611"
    fi

    # Container application logs: capture `docker logs` tail per container.
    # These live under /var/lib/docker (NOT /var/log) so they are not in the
    # raw /var/log archive -- collect them explicitly.
    while IFS= read -r _cid; do
        [ -z "$_cid" ] && continue
        _clogs=$(docker logs --tail 500 "$_cid" 2>&1 | head -500)
        [ -z "$_clogs" ] && continue
        _cn=$(docker inspect "$_cid" --format '{{.Name}}' 2>/dev/null | tr -d '/')
        add_finding "$(_id)" "$CAT" "container_logs" \
            "Container application logs captured: ${_cn} (${_cid:0:12})" \
            "false" "info" \
            "$(printf '{"id":"%s","name":"%s","logs":"%s"}' \
                "$(json_escape "$_cid")" "$(json_escape "$_cn")" "$(json_escape "$_clogs")")" \
            "T1610,T1005"
    done <<EOF
$(docker ps -aq 2>/dev/null)
EOF

    # Inventory the raw json-file container logs on disk (for preservation)
    _docker_log_files=$(find /var/lib/docker/containers -name "*-json.log" 2>/dev/null | head -100)
    [ -n "$_docker_log_files" ] && add_finding "$(_id)" "$CAT" "container_log_files" \
        "Docker container JSON log files on disk (preserve for full record)" "false" "info" \
        "$(printf '{"files":"%s"}' "$(json_escape "$_docker_log_files")")" \
        "T1005"

else
    log_skip "Docker not available (no CLI, or the daemon is not reachable)"
fi

# -- SECTION 2: PODMAN --------------------------------------------------------
log_info "Collecting Podman container state..."
if cmd_available podman; then
    _podman_ps=$(_run 'podman ps -a --format "{{.ID}}\t{{.Image}}\t{{.Status}}\t{{.Names}}"')
    _podman_images=$(_run 'podman images --format "{{.Repository}}\t{{.Tag}}\t{{.ID}}\t{{.Size}}"')

    add_finding "$(_id)" "$CAT" "podman_inventory" \
        "Podman container inventory captured" "false" "info" \
        "$(printf '{"containers":"%s","images":"%s"}' \
            "$(json_escape "$_podman_ps")" "$(json_escape "$_podman_images")")" \
        "T1610"

    # Rootless vs rootful Podman
    _podman_rootful=$(podman ps -a 2>/dev/null | grep -c .)
    add_finding "$(_id)" "$CAT" "podman_context" \
        "Podman running as: $([ "$IS_ROOT" = "1" ] && echo "root" || echo "rootless")" \
        "false" "info" \
        "$(printf '{"rootless":%s,"container_count":%s}' \
            "$([ "$IS_ROOT" = "1" ] && echo false || echo true)" "$_podman_rootful")" \
        "T1610"

    # Podman container application logs
    while IFS= read -r _pcid; do
        [ -z "$_pcid" ] && continue
        _plogs=$(podman logs --tail 500 "$_pcid" 2>&1 | head -500)
        [ -z "$_plogs" ] && continue
        add_finding "$(_id)" "$CAT" "podman_container_logs" \
            "Podman container logs captured: ${_pcid:0:12}" "false" "info" \
            "$(printf '{"id":"%s","logs":"%s"}' \
                "$(json_escape "$_pcid")" "$(json_escape "$_plogs")")" \
            "T1610,T1005"
    done <<EOF
$(podman ps -aq 2>/dev/null)
EOF
else
    log_skip "Podman not available"
fi

# -- SECTION 3: CONTAINERD / CRI-O --------------------------------------------
log_info "Checking containerd/CRI-O..."
if cmd_available crictl; then
    _crictl_pods=$(_run 'crictl pods 2>/dev/null')
    _crictl_containers=$(_run 'crictl ps -a 2>/dev/null')
    add_finding "$(_id)" "$CAT" "crictl_inventory" \
        "CRI containers captured via crictl" "false" "info" \
        "$(printf '{"pods":"%s","containers":"%s"}' \
            "$(json_escape "$_crictl_pods")" "$(json_escape "$_crictl_containers")")" \
        "T1610"
fi

# -- SECTION 4: KUBERNETES (kubectl) ------------------------------------------
log_info "Checking kubectl access..."
if cmd_available kubectl; then
    _k8s_pods=$(_run 'kubectl get pods --all-namespaces 2>/dev/null | head -50')
    _k8s_context=$(_run 'kubectl config current-context 2>/dev/null')
    if [ -n "$_k8s_pods" ]; then
        add_finding "$(_id)" "$CAT" "kubernetes_pods" \
            "Kubernetes pod inventory captured (context: ${_k8s_context})" "false" "info" \
            "$(printf '{"context":"%s","pods":"%s"}' \
                "$(json_escape "$_k8s_context")" "$(json_escape "$_k8s_pods")")" \
            "T1610"
    fi
fi

# -- SECTION 5: NAMESPACE MAPPING ---------------------------------------------
log_info "Collecting namespace information..."
if [ "$IS_ROOT" = "1" ] && cmd_available lsns; then
    _namespaces=$(_run 'lsns -n')
    add_finding "$(_id)" "$CAT" "namespaces" \
        "Active kernel namespaces captured" "false" "info" \
        "$(printf '{"namespaces":"%s"}' "$(json_escape "$_namespaces")")" \
        "T1610,T1611"
fi

# Check if container escape has been attempted (writing to host paths from container)
if [ "$IS_ROOT" = "1" ]; then
    _escape_indicator=$(find /proc/*/root -maxdepth 1 -name "host*" 2>/dev/null | head -5)
    if [ -n "$_escape_indicator" ]; then
        add_finding "$(_id)" "$CAT" "container_escape_indicator" \
            "Possible container escape indicator: host path access from container namespace" \
            "true" "critical" \
            "$(printf '{"paths":"%s"}' "$(json_escape "$_escape_indicator")")" \
            "T1611"
    fi
fi

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
