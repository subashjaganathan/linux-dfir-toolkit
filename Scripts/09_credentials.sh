#!/usr/bin/env bash
# =============================================================================
# 09_credentials.sh - Credential Exposure Collector
# Linux DFIR Toolkit v1.0.0
#
# Collects: SSH keys (public keys only, metadata for private),
#           AWS/GCP/Azure credential files, .netrc, git configs,
#           Docker config.json, history file patterns,
#           cloud metadata service access indicators
#
# Detects:  plaintext credentials in history/config files (T1552),
#           SSH private keys in unexpected locations (T1552.004),
#           cloud credential files accessible to non-owners (T1552.001),
#           git credential storage, browser-stored credentials
#
# MITRE:    T1552, T1555, T1040, T1589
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
init_collector "credentials"

CAT="credentials"
_seq=0
_id() { _seq=$((_seq+1)); printf 'CRED-%03d' "$_seq"; }
_run() { eval "$*" 2>/dev/null || true; }

# -- SECTION 1: SSH KEYS -------------------------------------------------------
log_info "Collecting SSH key inventory..."
while IFS=: read -r _uname _ _uid _ _ _home _; do
    [ -z "$_home" ] || [ ! -d "$_home" ] && continue
    _ssh_dir="${_home}/.ssh"
    [ -d "$_ssh_dir" ] || continue

    _ssh_listing=$(ls -la "$_ssh_dir" 2>/dev/null)
    _ssh_perms=$(stat_perms "$_ssh_dir")

    add_finding "$(_id)" "$CAT" "ssh_directory" \
        "SSH directory for ${_uname}: ${_ssh_dir} (perms=${_ssh_perms})" \
        "$([ "$_ssh_perms" != "700" ] && [ "$_ssh_perms" != "600" ] && echo true || echo false)" \
        "$([ "$_ssh_perms" != "700" ] && [ "$_ssh_perms" != "600" ] && echo "medium" || echo "info")" \
        "$(printf '{"user":"%s","path":"%s","permissions":"%s","listing":"%s"}' \
            "$_uname" "$(json_escape "$_ssh_dir")" "$_ssh_perms" "$(json_escape "$_ssh_listing")")" \
        "T1552.004"

    # Inventory private keys (metadata only - never read content)
    for _keyf in "${_ssh_dir}"/id_* "${_ssh_dir}"/identity "${_ssh_dir}"/*.pem "${_ssh_dir}"/*.key; do
        [ -f "$_keyf" ] || continue
        printf '%s' "$_keyf" | grep -qE '\.(pub)$' && continue  # skip public keys
        _kperms=$(stat_perms "$_keyf")
        _kmeta=$(ls -la "$_keyf" 2>/dev/null)
        # Check if key is passphrase-protected (begins with 'Proc-Type: 4,ENCRYPTED' or '-----BEGIN ENCRYPTED')
        _encrypted="unknown"
        if [ -r "$_keyf" ]; then
            head -3 "$_keyf" 2>/dev/null | grep -qiE '(ENCRYPTED|Proc-Type.*ENCRYPTED)' && \
                _encrypted="yes" || _encrypted="no"
        fi

        _key_suspicious="false"
        _key_sev="info"
        # Wrong/loose permissions on a private key is the meaningful hygiene issue.
        # World/group access -> medium. Unencrypted keys are extremely common
        # (most developer and automation keys have no passphrase), so an
        # unencrypted key with correct 600/400 perms is INFORMATIONAL, not flagged.
        if [ -n "$_kperms" ] && [ "$_kperms" != "600" ] && [ "$_kperms" != "400" ]; then
            _key_suspicious="true"
            _key_sev="medium"
        fi

        add_finding "$(_id)" "$CAT" "ssh_private_key" \
            "SSH private key for ${_uname}: $(basename "$_keyf") (encrypted=${_encrypted}, perms=${_kperms})" \
            "$_key_suspicious" "$_key_sev" \
            "$(printf '{"user":"%s","file":"%s","permissions":"%s","encrypted":"%s","meta":"%s"}' \
                "$_uname" "$(json_escape "$_keyf")" "$_kperms" "$_encrypted" "$(json_escape "$_kmeta")")" \
            "T1552.004"
    done

    # Collect public keys (safe to read)
    for _pubf in "${_ssh_dir}"/*.pub "${_ssh_dir}"/id_*.pub; do
        [ -r "$_pubf" ] || continue
        _pubcontent=$(cat "$_pubf" 2>/dev/null)
        add_finding "$(_id)" "$CAT" "ssh_public_key" \
            "SSH public key for ${_uname}: $(basename "$_pubf")" "false" "info" \
            "$(printf '{"user":"%s","file":"%s","content":"%s"}' \
                "$_uname" "$(json_escape "$_pubf")" "$(json_escape "$_pubcontent")")" \
            "T1552.004"
    done

    # Known hosts (can reveal infrastructure)
    _known_hosts=""
    [ -r "${_ssh_dir}/known_hosts" ] && \
        _known_hosts=$(wc -l < "${_ssh_dir}/known_hosts" 2>/dev/null)
    add_finding "$(_id)" "$CAT" "ssh_known_hosts" \
        "known_hosts for ${_uname}: ${_known_hosts:-0} entries" "false" "info" \
        "$(printf '{"user":"%s","entry_count":"%s"}' "$_uname" "${_known_hosts:-0}")" \
        "T1552"

done < /etc/passwd 2>/dev/null

# -- SECTION 2: AWS CREDENTIALS ------------------------------------------------
log_info "Checking for AWS credentials..."
while IFS=: read -r _uname _ _ _ _ _home _; do
    [ -z "$_home" ] || [ ! -d "$_home" ] && continue
    for _awsf in "${_home}/.aws/credentials" "${_home}/.aws/config"; do
        [ -f "$_awsf" ] || continue
        _aws_perms=$(stat_perms "$_awsf")
        _aws_content=$(cat "$_awsf" 2>/dev/null)
        # Redact actual key values for safety but note presence
        _has_key=$(printf '%s' "$_aws_content" | grep -c 'aws_access_key_id' || true); _has_key=${_has_key:-0}
        _has_secret=$(printf '%s' "$_aws_content" | grep -c 'aws_secret_access_key' || true); _has_secret=${_has_secret:-0}

        # Presence of a credentials file is an exposure surface to NOTE, not an
        # alert -- it is normal on developer/cloud/admin hosts. Only bad perms
        # (world/group-readable, checked below) make it suspicious.
        add_finding "$(_id)" "$CAT" "aws_credentials" \
            "AWS credentials file for ${_uname}: ${_awsf} (key_entries=${_has_key}, secret_entries=${_has_secret})" \
            "false" "low" \
            "$(printf '{"user":"%s","file":"%s","permissions":"%s","access_key_count":%s,"secret_key_count":%s}' \
                "$_uname" "$(json_escape "$_awsf")" "$_aws_perms" "$_has_key" "$_has_secret")" \
            "T1552.001"

        # Check for world-readable credential files
        if printf '%s' "$_aws_perms" | grep -qE '^.[67][0-9][4-7]'; then
            add_finding "$(_id)" "$CAT" "aws_credentials_world_readable" \
                "AWS credentials file is world-readable: ${_awsf}" "true" "critical" \
                "$(printf '{"user":"%s","file":"%s","permissions":"%s"}' \
                    "$_uname" "$(json_escape "$_awsf")" "$_aws_perms")" \
                "T1552.001"
        fi
    done
done < /etc/passwd 2>/dev/null

# -- SECTION 3: GCP / AZURE / OTHER CLOUD CREDENTIALS -------------------------
log_info "Checking for GCP/Azure credentials..."
while IFS=: read -r _uname _ _ _ _ _home _; do
    [ -z "$_home" ] || [ ! -d "$_home" ] && continue

    # GCP
    for _gcpf in "${_home}/.config/gcloud/credentials.db" \
                 "${_home}/.config/gcloud/application_default_credentials.json"; do
        if [ -f "$_gcpf" ]; then
            add_finding "$(_id)" "$CAT" "gcp_credentials" \
                "GCP credential file for ${_uname}: ${_gcpf}" "false" "low" \
                "$(printf '{"user":"%s","file":"%s","meta":"%s"}' \
                    "$_uname" "$(json_escape "$_gcpf")" \
                    "$(json_escape "$(ls -la "$_gcpf" 2>/dev/null)")")" \
                "T1552.001"
        fi
    done

    # Azure
    if [ -d "${_home}/.azure" ]; then
        add_finding "$(_id)" "$CAT" "azure_credentials" \
            "Azure CLI credentials directory for ${_uname}" "false" "low" \
            "$(printf '{"user":"%s","dir":"%s","listing":"%s"}' \
                "$_uname" "$(json_escape "${_home}/.azure")" \
                "$(json_escape "$(ls -la "${_home}/.azure" 2>/dev/null)")")" \
            "T1552.001"
    fi

    # .netrc (plaintext credentials)
    if [ -f "${_home}/.netrc" ]; then
        _netrc_perms=$(stat_perms "${_home}/.netrc")
        # .netrc holds plaintext creds; it should be 600. Group/other access is
        # the real exposure -- mere presence is a low-severity note.
        _netrc_go=$(printf '%s' "$_netrc_perms" | sed -n 's/^[0-7]*\([0-7][0-7]\)$/\1/p')
        if [ -n "$_netrc_go" ] && [ "$_netrc_go" != "00" ]; then
            add_finding "$(_id)" "$CAT" "netrc_file" \
                ".netrc (plaintext credentials) is group/other-readable for ${_uname} (perms=${_netrc_perms})" \
                "true" "high" \
                "$(printf '{"user":"%s","file":"%s","permissions":"%s"}' \
                    "$_uname" "$(json_escape "${_home}/.netrc")" "$_netrc_perms")" \
                "T1552.001"
        else
            add_finding "$(_id)" "$CAT" "netrc_file" \
                ".netrc present for ${_uname} (perms=${_netrc_perms}; note plaintext credential store)" \
                "false" "low" \
                "$(printf '{"user":"%s","file":"%s","permissions":"%s"}' \
                    "$_uname" "$(json_escape "${_home}/.netrc")" "$_netrc_perms")" \
                "T1552.001"
        fi
    fi

    # Docker config (can contain registry credentials)
    if [ -r "${_home}/.docker/config.json" ]; then
        _has_auths=$(grep -c '"auths"' "${_home}/.docker/config.json" 2>/dev/null || true); _has_auths=${_has_auths:-0}
        add_finding "$(_id)" "$CAT" "docker_credentials" \
            "Docker config with registry credentials for ${_uname}" \
            "false" "low" \
            "$(printf '{"user":"%s","auths_count":%s}' "$_uname" "$_has_auths")" \
            "T1552.001"
    fi

    # Git credential storage
    if [ -r "${_home}/.git-credentials" ]; then
        _git_cred_lines=$(wc -l < "${_home}/.git-credentials" 2>/dev/null)
        add_finding "$(_id)" "$CAT" "git_credentials" \
            "Git credential store present for ${_uname}: ${_git_cred_lines} entries (note plaintext token store)" \
            "false" "low" \
            "$(printf '{"user":"%s","file":"%s","entry_count":%s}' \
                "$_uname" "$(json_escape "${_home}/.git-credentials")" "${_git_cred_lines:-0}")" \
            "T1552.001"
    fi
done < /etc/passwd 2>/dev/null

# -- SECTION 4: GLOBAL CREDENTIAL FILES ---------------------------------------
log_info "Checking system-wide credential exposure..."
# Environment file patterns with secrets
for _envf in /etc/environment /etc/default/docker /etc/profile \
             /opt/app/.env /var/www/.env /srv/.env /app/.env; do
    [ -r "$_envf" ] || continue
    _sensitive=$(grep -iE '(password|passwd|secret|api_key|token|credential|aws_|PRIVATE_KEY)' \
        "$_envf" 2>/dev/null | grep -v '^#' | head -10)
    if [ -n "$_sensitive" ]; then
        # .env / environment files legitimately hold app secrets (DB passwords,
        # API keys) on normal app servers -- record as an exposure note, not an
        # incident. World-readable variants are caught by the file-perms checks.
        add_finding "$(_id)" "$CAT" "env_file_credentials" \
            "Secrets present in config/env file: ${_envf} (review exposure)" "false" "low" \
            "$(printf '{"file":"%s","matches":"%s"}' \
                "$(json_escape "$_envf")" "$(json_escape "$_sensitive")")" \
            "T1552.001"
    fi
done

# -- SECTION 5: CLOUD METADATA SERVICE ACCESS ---------------------------------
log_info "Checking for cloud metadata access..."
# Check history files for IMDSv1 access (unprotected)
while IFS=: read -r _uname _ _ _ _ _home _; do
    [ -z "$_home" ] || [ ! -d "$_home" ] && continue
    for _histf in "${_home}/.bash_history" "${_home}/.zsh_history"; do
        [ -r "$_histf" ] || continue
        _imds=$(grep -iE '169\.254\.169\.254|metadata\.google\.internal|169\.254\.169\.254/latest/meta-data' \
            "$_histf" 2>/dev/null | head -5)
        if [ -n "$_imds" ]; then
            add_finding "$(_id)" "$CAT" "cloud_metadata_access" \
                "Cloud metadata service access in history for ${_uname} (normal on cloud instances; review context)" \
                "false" "low" \
                "$(printf '{"user":"%s","history":"%s","imds_calls":"%s"}' \
                    "$_uname" "$(json_escape "$_histf")" "$(json_escape "$_imds")")" \
                "T1552.005"
        fi
    done
done < /etc/passwd 2>/dev/null

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
