#!/usr/bin/env bash
# =============================================================================
# 05_persistence.sh - Persistence Mechanisms Collector
# Linux DFIR Toolkit v1.0
#
# Collects: all crontabs (system + per-user), systemd services/timers,
#           rc.local/init.d, shell RC files (.bashrc/.profile/.zshrc),
#           /etc/ld.so.preload, LD_PRELOAD, SSH authorized_keys,
#           at jobs, /etc/motd, /etc/profile.d, XDG autostart
#
# Detects:  encoded payloads in cron (T1053), new systemd units (T1543),
#           backdoor functions in shell RCs (T1546), unauthorized SSH keys,
#           LD_PRELOAD/ld.so.preload hijacking (T1574.006),
#           motd backdoors, profile.d injection (T1546.004)
#
# MITRE:    T1053, T1543, T1546, T1037, T1574, T1098.004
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
init_collector "persistence"

CAT="persistence"
_seq=0
_id() { _seq=$((_seq+1)); printf 'PERS-%03d' "$_seq"; }
_run() { eval "$*" 2>/dev/null || true; }

# Check if a cron/script line looks suspicious
_cron_suspicious() {
    local line="$1"
    # Encoded payloads, wget/curl piping to shell, base64 decode, /tmp execution
    printf '%s' "$line" | grep -qiE \
        '(base64[[:space:]]+-d|base64[[:space:]]+--decode|(wget|curl)[[:space:]].*\|[[:space:]]*(sudo[[:space:]]+)?(ba|da|z)?sh|(wget|curl)[[:space:]].*\|[[:space:]]*python|/var/tmp/|/tmp/[a-zA-Z]|/dev/shm/|bash[[:space:]]+-i[[:space:]]+|python[23]?[[:space:]]+-c|perl[[:space:]]+-e|eval[[:space:]]+\$|echo[[:space:]]+.*\|[[:space:]]*bash|\|[[:space:]]*sh[[:space:]]*$)'
}

# -- SECTION 1: SYSTEM CRONTABS -----------------------------------------------
log_info "Collecting system crontabs..."

_cron_locations="/etc/crontab /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly"
_all_cron_content=""

for _cloc in $_cron_locations; do
    if [ -f "$_cloc" ]; then
        _content=$(grep -v '^#' "$_cloc" 2>/dev/null | grep -v '^$')
        _all_cron_content="${_all_cron_content}=== ${_cloc} ===\n${_content}\n"
    elif [ -d "$_cloc" ]; then
        _content=$(grep -r -v '^#' "$_cloc"/ 2>/dev/null | grep -v ':$' | grep -v '^$')
        _all_cron_content="${_all_cron_content}=== ${_cloc}/ ===\n${_content}\n"
    fi
done

add_finding "$(_id)" "$CAT" "system_crontabs" \
    "System crontabs captured" "false" "info" \
    "$(printf '{"cron_content":"%s"}' "$(json_escape "$(printf '%b' "$_all_cron_content")")")" \
    "T1053.003"

# Scan for suspicious cron entries
# Use heredoc (not pipe) so add_finding runs in the current shell, not a subshell.
# Stock, package-owned cron files (e.g. /etc/cron.daily/apt-compat, which uses
# 'eval $(apt-config ...)') are NOT flagged -- only non-package cron content is.
_cron_src=""
while IFS= read -r _cline; do
    [ -z "$_cline" ] && continue
    case "$_cline" in
        "==="*) _cron_src=$(printf '%s' "$_cline" | sed 's/^=== //; s/ ===$//; s#/$##'); continue ;;
    esac
    # grep -r prefixes directory entries as "path:content" -- split off the source
    _line_src="$_cron_src"
    case "$_cline" in
        /*:*) _line_src=$(printf '%s' "$_cline" | cut -d: -f1)
              _cline=$(printf '%s' "$_cline" | cut -d: -f2-) ;;
    esac
    if _cron_suspicious "$_cline"; then
        # Suppress stock, package-owned cron files (distro-shipped, not attacker)
        if [ -n "$_line_src" ] && [ -f "$_line_src" ] && is_pkg_clean "$_line_src"; then
            continue
        fi
        add_finding "$(_id)" "$CAT" "suspicious_cron" \
            "Suspicious cron entry (${_line_src:-crontab}): ${_cline}" \
            "true" "high" \
            "$(printf '{"source":"%s","entry":"%s"}' "$(json_escape "$_line_src")" "$(json_escape "$_cline")")" \
            "T1053.003" "file:${_line_src}"
    fi
done <<CRONEOF
$(printf '%b' "$_all_cron_content")
CRONEOF

# -- SECTION 2: USER CRONTABS --------------------------------------------------
log_info "Collecting user crontabs..."
_user_cron_dir="/var/spool/cron"
[ -d /var/spool/cron/crontabs ] && _user_cron_dir="/var/spool/cron/crontabs"

if [ -d "$_user_cron_dir" ] && [ "$IS_ROOT" = "1" ]; then
    for _ucron in "${_user_cron_dir}"/*; do
        [ -f "$_ucron" ] || continue
        _uname=$(basename "$_ucron")
        _ucontent=$(cat "$_ucron" 2>/dev/null)
        add_finding "$(_id)" "$CAT" "user_crontab" \
            "User crontab for: ${_uname}" "false" "info" \
            "$(printf '{"user":"%s","content":"%s"}' "$_uname" "$(json_escape "$_ucontent")")" \
            "T1053.003"
        # Check each entry using heredoc to stay in current shell
        while IFS= read -r _cline; do
            [ -z "$_cline" ] && continue
            printf '%s' "$_cline" | grep -q '^#' && continue
            if _cron_suspicious "$_cline"; then
                add_finding "$(_id)" "$CAT" "suspicious_user_cron" \
                    "Suspicious cron entry for user ${_uname}: ${_cline}" \
                    "true" "high" \
                    "$(printf '{"user":"%s","entry":"%s"}' "$_uname" "$(json_escape "$_cline")")" \
                    "T1053.003" "file:${_ucron}"
            fi
        done <<UCRONEOF
$_ucontent
UCRONEOF
    done
else
    [ "$IS_ROOT" != "1" ] && log_skip "User crontab directory requires root"
fi

# -- SECTION 3: SYSTEMD SERVICES AND TIMERS -----------------------------------
log_info "Collecting systemd units..."
if [ "$IS_SYSTEMD" = "1" ]; then
    _services=$(_run 'systemctl list-units --type=service --all --no-pager')
    _timers=$(_run 'systemctl list-units --type=timer --all --no-pager')
    _enabled=$(_run 'systemctl list-unit-files --state=enabled --no-pager')

    add_finding "$(_id)" "$CAT" "systemd_services" \
        "Systemd services captured" "false" "info" \
        "$(printf '{"services":"%s","timers":"%s","enabled":"%s"}' \
            "$(json_escape "$_services")" \
            "$(json_escape "$_timers")" \
            "$(json_escape "$_enabled")")" \
        "T1543.002"

    # Recently modified unit files. Package installs/updates touch unit files
    # constantly, so this is INFORMATIONAL (not suspicious) on its own --
    # the suspicious-ExecStart scan below is the real detection.
    _recent_units=$(find /etc/systemd /lib/systemd /usr/lib/systemd -name "*.service" \
        -newer /etc/passwd -type f 2>/dev/null)
    if [ -n "$_recent_units" ]; then
        add_finding "$(_id)" "$CAT" "new_systemd_units" \
            "Recently modified systemd unit files (review; commonly from package updates)" \
            "false" "info" \
            "$(printf '{"files":"%s"}' "$(json_escape "$_recent_units")")" \
            "T1543.002"
    fi

    # Scan unit file contents for suspicious commands
    # Every unit counts, not only new ones: any later change of /etc/passwd would hide the older ones.
    for _unit_dir in /etc/systemd/system /lib/systemd/system /usr/local/lib/systemd/system /run/systemd/system /run/systemd/transient; do
        [ -d "$_unit_dir" ] || continue
        while IFS= read -r _uf; do
            [ -n "$_uf" ] || continue
            _uf_content=$(cat "$_uf" 2>/dev/null)
            if printf '%s' "$_uf_content" | grep -qiE 'Exec(Start|Stop|Reload|Condition).*(base64|/tmp/|wget|curl.*sh|/dev/shm|/dev/tcp)' && ! is_pkg_clean "$_uf"; then
                add_finding "$(_id)" "$CAT" "suspicious_systemd_unit" \
                    "Suspicious command in systemd unit: $(basename "$_uf")" \
                    "true" "critical" \
                    "$(printf '{"unit_file":"%s","content":"%s"}' \
                        "$(json_escape "$_uf")" "$(json_escape "$_uf_content")")" \
                    "T1543.002" "file:${_uf}"
            fi
        done <<UNITS_EOF
$(find "$_unit_dir" -name "*.service" -type f 2>/dev/null | head -2000)
UNITS_EOF
    done
else
    log_skip "Systemd not available -- checking SysV init scripts"
    _initd=$(_run 'ls -la /etc/init.d/')
    add_finding "$(_id)" "$CAT" "initd_scripts" \
        "SysV init scripts captured" "false" "info" \
        "$(printf '{"listing":"%s"}' "$(json_escape "$_initd")")" "T1037"
fi

# -- SECTION 4: RC.LOCAL -------------------------------------------------------
log_info "Checking rc.local..."
for _rc in /etc/rc.local /etc/rc.d/rc.local; do
    [ -f "$_rc" ] || continue
    _rc_content=$(cat "$_rc" 2>/dev/null)
    _rc_suspicious="false"
    if printf '%s' "$_rc_content" | grep -qvE '^(#|$|exit)'; then
        _rc_suspicious="true"
    fi
    add_finding "$(_id)" "$CAT" "rc_local" \
        "rc.local has executable content" "$_rc_suspicious" \
        "$([ "$_rc_suspicious" = "true" ] && echo "medium" || echo "info")" \
        "$(printf '{"file":"%s","content":"%s"}' \
            "$(json_escape "$_rc")" "$(json_escape "$_rc_content")")" \
        "T1037.004" "file:${_rc}"
done

# -- SECTION 5: SHELL RC FILE BACKDOORS ---------------------------------------
log_info "Scanning shell RC files for backdoors..."
_rc_files=""
# System-wide
for _src in /etc/profile /etc/bash.bashrc /etc/zshrc /etc/bashrc; do
    [ -f "$_src" ] && _rc_files="$_rc_files $_src"
done
[ -d /etc/profile.d ] && _rc_files="$_rc_files $(find /etc/profile.d -name '*.sh' 2>/dev/null | tr '\n' ' ')"

# Per-user
while IFS=: read -r _uname _ _uid _ _ _home _shell; do
    [ -z "$_home" ] || [ ! -d "$_home" ] && continue
    for _rcf in .bashrc .bash_profile .profile .zshrc .zprofile .bash_aliases .bash_logout; do
        [ -f "${_home}/${_rcf}" ] && _rc_files="$_rc_files ${_home}/${_rcf}"
    done
done < /etc/passwd 2>/dev/null

for _rcf in $_rc_files; do
    [ -r "$_rcf" ] || continue
    _rcf_content=$(cat "$_rcf" 2>/dev/null)

    # Check for suspicious patterns: encoded payloads, reverse connections, alias hijacking
    if printf '%s' "$_rcf_content" | grep -vE "^[[:space:]]*(#|alias[[:space:]]+(sudo|su)=[\"']?(sudo|su)[[:space:]]*[\"']?[[:space:]]*\$)" | grep -qiE \
        '(base64[[:space:]]+-d|wget[[:space:]]+.*\|[[:space:]]*(ba)?sh|curl[[:space:]]+.*\|[[:space:]]*(ba)?sh|/dev/tcp/|nc[[:space:]]+-e|ncat[[:space:]]+-e|alias[[:space:]]+sudo=|alias[[:space:]]+su=|export[[:space:]]+PATH=.*/tmp|LD_PRELOAD=)'; then
        add_finding "$(_id)" "$CAT" "shell_rc_backdoor" \
            "Suspicious content in shell RC file: ${_rcf}" \
            "true" "critical" \
            "$(printf '{"file":"%s","content":"%s"}' \
                "$(json_escape "$_rcf")" "$(json_escape "$_rcf_content")")" \
            "T1546.004" "file:${_rcf}"
    fi

    # High entropy content in shell scripts
    classify_entropy "$_rcf" "script" >/dev/null; _rc_entropy_label=$ENTROPY_LAST_LABEL
    if [ "$_rc_entropy_label" = "script-obfuscated" ]; then
        add_finding "$(_id)" "$CAT" "obfuscated_rc_file" \
            "High entropy (obfuscated) shell RC file: ${_rcf} (entropy=${ENTROPY_LAST_VALUE})" \
            "true" "high" \
            "$(printf '{"file":"%s","entropy":"%s","threshold":"%s"}' \
                "$(json_escape "$_rcf")" "$ENTROPY_LAST_VALUE" "$ENTROPY_SCRIPT_THRESHOLD")" \
            "T1546.004,T1027" "file:${_rcf}"
    fi
done

# -- SECTION 6: LD_PRELOAD / ld.so.preload HIJACKING --------------------------
log_info "Checking ld.so.preload for library injection..."
_ldso_preload=""
if [ -f /etc/ld.so.preload ]; then
    _ldso_preload=$(cat /etc/ld.so.preload 2>/dev/null)
    _ldso_suspicious="true"   # Any content here is suspicious
    add_finding "$(_id)" "$CAT" "ldso_preload" \
        "/etc/ld.so.preload EXISTS with content -- library preload hijack" \
        "true" "critical" \
        "$(printf '{"content":"%s","file_meta":"%s"}' \
            "$(json_escape "$_ldso_preload")" \
            "$(json_escape "$(ls -la /etc/ld.so.preload 2>/dev/null)")")" \
        "T1574.006" "file:/etc/ld.so.preload"
fi

# -- SECTION 7: SSH AUTHORIZED KEYS -------------------------------------------
log_info "Collecting SSH authorized_keys..."
while IFS=: read -r _uname _ _uid _ _ _home _; do
    for _auth_file in "${_home}/.ssh/authorized_keys" "${_home}/.ssh/authorized_keys2"; do
        [ -r "$_auth_file" ] || continue
        _auth_content=$(cat "$_auth_file" 2>/dev/null)
        _key_count=$(grep -c '^ssh-\|^ecdsa\|^sk-ssh' "$_auth_file" 2>/dev/null || true); _key_count=${_key_count:-0}

        add_finding "$(_id)" "$CAT" "authorized_keys" \
            "SSH authorized_keys for ${_uname}: ${_key_count} key(s)" \
            "false" "info" \
            "$(printf '{"user":"%s","file":"%s","key_count":%s,"content":"%s"}' \
                "$_uname" "$(json_escape "$_auth_file")" \
                "$_key_count" "$(json_escape "$_auth_content")")" \
            "T1098.004" "file:${_auth_file}"

        # Check for command= restrictions that look like backdoors
        while IFS= read -r _key_line; do
            [ -z "$_key_line" ] && continue
            printf '%s' "$_key_line" | grep -q '^#' && continue
            if printf '%s' "$_key_line" | grep -qiE 'command="[^"]*(/bin/bash|/bin/sh\b|nc |ncat |/tmp/)[^"]*"'; then
                add_finding "$(_id)" "$CAT" "authorized_key_backdoor" \
                    "Backdoor command= restriction in authorized_keys for ${_uname}" \
                    "true" "critical" \
                    "$(printf '{"user":"%s","key_line":"%s"}' \
                        "$_uname" "$(json_escape "$_key_line")")" \
                    "T1098.004,T1059" "file:${_auth_file}"
            fi
        done <<EOF
$_auth_content
EOF
    done
done < /etc/passwd 2>/dev/null

# -- SECTION 8: AT JOBS -------------------------------------------------------
log_info "Collecting at jobs..."
_at_jobs=""
if [ "$IS_ROOT" = "1" ] && { [ -d /var/spool/cron/atjobs ] || [ -d /var/spool/at ]; }; then
    _at_dir="/var/spool/at"
    [ -d /var/spool/cron/atjobs ] && _at_dir="/var/spool/cron/atjobs"
    _at_jobs=$(ls -la "$_at_dir" 2>/dev/null)
fi
if cmd_available atq; then
    _atq=$(_run 'atq')
    [ -n "$_atq" ] && add_finding "$(_id)" "$CAT" "at_jobs" \
        "Scheduled at jobs found" "true" "medium" \
        "$(printf '{"atq":"%s","spool":"%s"}' \
            "$(json_escape "$_atq")" "$(json_escape "$_at_jobs")")" \
        "T1053.002"
fi

# -- SECTION 9: /etc/motd AND UPDATE-MOTD.D -----------------------------------
# NOTE: Ubuntu/Debian ship /etc/update-motd.d populated by default, so merely
# being "recently modified" is NOT suspicious. Only flag motd scripts whose
# CONTENT contains backdoor patterns (network fetch piped to shell, reverse
# shell, encoded payload, /tmp execution).
log_info "Checking motd scripts for backdoor content..."
_motd=""
[ -f /etc/motd ] && _motd=$(cat /etc/motd 2>/dev/null)
_motd_bad=""
if [ -d /etc/update-motd.d ]; then
    for _mf in /etc/update-motd.d/*; do
        [ -f "$_mf" ] && [ -r "$_mf" ] || continue
        if grep -qiE '(wget[[:space:]].*\|[[:space:]]*(ba)?sh|curl[[:space:]].*\|[[:space:]]*(ba)?sh|/dev/tcp/|nc[[:space:]]+-e|ncat[[:space:]]+-e|base64[[:space:]]+-d|/tmp/[a-zA-Z]|/dev/shm/)' "$_mf" 2>/dev/null; then
            _motd_bad="${_motd_bad}${_mf};"
        fi
    done
fi

if [ -n "$_motd_bad" ]; then
    add_finding "$(_id)" "$CAT" "motd_backdoor" \
        "Backdoor pattern in motd script(s): ${_motd_bad}" \
        "true" "high" \
        "$(printf '{"motd":"%s","backdoor_scripts":"%s"}' \
            "$(json_escape "$_motd")" "$(json_escape "${_motd_bad%;}")")" \
        "T1037" "file:${_motd_bad%%;*}"
fi

# -- SECTION 10: PAM MODULES (backdoor / credential-harvest vector) -----------
log_info "Checking PAM configuration and modules..."
_pam_conf=""
# pam_permit is a standard module present in most stock configs (common-session,
# common-auth) -- it is NOT flagged. Only pam_exec/pam_python (which run external
# code) are of interest, and only as HIGH when the script lives in a writable/
# user-controlled path; otherwise it is a low-severity review note.
[ -d /etc/pam.d ] && _pam_conf=$(grep -rEn '(pam_exec|pam_python)' /etc/pam.d/ 2>/dev/null)
if [ -n "$_pam_conf" ]; then
    if printf '%s' "$_pam_conf" | grep -qiE '(/tmp/|/dev/shm/|/var/tmp/|/home/|/run/shm/)'; then
        add_finding "$(_id)" "$CAT" "pam_config" \
            "PAM pam_exec/pam_python runs a script from a writable path -- possible credential-harvest backdoor" \
            "true" "high" \
            "$(printf '{"matches":"%s"}' "$(json_escape "$_pam_conf")")" \
            "T1556.003,T1543"
    else
        add_finding "$(_id)" "$CAT" "pam_config" \
            "PAM references pam_exec/pam_python (review; benign in many stock configs)" \
            "false" "low" \
            "$(printf '{"matches":"%s"}' "$(json_escape "$_pam_conf")")" \
            "T1556.003"
    fi
fi
# PAM shared objects modified recently. A routine libpam/security update leaves
# these newer than /etc/passwd, so package-owned modules are excluded -- only a
# PAM .so NOT owned by any package (attacker-dropped) is the real signal.
_pam_so_all=$(find /lib/security /lib64/security /usr/lib/security \
    /lib/x86_64-linux-gnu/security /usr/lib/x86_64-linux-gnu/security \
    -name 'pam_*.so' -newer /etc/passwd 2>/dev/null | head -30)
_pam_so=""
for _ps in $_pam_so_all; do
    is_pkg_clean "$_ps" && continue   # legit package update
    _pam_so="${_pam_so}${_ps}
"
done
_pam_so=$(printf '%s' "$_pam_so" | grep -v '^$')
if [ -n "$_pam_so" ]; then
    add_finding "$(_id)" "$CAT" "pam_module_recent" \
        "Recently modified NON-package PAM module(s) .so -- possible malicious PAM (credential capture)" \
        "true" "high" \
        "$(printf '{"modules":"%s"}' "$(json_escape "$_pam_so")")" \
        "T1556.003" "file:$(printf '%s' "$_pam_so" | head -1)"
fi

# -- SECTION 11: UDEV RULES (device-triggered execution) ----------------------
log_info "Checking udev rules for execution triggers..."
_udev=""
for _ud in /etc/udev/rules.d /lib/udev/rules.d /run/udev/rules.d; do
    [ -d "$_ud" ] || continue
    _udev="${_udev}$(grep -rEl 'RUN[+ ]?=|PROGRAM[+ ]?=' "$_ud"/ 2>/dev/null)
"
done
_udev=$(printf '%s' "$_udev" | grep -v '^$')
if [ -n "$_udev" ]; then
    # Only flag rules that execute a program from a WRITABLE / user-controlled
    # path. Stock rules that call /bin/sh, python, or udev helpers are normal;
    # matching those substrings produced false positives. Package-owned rule
    # files are skipped entirely (distro-shipped, not attacker-authored).
    _udev_susp=""
    for _urf in $_udev; do
        [ -f "$_urf" ] || continue
        is_pkg_clean "$_urf" && continue   # stock rule file
        _hit=$(grep -Eh 'RUN[+ ]?=|PROGRAM[+ ]?=' "$_urf" 2>/dev/null | \
            grep -iE '(/tmp/|/dev/shm/|/home/|/var/tmp/|/run/shm/)' | head -10)
        [ -n "$_hit" ] && _udev_susp="${_udev_susp}${_urf}: ${_hit}
"
    done
    if [ -n "$_udev_susp" ]; then
        add_finding "$(_id)" "$CAT" "udev_rule_exec" \
            "udev rule executes a program from a writable path -- device-triggered persistence" \
            "true" "high" \
            "$(printf '{"rules":"%s"}' "$(json_escape "$_udev_susp")")" \
            "T1546" "file:${_udev_susp%%:*}"
    fi
fi

# -- SECTION 12: SYSTEMD USER UNITS + XDG AUTOSTART + SHELL/MAIL HOOKS ---------
log_info "Checking per-user systemd, XDG autostart, SSH rc, .forward, git hooks..."
while IFS=: read -r _uname _ _uid _ _ _home _; do
    [ -z "$_home" ] || [ ! -d "$_home" ] && continue

    # systemd user units (run in the user's session at login)
    for _sud in "${_home}/.config/systemd/user" "${_home}/.local/share/systemd/user"; do
        [ -d "$_sud" ] || continue
        _uu=$(find "$_sud" -name '*.service' -o -name '*.timer' 2>/dev/null | head -20)
        [ -n "$_uu" ] && add_finding "$(_id)" "$CAT" "systemd_user_unit" \
            "Per-user systemd units for ${_uname}: ${_sud}" "true" "medium" \
            "$(printf '{"user":"%s","units":"%s"}' "$_uname" "$(json_escape "$_uu")")" \
            "T1543.002" "file:$(printf '%s' "$_uu" | head -1)"
    done

    # XDG autostart (.desktop launched on GUI login)
    if [ -d "${_home}/.config/autostart" ]; then
        _xdg=$(find "${_home}/.config/autostart" -name '*.desktop' 2>/dev/null)
        if [ -n "$_xdg" ]; then
            _xdg_susp=$(grep -rEh '^Exec=' "${_home}/.config/autostart"/ 2>/dev/null | \
                grep -iE '(/tmp/|/dev/shm/|base64|curl|wget|nc |bash -|python -c|/dev/tcp)')
            add_finding "$(_id)" "$CAT" "xdg_autostart" \
                "XDG autostart entries for ${_uname}$([ -n "$_xdg_susp" ] && echo ' -- SUSPICIOUS Exec')" \
                "$([ -n "$_xdg_susp" ] && echo true || echo false)" \
                "$([ -n "$_xdg_susp" ] && echo high || echo low)" \
                "$(printf '{"user":"%s","entries":"%s","suspicious_exec":"%s"}' \
                    "$_uname" "$(json_escape "$_xdg")" "$(json_escape "$_xdg_susp")")" \
                "T1547.013" "file:$(printf '%s' "$_xdg" | head -1)"
        fi
    fi

    # SSH ~/.ssh/rc (executed on every SSH login -- classic quiet backdoor)
    if [ -f "${_home}/.ssh/rc" ]; then
        add_finding "$(_id)" "$CAT" "ssh_rc" \
            "SSH ~/.ssh/rc present for ${_uname} -- runs on every SSH login" "true" "high" \
            "$(printf '{"user":"%s","content":"%s"}' \
                "$_uname" "$(json_escape "$(cat "${_home}/.ssh/rc" 2>/dev/null)")")" \
            "T1546,T1098.004" "file:${_home}/.ssh/rc"
    fi

    # ~/.forward (mail-triggered command execution)
    if [ -f "${_home}/.forward" ]; then
        _fwd=$(cat "${_home}/.forward" 2>/dev/null)
        if printf '%s' "$_fwd" | grep -qE '^\s*[|"]'; then
            add_finding "$(_id)" "$CAT" "dot_forward_pipe" \
                "~/.forward for ${_uname} pipes mail to a command -- mail-triggered execution" \
                "true" "high" \
                "$(printf '{"user":"%s","content":"%s"}' "$_uname" "$(json_escape "$_fwd")")" \
                "T1546" "file:${_home}/.forward"
        fi
    fi
done < "$(rp /etc/passwd)" 2>/dev/null

# git hooks in web roots / common repo locations (post-checkout/-merge run code)
_git_hooks=$(find /var/www /srv /opt /home -type d -name hooks -path '*/.git/*' 2>/dev/null | head -20 | while IFS= read -r _hd; do
    find "$_hd" -type f ! -name '*.sample' -perm -100 2>/dev/null
done | head -40)
if [ -n "$_git_hooks" ]; then
    # Active git hooks are ubiquitous on developer hosts (husky, pre-commit,
    # CI). Record for review but do not treat as an alert by default.
    add_finding "$(_id)" "$CAT" "git_hooks" \
        "Active (non-sample) git hooks found -- can execute on git operations (common on dev hosts; review)" "false" "low" \
        "$(printf '{"hooks":"%s"}' "$(json_escape "$_git_hooks")")" \
        "T1546"
fi

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
