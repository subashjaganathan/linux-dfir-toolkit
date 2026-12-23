#!/usr/bin/env bash
# =============================================================================
# 04_users.sh - Users, Groups and Login History Collector
# Linux DFIR Toolkit v1.1.1
#
# Collects: /etc/passwd, /etc/shadow metadata (no content), /etc/group,
#           sudoers, last/lastb output, w/who, UID 0 accounts,
#           users with valid shells, recently created accounts
#
# Detects:  rogue UID 0 accounts (T1136), accounts with no-login shell
#           that have recent logins (T1078), sudoers abuse (T1078.003),
#           accounts with empty passwords, recently added users
#
# MITRE:    T1136, T1078, T1098, T1087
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
init_collector "users"

CAT="users"
_seq=0
_id() { _seq=$((_seq+1)); printf 'USR-%03d' "$_seq"; }
_run() { eval "$*" 2>/dev/null || true; }

# -- SECTION 1: /etc/passwd ---------------------------------------------------
log_info "Collecting /etc/passwd..."
_passwd=""
[ -r /etc/passwd ] && _passwd=$(cat /etc/passwd 2>/dev/null)

add_finding "$(_id)" "$CAT" "passwd" \
    "/etc/passwd captured" "false" "info" \
    "$(printf '{"raw":"%s"}' "$(json_escape "$_passwd")")" "T1087"

# UID 0 accounts (other than root)
_uid0_accounts=$(awk -F: '$3 == 0 && $1 != "root" {print $1}' /etc/passwd 2>/dev/null)
if [ -n "$_uid0_accounts" ]; then
    add_finding "$(_id)" "$CAT" "rogue_uid0" \
        "Non-root accounts with UID 0 detected: ${_uid0_accounts}" \
        "true" "critical" \
        "$(printf '{"accounts":"%s"}' "$(json_escape "$_uid0_accounts")")" \
        "T1136,T1078" "file:/etc/passwd"
fi

# Accounts with valid shells (interactive accounts)
_valid_shells=$(grep -vE '(/nologin|/false|/sync|/halt|/shutdown)$' /etc/passwd 2>/dev/null | \
    awk -F: '$3 >= 1000 || $3 == 0 {print $1":"$3":"$6":"$7}')
add_finding "$(_id)" "$CAT" "interactive_accounts" \
    "Accounts with valid login shells" "false" "info" \
    "$(printf '{"accounts":"%s"}' "$(json_escape "$_valid_shells")")" "T1087"

# Accounts with empty password fields
_empty_pass=$(awk -F: '$2 == "" {print $1}' /etc/passwd 2>/dev/null)
if [ -n "$_empty_pass" ]; then
    add_finding "$(_id)" "$CAT" "empty_password" \
        "Accounts with empty password in /etc/passwd: ${_empty_pass}" \
        "true" "critical" \
        "$(printf '{"accounts":"%s"}' "$(json_escape "$_empty_pass")")" \
        "T1078" "file:/etc/passwd"
fi

# -- SECTION 2: /etc/shadow METADATA (no content) -----------------------------
log_info "Collecting /etc/shadow metadata..."
if [ -r /etc/shadow ]; then
    _shadow_meta=$(ls -la /etc/shadow 2>/dev/null)
    _shadow_entries=$(awk -F: 'NF > 0 {print $1}' /etc/shadow 2>/dev/null | wc -l)
    # Look for accounts with '!' or '*' vs accounts with actual hashes
    _unlocked=$(awk -F: '$2 != "!" && $2 != "*" && $2 != "!!" && length($2) > 0 {print $1}' \
        /etc/shadow 2>/dev/null)
    add_finding "$(_id)" "$CAT" "shadow_metadata" \
        "shadow file: ${_shadow_entries} entries, unlocked accounts: $(printf '%s' "$_unlocked" | wc -w)" \
        "false" "info" \
        "$(printf '{"file_meta":"%s","total_entries":%s,"unlocked_accounts":"%s"}' \
            "$(json_escape "$_shadow_meta")" "$_shadow_entries" "$(json_escape "$_unlocked")")" \
        "T1087"
else
    log_skip "/etc/shadow not readable (need root)"
fi

# -- SECTION 3: /etc/group ----------------------------------------------------
log_info "Collecting /etc/group..."
_group=""
[ -r /etc/group ] && _group=$(cat /etc/group 2>/dev/null)
add_finding "$(_id)" "$CAT" "groups" \
    "/etc/group captured" "false" "info" \
    "$(printf '{"raw":"%s"}' "$(json_escape "$_group")")" "T1087"

# Highlight members of privileged groups: sudo, wheel, adm, docker, lxd
for _priv_grp in sudo wheel adm docker lxd disk shadow; do
    _grp_members=$(grep "^${_priv_grp}:" /etc/group 2>/dev/null | cut -d: -f4)
    [ -z "$_grp_members" ] && continue
    add_finding "$(_id)" "$CAT" "privileged_group_members" \
        "Members of privileged group '${_priv_grp}': ${_grp_members}" \
        "false" "low" \
        "$(printf '{"group":"%s","members":"%s"}' "$_priv_grp" "$(json_escape "$_grp_members")")" \
        "T1078"
done

# -- SECTION 4: SUDOERS -------------------------------------------------------
log_info "Collecting sudoers configuration..."
_sudoers=""
[ -r /etc/sudoers ] && _sudoers=$(grep -v '^#' /etc/sudoers 2>/dev/null | grep -v '^$')
_sudoers_d=""
[ -d /etc/sudoers.d ] && _sudoers_d=$(grep -r -v '^#' /etc/sudoers.d/ 2>/dev/null | grep -v '^$')

add_finding "$(_id)" "$CAT" "sudoers" \
    "Sudoers configuration captured" "false" "info" \
    "$(printf '{"sudoers":"%s","sudoers_d":"%s"}' \
        "$(json_escape "$_sudoers")" "$(json_escape "$_sudoers_d")")" "T1078.003"

# NOPASSWD entries. Cloud images (AWS/GCP/Azure), Kali, CI runners and many
# distros ship NOPASSWD for the default user or specific service commands by
# default, so this is a review item (medium), not an automatic high.
_nopasswd=$(printf '%s\n%s' "$_sudoers" "$_sudoers_d" | grep -i NOPASSWD | grep -v '^#')
if [ -n "$_nopasswd" ]; then
    add_finding "$(_id)" "$CAT" "sudoers_nopasswd" \
        "NOPASSWD sudo entries present (review; common default on cloud/Kali/CI images)" \
        "true" "medium" \
        "$(printf '{"entries":"%s"}' "$(json_escape "$_nopasswd")")" \
        "T1078.003,T1548"
fi

# -- SECTION 5: LOGIN HISTORY -------------------------------------------------
log_info "Collecting login history..."
_last=""
if cmd_available last; then
    # util-linux 'last' supports -F -n; busybox 'last' supports neither
    _last=$(last -F -n 500 2>/dev/null) || _last=""
    [ -z "$_last" ] && _last=$(last 2>/dev/null | head -500)
fi
_lastb=""
if cmd_available lastb; then
    _lastb=$(lastb -F -n 500 2>/dev/null) || _lastb=""
    [ -z "$_lastb" ] && _lastb=$(lastb 2>/dev/null | head -500)
    [ "$IS_ROOT" != "1" ] && [ -z "$_lastb" ] && log_skip "lastb requires root"
fi

add_finding "$(_id)" "$CAT" "login_history" \
    "Login history captured (last 500 entries)" "false" "info" \
    "$(printf '{"last":"%s","lastb":"%s"}' \
        "$(json_escape "$_last")" "$(json_escape "$_lastb")")" \
        "T1078,T1087"

# Count failed logins
if [ -n "$_lastb" ]; then
    _fail_count=$(printf '%s' "$_lastb" | grep -vc 'begins\|wtmp\|btmp\|^$' || true); _fail_count=${_fail_count:-0}
    if [ "$_fail_count" -gt 50 ]; then
        add_finding "$(_id)" "$CAT" "brute_force_indicator" \
            "High number of failed logins in btmp: ${_fail_count} failures" \
            "true" "high" \
            "$(printf '{"failure_count":%d}' "$_fail_count")" \
            "T1110"
    fi
fi

# -- SECTION 6: CURRENTLY LOGGED IN USERS -------------------------------------
log_info "Collecting currently logged-in users..."
_who=$(_run 'who -a')
_w=$(_run 'w')
add_finding "$(_id)" "$CAT" "logged_in_users" \
    "Currently logged-in users captured" "false" "info" \
    "$(printf '{"who":"%s","w":"%s"}' \
        "$(json_escape "$_who")" "$(json_escape "$_w")")" "T1078"

# -- SECTION 7: USER HOME DIRECTORY METADATA ----------------------------------
log_info "Collecting user home directory metadata..."
_home_dirs=$(ls -la /home/ 2>/dev/null)
add_finding "$(_id)" "$CAT" "home_directories" \
    "Home directory listing captured" "false" "info" \
    "$(printf '{"listing":"%s"}' "$(json_escape "$_home_dirs")")" "T1087"

# Detect INTERACTIVE-USE artifacts in service-account home dirs.
# Service accounts legitimately store data in /var/lib, /run, /var/spool etc.,
# so merely "having files" is NOT suspicious (that was a major false positive).
# Only flag when a no-login system account's home contains artifacts of
# interactive use: a shell history, an .ssh directory/keys, or shell rc files.
while IFS=: read -r _uname _ _uid _ _ _home _shell; do
    # Only examine system accounts: UID 1-999 (not root=0, not regular users>=1000)
    [ "$_uid" -ge 1 ] 2>/dev/null || continue
    [ "$_uid" -lt 1000 ] 2>/dev/null || continue
    printf '%s' "$_shell" | grep -qE '(nologin|false|sync|halt|shutdown)' || continue
    [ -d "$_home" ] || continue
    # Skip well-known service data homes (normal to contain files)
    case "$_home" in
        /|/nonexistent|/dev/null|/var/lib/*|/var/run/*|/run/*|/var/spool/*|/var/cache/*|/usr/sbin|/bin|/sbin|/usr/games|/var/empty|/proc/*) continue ;;
    esac
    # Look ONLY for interactive-use artifacts, not arbitrary data files
    _interactive=""
    for _art in .bash_history .zsh_history .ssh .bashrc .profile .bash_profile .mysql_history .python_history .wget-hsts .viminfo; do
        [ -e "${_home}/${_art}" ] && _interactive="${_interactive}${_art} "
    done
    if [ -n "$_interactive" ]; then
        add_finding "$(_id)" "$CAT" "system_account_home_files" \
            "No-login system account '${_uname}' (uid=${_uid}) has interactive-use artifacts in ${_home}: ${_interactive}" \
            "true" "medium" \
            "$(printf '{"username":"%s","uid":%s,"home":"%s","artifacts":"%s"}' \
                "$_uname" "$_uid" "$(json_escape "$_home")" "$(json_escape "$_interactive")")" \
            "T1078,T1136"
    fi
done < /etc/passwd 2>/dev/null || true

# -- SECTION 8: RECENTLY CREATED ACCOUNTS -------------------------------------
log_info "Checking for recently created accounts..."
if [ -r /etc/passwd ] && cmd_available find; then
    # Check passwd modification time as proxy for account creation
    _passwd_mtime=$(find /etc/passwd -maxdepth 0 -newer /etc/group 2>/dev/null)
    if [ -n "$_passwd_mtime" ]; then
        # passwd newer than group happens on any useradd/passwd change or package
        # that adds a user -- a weak proxy. Record for review, not as an alert.
        add_finding "$(_id)" "$CAT" "recent_account_creation" \
            "/etc/passwd modified more recently than /etc/group -- review recent account changes (correlate with logs)" \
            "false" "low" \
            "$(printf '{"passwd_stat":"%s"}' "$(json_escape "$(ls -la /etc/passwd 2>/dev/null)")")" \
            "T1136" "file:/etc/passwd"
    fi
fi

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
