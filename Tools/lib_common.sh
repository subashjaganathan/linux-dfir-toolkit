#!/usr/bin/env bash
# =============================================================================
# lib_common.sh - Foundation library for Linux DFIR Toolkit v1.0
#
# Provides: distro detection, privilege check, logging, chain-of-custody,
#           JSON emission, SHA256 hashing, collector state management,
#           argument/env resolution, output directory management
#
# Standards: NIST SP 800-61, NIST SP 800-86, RFC 3227, ISO 27035
# License:   MIT
# Usage:     Source this file at the top of every collector script
# =============================================================================

# Guard against double-sourcing
[ "${LIB_COMMON_LOADED:-0}" = "1" ] && return 0
LIB_COMMON_LOADED=1

# =============================================================================
# LOCALE NORMALIZATION
# Force the C locale so that date output, sort collation, awk decimal point,
# and grep character classes behave IDENTICALLY regardless of the target host's
# language/region settings. On a non-English server, parsing of `last`, month
# names, and floating-point entropy math can otherwise differ and break
# detections. C locale makes all parsing deterministic and reproducible.
# =============================================================================
export LC_ALL=C
export LANG=C
# Services, schedulers and remote-response agents often start programs without HOME.
export HOME="${HOME:-/root}"

TOOLKIT_VERSION="1.0"
TOOLKIT_NAME="Linux DFIR Toolkit"

# =============================================================================
# TERMINAL COLOUR (ASCII only; degrade gracefully when not a tty)
# =============================================================================
if [ -t 2 ] && command -v tput >/dev/null 2>&1; then
    _C_RED=$(tput setaf 1 2>/dev/null || printf '')
    _C_YEL=$(tput setaf 3 2>/dev/null || printf '')
    _C_GRN=$(tput setaf 2 2>/dev/null || printf '')
    _C_CYN=$(tput setaf 6 2>/dev/null || printf '')
    _C_MAG=$(tput setaf 5 2>/dev/null || printf '')
    _C_RST=$(tput sgr0   2>/dev/null || printf '')
else
    _C_RED='' _C_YEL='' _C_GRN='' _C_CYN='' _C_MAG='' _C_RST=''
fi

# =============================================================================
# LOGGING  (always to stderr -- never contaminates evidence files)
# =============================================================================
_ts_log() { date -u '+%H:%M:%S' 2>/dev/null || date '+%H:%M:%S'; }

log_info()  { printf '%s%s [INFO ] %s%s\n'  "$_C_GRN" "$(_ts_log)" "$*" "$_C_RST" >&2; }
log_warn()  { printf '%s%s [WARN ] %s%s\n'  "$_C_YEL" "$(_ts_log)" "$*" "$_C_RST" >&2; }
log_error() { printf '%s%s [ERROR] %s%s\n'  "$_C_RED" "$(_ts_log)" "$*" "$_C_RST" >&2; }
log_skip()  { printf '%s%s [SKIP ] %s%s\n'  "$_C_CYN" "$(_ts_log)" "$*" "$_C_RST" >&2; }
log_susp()  { printf '%s%s [SUSP ] %s%s\n'  "$_C_MAG" "$(_ts_log)" "$*" "$_C_RST" >&2; }
log_debug() {
    [ "${DFIR_DEBUG:-0}" = "1" ] && printf '%s [DEBUG] %s\n' "$(_ts_log)" "$*" >&2 || true
}

# =============================================================================
# DISTRO DETECTION
# Sets globals: DISTRO_NAME DISTRO_VERSION DISTRO_ID DISTRO_PRETTY
#               PKG_MGR INIT_SYSTEM IS_SYSTEMD LOG_DIR AUTH_LOG SYSLOG_FILE
# =============================================================================
detect_distro() {
    DISTRO_NAME="Unknown"
    DISTRO_VERSION="Unknown"
    DISTRO_ID="unknown"
    DISTRO_PRETTY="Unknown Linux"
    PKG_MGR="unknown"
    INIT_SYSTEM="unknown"
    IS_SYSTEMD=0
    LOG_DIR="/var/log"
    AUTH_LOG=""
    SYSLOG_FILE=""

    # /etc/os-release is the modern standard (systemd project)
    # Read as text, never run: on an examined computer or image the file belongs to the attacker.
    local _osr="${DFIR_ROOT:-}/etc/os-release" _k _v
    if [ -f "$_osr" ] && in_image "$_osr"; then
        while IFS='=' read -r _k _v; do
            _v=$(printf '%s' "$_v" | tr -d "\"'\r" | cut -c1-200); [ -n "$_v" ] || continue
            case "$_k" in NAME) DISTRO_NAME="$_v" ;; VERSION_ID) DISTRO_VERSION="$_v" ;; ID) DISTRO_ID="$_v" ;; PRETTY_NAME) DISTRO_PRETTY="$_v" ;; esac
        done < "$_osr"
    fi

    # Legacy fallbacks
    if [ "$DISTRO_ID" = "unknown" ] && [ -z "${DFIR_ROOT:-}" ]; then
        if   [ -f /etc/redhat-release ]; then
            DISTRO_NAME=$(cat /etc/redhat-release 2>/dev/null)
            DISTRO_ID="rhel"
        elif [ -f /etc/debian_version  ]; then
            DISTRO_NAME="Debian"
            DISTRO_VERSION=$(cat /etc/debian_version 2>/dev/null)
            DISTRO_ID="debian"
        elif [ -f /etc/alpine-release  ]; then
            DISTRO_NAME="Alpine Linux"
            DISTRO_VERSION=$(cat /etc/alpine-release 2>/dev/null)
            DISTRO_ID="alpine"
        fi
    fi

    # Package manager (derive from distro ID, fall back to binary detection)
    case "$DISTRO_ID" in
        ubuntu|debian|linuxmint|pop|kali|parrot)  PKG_MGR="dpkg"   ;;
        rhel|centos|rocky|almalinux|fedora|amzn)  PKG_MGR="rpm"    ;;
        alpine)                                    PKG_MGR="apk"    ;;
        arch|manjaro|endeavour)                    PKG_MGR="pacman" ;;
        opensuse*|sles)                            PKG_MGR="rpm"    ;;
        *)
            if   command -v dpkg   >/dev/null 2>&1; then PKG_MGR="dpkg"
            elif command -v rpm    >/dev/null 2>&1; then PKG_MGR="rpm"
            elif command -v apk    >/dev/null 2>&1; then PKG_MGR="apk"
            elif command -v pacman >/dev/null 2>&1; then PKG_MGR="pacman"
            fi
            ;;
    esac

    # Init system
    if command -v systemctl >/dev/null 2>&1 && systemctl --version >/dev/null 2>&1; then
        INIT_SYSTEM="systemd"
        IS_SYSTEMD=1
    elif command -v rc-status >/dev/null 2>&1; then
        INIT_SYSTEM="openrc"
    elif [ -d /etc/rc.d ] || [ -f /etc/inittab ]; then
        INIT_SYSTEM="sysvinit"
    elif [ -f /etc/init ]; then
        INIT_SYSTEM="upstart"
    fi

    # Auth log (distro-specific path)
    for _candidate in /var/log/auth.log /var/log/secure /var/log/authlog; do
        [ -f "$_candidate" ] && AUTH_LOG="$_candidate" && break
    done

    # Syslog
    for _candidate in /var/log/syslog /var/log/messages /var/log/system.log; do
        [ -f "$_candidate" ] && SYSLOG_FILE="$_candidate" && break
    done

    log_debug "Distro: $DISTRO_NAME $DISTRO_VERSION (id=$DISTRO_ID, pkg=$PKG_MGR, init=$INIT_SYSTEM)"
}

# =============================================================================
# PRIVILEGE CHECK
# Sets globals: IS_ROOT CURRENT_USER CURRENT_UID PRIVILEGE_LABEL
# =============================================================================
check_privilege() {
    CURRENT_UID=$(id -u 2>/dev/null || echo "unknown")
    CURRENT_USER=$(id -un 2>/dev/null || echo "unknown")

    if [ "${CURRENT_UID}" = "0" ]; then
        IS_ROOT=1
        PRIVILEGE_LABEL="root"
        log_info "Running as root -- full collection enabled"
    else
        IS_ROOT=0
        PRIVILEGE_LABEL="non-root (${CURRENT_USER})"
        log_warn "Running as non-root '${CURRENT_USER}' -- some collection areas will be limited"
        log_warn "Re-run as root for complete evidence collection"
    fi
}

# =============================================================================
# COMMAND AVAILABILITY
# =============================================================================
cmd_available() { command -v "$1" >/dev/null 2>&1; }

# Small systems lack basic programs such as find, and an attacker can remove them. What is missing
# comes from a static BusyBox in the toolkit's Tools folder, if there is one. The programs of this
# computer stay first in line. Sets _BASIC_FROM (names taken from BusyBox), _BASIC_NONE (still
# missing) and _BASIC_TMP (a folder in memory, to be removed at the end).
supply_basics() {
    local _t _miss="" _bb="$1/busybox" _d
    _BASIC_FROM=""; _BASIC_NONE=""; _BASIC_TMP=""
    for _t in find xargs awk sed grep tar gzip stat sort uniq od tr cut head tail dd timeout sha256sum readlink dirname basename; do cmd_available "$_t" || _miss="$_miss $_t"; done
    cmd_available ss || cmd_available netstat || _miss="$_miss netstat"
    [ -n "$_miss" ] || return 0
    if [ -f "$_bb" ] && [ ! -L "$_bb" ]; then
        for _d in /dev/shm /run "${TMPDIR:-/tmp}"; do
            _BASIC_TMP=$(mktemp -d "$_d/dfir_basic.XXXXXX" 2>/dev/null) || continue
            cp "$_bb" "$_BASIC_TMP/busybox" 2>/dev/null && chmod 700 "$_BASIC_TMP/busybox" && "$_BASIC_TMP/busybox" true 2>/dev/null && break
            rm -rf "$_BASIC_TMP"; _BASIC_TMP=""
        done
    fi
    for _t in $_miss; do
        if [ -n "$_BASIC_TMP" ] && "$_BASIC_TMP/busybox" ln -s busybox "$_BASIC_TMP/$_t" 2>/dev/null; then _BASIC_FROM="$_BASIC_FROM $_t"
        elif [ "$_t" != netstat ]; then _BASIC_NONE="$_BASIC_NONE $_t"; fi
    done
    [ -z "$_BASIC_TMP" ] || { PATH="$PATH:$_BASIC_TMP"; export PATH; }
}

require_cmd() {
    if ! cmd_available "$1"; then
        log_skip "Command '$1' not available -- skipping dependent collection"
        return 1
    fi
    return 0
}

# =============================================================================
# MOUNTED-IMAGE / DEAD-DISK ROOT PREFIX
# When DFIR_ROOT is set (via collect.sh --root /mnt/image), collectors that opt
# in resolve target paths under that prefix instead of the live "/". This lets
# the filesystem-oriented collectors run against a mounted disk image for
# dead-disk triage. Live collection (default) uses an empty prefix.
#   rp /etc/passwd   ->   /etc/passwd            (live)
#                    ->   /mnt/image/etc/passwd  (DFIR_ROOT=/mnt/image)
# =============================================================================
# The name of the examined computer. For a disk image that is the one in the image, not this computer.
target_host() {
    local _h
    if [ -z "${DFIR_ROOT:-}" ]; then hostname 2>/dev/null || echo unknown; return; fi
    _h=$(in_image "${DFIR_ROOT}/etc/hostname" && head -n 1 "${DFIR_ROOT}/etc/hostname" 2>/dev/null | tr -cd 'A-Za-z0-9._-' | cut -c1-200)
    echo "${_h:-unknown (disk image)}"
}
# A link inside a disk image can point to a file of this computer. Such a file is not evidence.
in_image() {
    [ -n "${DFIR_ROOT:-}" ] || return 0
    case "$(readlink -f "$1" 2>/dev/null)" in "${DFIR_ROOT%/}"/*) return 0 ;; esac
    return 1
}
rp() {
    local _r="${DFIR_ROOT:-}"
    if [ -z "$_r" ]; then
        printf '%s' "$1"
    else
        # strip any trailing slash on the root, ensure single join
        printf '%s' "${_r%/}$1"
    fi
}

# =============================================================================
# TIMESTAMPS
# =============================================================================
iso_timestamp() {
    date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date '+%Y-%m-%dT%H:%M:%SZ'
}

epoch_seconds() {
    date -u '+%s' 2>/dev/null || echo "0"
}

# =============================================================================
# CLOCK SYNCHRONIZATION STATUS (ISO/IEC 27037 time-accuracy documentation)
# Captures whether the system clock is NTP-synchronized and the offset, so that
# evidence timestamps are court-defensible. Tries chrony -> timedatectl ->
# ntpq -> ntpstat. Sets globals: CLOCK_SYNCED CLOCK_SOURCE CLOCK_OFFSET
# =============================================================================
detect_clock_sync() {
    CLOCK_SYNCED="unknown"
    CLOCK_SOURCE="none"
    CLOCK_OFFSET="unknown"

    if cmd_available chronyc; then
        local _tr
        _tr=$(chronyc tracking 2>/dev/null)
        if [ -n "$_tr" ]; then
            CLOCK_SOURCE="chrony"
            CLOCK_OFFSET=$(printf '%s' "$_tr" | awk -F: '/Last offset/ {gsub(/^[ \t]+/,"",$2); print $2; exit}')
            # Leap status "Normal" means synchronized
            printf '%s' "$_tr" | grep -qi 'Leap status.*Normal' && CLOCK_SYNCED="yes" || CLOCK_SYNCED="no"
        fi
    fi

    if [ "$CLOCK_SOURCE" = "none" ] && cmd_available timedatectl; then
        local _td
        _td=$(timedatectl show 2>/dev/null)
        if [ -n "$_td" ]; then
            CLOCK_SOURCE="timedatectl"
            printf '%s' "$_td" | grep -qi 'NTPSynchronized=yes' && CLOCK_SYNCED="yes" || CLOCK_SYNCED="no"
        else
            # Older timedatectl without show: parse status text
            _td=$(timedatectl status 2>/dev/null)
            if [ -n "$_td" ]; then
                CLOCK_SOURCE="timedatectl"
                printf '%s' "$_td" | grep -qiE '(NTP synchronized: yes|System clock synchronized: yes)' \
                    && CLOCK_SYNCED="yes" || CLOCK_SYNCED="no"
            fi
        fi
    fi

    if [ "$CLOCK_SOURCE" = "none" ] && cmd_available ntpq; then
        local _nq
        _nq=$(ntpq -pn 2>/dev/null)
        if [ -n "$_nq" ]; then
            CLOCK_SOURCE="ntpd"
            # A peer prefixed with '*' is the selected sync source
            printf '%s' "$_nq" | grep -q '^\*' && CLOCK_SYNCED="yes" || CLOCK_SYNCED="no"
            CLOCK_OFFSET=$(printf '%s' "$_nq" | awk '/^\*/ {print $9" ms"; exit}')
        fi
    fi

    if [ "$CLOCK_SOURCE" = "none" ] && cmd_available ntpstat; then
        CLOCK_SOURCE="ntpstat"
        ntpstat >/dev/null 2>&1 && CLOCK_SYNCED="yes" || CLOCK_SYNCED="no"
    fi

    log_debug "Clock: synced=$CLOCK_SYNCED source=$CLOCK_SOURCE offset=$CLOCK_OFFSET"
}

# =============================================================================
# SHA256 HASHING
# Tries sha256sum -> shasum -> openssl in order
# =============================================================================
sha256_file() {
    local file="$1"
    [ ! -r "$file" ] && echo "" && return
    if   cmd_available sha256sum; then sha256sum "$file" 2>/dev/null | awk '{print $1}'
    elif cmd_available shasum;    then shasum -a 256 "$file" 2>/dev/null | awk '{print $1}'
    elif cmd_available openssl;   then openssl dgst -sha256 "$file" 2>/dev/null | awk '{print $NF}'
    else echo ""
    fi
}

sha256_string() {
    local str="$1"
    if   cmd_available sha256sum; then printf '%s' "$str" | sha256sum 2>/dev/null | awk '{print $1}'
    elif cmd_available shasum;    then printf '%s' "$str" | shasum -a 256 2>/dev/null | awk '{print $1}'
    elif cmd_available openssl;   then printf '%s' "$str" | openssl dgst -sha256 2>/dev/null | awk '{print $NF}'
    else echo ""
    fi
}

# =============================================================================
# PORTABLE FILE METADATA HELPERS
# GNU stat uses -c; BSD uses -f; BusyBox stat may lack both reliably.
# Each helper degrades to a universally-available method.
# =============================================================================

# stat_size <file> -> size in bytes (GNU -> BSD -> wc -c)
stat_size() {
    local f="$1"
    [ -e "$f" ] || { echo "0"; return; }
    stat -c%s "$f" 2>/dev/null \
        || stat -f%z "$f" 2>/dev/null \
        || wc -c < "$f" 2>/dev/null \
        || echo "0"
}

# stat_perms <file> -> octal permission string (GNU -> BSD -> ls parse)
stat_perms() {
    local f="$1"
    [ -e "$f" ] || { echo ""; return; }
    local p
    p=$(stat -c '%a' "$f" 2>/dev/null) && [ -n "$p" ] && { echo "$p"; return; }
    p=$(stat -f '%Lp' "$f" 2>/dev/null) && [ -n "$p" ] && { echo "$p"; return; }
    # ls -ld fallback: convert rwx triplets to octal via awk (no GNU extensions)
    ls -ld "$f" 2>/dev/null | awk '{
        s=$1; o=0
        # owner
        v=0; if(substr(s,2,1)=="r")v+=4; if(substr(s,3,1)=="w")v+=2; if(substr(s,4,1)=="x"||substr(s,4,1)=="s")v+=1; o=o v
        v=0; if(substr(s,5,1)=="r")v+=4; if(substr(s,6,1)=="w")v+=2; if(substr(s,7,1)=="x"||substr(s,7,1)=="s")v+=1; o=o v
        v=0; if(substr(s,8,1)=="r")v+=4; if(substr(s,9,1)=="w")v+=2; if(substr(s,10,1)=="x"||substr(s,10,1)=="t")v+=1; o=o v
        print o
    }'
}

# stat_owner <file> -> user:group (GNU -> BSD -> ls parse)
stat_owner() {
    local f="$1"
    [ -e "$f" ] || { echo ""; return; }
    stat -c '%U:%G' "$f" 2>/dev/null \
        || stat -f '%Su:%Sg' "$f" 2>/dev/null \
        || ls -ld "$f" 2>/dev/null | awk '{print $3":"$4}' \
        || echo ""
}

# is_elf_file <file> -> returns 0 if file begins with ELF magic (7f 45 4c 46)
# Uses od (universally present) rather than grep on binary data.
is_elf_file() {
    local f="$1"
    [ -r "$f" ] || return 1
    local magic
    magic=$(od -An -N4 -tx1 "$f" 2>/dev/null | tr -d ' \n')
    [ "$magic" = "7f454c46" ]
}

# python_cmd -> echoes the available Python 3 interpreter (python3 or python),
# or empty string if none. Lets report/IOC tools run where only 'python' exists.
python_cmd() {
    if cmd_available python3; then
        echo "python3"
    elif cmd_available python && python -c 'import sys; exit(0 if sys.version_info[0]>=3 else 1)' 2>/dev/null; then
        echo "python"
    else
        echo ""
    fi
}

# ps_all -> best-effort full process listing with command lines.
# Tries procps BSD syntax, then SysV, then busybox ps, then /proc parsing.
ps_all() {
    if ps auxww >/dev/null 2>&1; then
        ps auxww 2>/dev/null
    elif ps -ef >/dev/null 2>&1; then
        ps -ef 2>/dev/null
    elif ps -o pid,user,args >/dev/null 2>&1; then
        ps -o pid,user,args 2>/dev/null
    elif ps w >/dev/null 2>&1; then
        ps w 2>/dev/null
    else
        # Last resort: parse /proc directly (works without any ps at all)
        local _p _comm _cmd
        printf '%s\n' "PID COMMAND"
        for _p in /proc/[0-9]*; do
            [ -r "${_p}/cmdline" ] || continue
            _cmd=$(tr '\0' ' ' < "${_p}/cmdline" 2>/dev/null)
            [ -z "$_cmd" ] && _cmd=$(cat "${_p}/comm" 2>/dev/null)
            printf '%s %s\n' "$(basename "$_p")" "$_cmd"
        done
    fi
}

# =============================================================================
# JSON STRING ESCAPING
# Priority: python3 (reliable) -> perl -> awk fallback
# Escapes a raw string for safe embedding as a JSON string VALUE (no outer quotes)
# =============================================================================
_is_plain_ascii() {
    local LC_ALL=C
    case "$1" in
        *[!$'\t\n\r'\ -~]*) return 1 ;;
    esac
    return 0
}

_has_control_char() {
    local LC_ALL=C
    case "$1" in
        *[$'\001'-$'\037']*) return 0 ;;
    esac
    return 1
}

json_escape() {
    local input="$1"
    local _py
    # Fast path: plain printable ASCII needs no interpreter. This covers nearly
    # every value and avoids forking python several times per finding.
    if [ "${#input}" -le 65536 ] && _is_plain_ascii "$input"; then
        input=${input//\\/\\\\}
        input=${input//\"/\\\"}
        input=${input//$'\n'/\\n}
        input=${input//$'\t'/\\t}
        input=${input//$'\r'/\\r}
        printf '%s' "$input"
        return
    fi
    _py=$(python_cmd)
    if [ -n "$_py" ]; then
        printf '%s' "$input" | "$_py" -I -c '
import sys, json
data = sys.stdin.read()
# json.dumps gives us properly escaped JSON; strip the surrounding double-quotes
print(json.dumps(data)[1:-1], end="")
' 2>/dev/null && return
    fi
    if cmd_available perl; then
        # NOTE: \b in a perl REGEX is a word boundary, not a backspace char.
        # To escape an actual backspace (0x08) we must match \x08 explicitly.
        printf '%s' "$input" | perl -pe '
s/\\/\\\\/g;
s/"/\\"/g;
s/\t/\\t/g;
s/\r/\\r/g;
s/\x0c/\\f/g;
s/\x08/\\b/g;
s/([\x00-\x07\x0b\x0e-\x1f\x7f])/sprintf("\\u%04x", ord($1))/ge;
# Inline newlines become \n literals; keep final newline to end perl record
if (!eof) { chomp; $_ .= "\\n" }
' 2>/dev/null && return
    fi
    # Pure awk fallback (POSIX - handles common cases)
    # Control characters other than tab/newline/CR are illegal in JSON strings.
    printf '%s' "$input" | tr -d '\000-\010\013\014\016-\037' | awk '
    BEGIN { first=1 }
    {
        if (!first) printf "\\n"
        first = 0
        line = $0
        out = ""
        for (i = 1; i <= length(line); i++) {
            c = substr(line, i, 1)
            if      (c == "\\") out = out "\\\\"
            else if (c == "\"") out = out "\\\""
            else if (c == "\t") out = out "\\t"
            else if (c == "\r") out = out "\\r"
            else                out = out c
        }
        printf "%s", out
    }
    '
}

# Build a simple {"key":"value",...} JSON object from alternating key/value args
# Usage: json_obj key1 val1 key2 val2 ...
json_obj() {
    local out="{" first=1
    while [ $# -ge 2 ]; do
        local k="$1" v="$2"; shift 2
        [ "$first" = "1" ] && first=0 || out="${out},"
        out="${out}\"$(json_escape "$k")\":\"$(json_escape "$v")\""
    done
    out="${out}}"
    printf '%s' "$out"
}

# Build a JSON array of strings from a newline-delimited input string
# Usage: lines_to_json_array "$multiline_string"
lines_to_json_array() {
    local _line _first=1
    printf '['
    while IFS= read -r _line || [ -n "$_line" ]; do
        [ "$_first" -eq 1 ] || printf ','
        _first=0
        printf '"%s"' "$(json_escape "$_line")"
    done <<LINES_EOF
$1
LINES_EOF
    printf ']'
}

# Validate a JSON file with whatever parser the host has.
# Returns: 0 = valid, 1 = INVALID, 2 = no parser available (not checked)
json_file_valid() {
    local _py; _py=$(python_cmd)
    if [ -n "$_py" ]; then
        "$_py" -I -c '
import io, json, sys
json.load(io.open(sys.argv[1], encoding="utf-8"))
' "$1" >/dev/null 2>&1 && return 0
        return 1
    fi
    if cmd_available jq; then
        jq -e . "$1" >/dev/null 2>&1 && return 0
        return 1
    fi
    if cmd_available perl && perl -MJSON::PP -e 1 >/dev/null 2>&1; then
        perl -MJSON::PP -e 'local $/; open(F, "<", $ARGV[0]) or exit 1; decode_json(<F>)' "$1" >/dev/null 2>&1 && return 0
        return 1
    fi
    return 2
}

# =============================================================================
# COLLECTOR STATE MANAGEMENT
# Each collector: init_collector -> add_finding (N times) -> emit_json
# State lives in _-prefixed globals (private by convention)
# =============================================================================
init_collector() {
    _COLLECTOR_NAME="${1:-unknown}"
    _COLLECTOR_START=$(iso_timestamp)
    _COLLECTOR_EPOCH=$(epoch_seconds)
    _FINDINGS_BUF=""
    _FINDINGS_TOTAL=0
    _FINDINGS_SUSPICIOUS=0
    _FINDINGS_CRITICAL=0
    _FINDINGS_HIGH=0
    _FINDINGS_MEDIUM=0
    _FINDINGS_LOW=0
    _FINDINGS_INFO=0
    _SUSP_CRITICAL=0
    _SUSP_HIGH=0
    _SUSP_MEDIUM=0
    _SUSP_LOW=0
    log_info "Collector '${_COLLECTOR_NAME}' started at ${_COLLECTOR_START}"
}

# add_finding <id> <category> <subcategory> <description> <is_suspicious> <severity> <data_json> [mitre_csv]
#   id            - unique within collector, e.g. SYSINFO-001
#   category      - collector name, e.g. system_info
#   subcategory   - area, e.g. kernel
#   description   - human-readable one-liner
#   is_suspicious - "true" or "false"
#   severity      - critical|high|medium|low|info
#   data_json     - valid JSON object literal for the data payload
#   mitre_csv     - optional comma-separated MITRE technique IDs, e.g. "T1082,T1614"
# When did it happen? Collection time says nothing about that, so a finding can carry
# its own time. Usage: _event_time SPEC   -> sets _EVT_ISO and _EVT_KIND (empty: not known)
#   pid:123        when that process started
#   file:/path     when that file last changed (ctime: harder to fake than the shown time)
#   log:LINE       the time at the start of a log line (syslog, ISO 8601 or audit)
#   at:SECONDS     a time that is already known
_event_time() {
    _EVT_ISO=""; _EVT_KIND=""
    local _e="" _v="${1#*:}" _s _hz _boot
    case "${1:-}" in
        pid:*)
            _EVT_KIND="process started"
            # field 22 counts from boot; the name in brackets can hold spaces
            _s=$(sed 's/^.*) //' "/proc/${_v}/stat" 2>/dev/null | awk '{print $20}')
            _boot=$(awk '/^btime/{print $2}' /proc/stat 2>/dev/null)
            _hz=$(getconf CLK_TCK 2>/dev/null || echo 100)
            [ -n "$_s" ] && [ -n "$_boot" ] && _e=$((_boot + _s / _hz)) ;;
        file:*) _EVT_KIND="file last changed"; _e=$(stat -c %Z "$_v" 2>/dev/null) ;;
        log:*)  _EVT_KIND="event"; _e=$(log_epoch "$_v") ;;
        at:*)   _EVT_KIND="event"; _e="$_v" ;;
    esac
    case "$_e" in ''|*[!0-9]*) _EVT_KIND=""; return 0 ;; esac
    _EVT_ISO=$(date -u -d "@${_e}" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null) || { _EVT_ISO=""; _EVT_KIND=""; }
}

# log_epoch LINE -> seconds since 1970, or nothing. Syslog lines have no year: the
# newest year that does not lie in the future is used.
log_epoch() {
    local _t _y _e _tz=""
    [ -n "${DFIR_ROOT:-}" ] && [ -r "$(rp /etc/timezone)" ] && _tz=$(head -1 "$(rp /etc/timezone)")
    case "$1" in
        *'msg=audit('*) printf '%s' "$1" | sed -n 's/.*msg=audit(\([0-9]*\).*/\1/p' | head -1; return 0 ;;
    esac
    _t=$(printf '%s' "$1" | head -1 | grep -oE '^[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}([.,][0-9]+)?([+-][0-9]{2}:?[0-9]{2}|Z)?' | tr ',' '.')
    if [ -n "$_t" ]; then ( [ -n "$_tz" ] && export TZ="$_tz"; date -d "$_t" +%s 2>/dev/null ); return 0; fi
    _t=$(printf '%s' "$1" | head -1 | grep -oE '^(<[0-9]+>)?[A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}' | sed 's/^<[0-9]*>//')
    [ -n "$_t" ] || return 0
    _y=$(date +%Y)
    # shellcheck disable=SC2086
    set -- $_t
    _e=$( [ -n "$_tz" ] && export TZ="$_tz"; date -d "$1 $2 $_y $3" +%s 2>/dev/null )
    if [ -n "$_e" ] && [ "$_e" -gt $(($(epoch_seconds) + 86400)) ]; then
        _e=$( [ -n "$_tz" ] && export TZ="$_tz"; date -d "$1 $2 $((_y - 1)) $3" +%s 2>/dev/null )
    fi
    printf '%s' "$_e"
}

# add_finding ID CATEGORY SUBCATEGORY DESCRIPTION SUSPICIOUS SEVERITY DATA_JSON MITRE [WHEN]
# WHEN: see _event_time.
add_finding() {
    local id="$1"
    local category="$2"
    local subcategory="$3"
    local description="$4"
    local is_suspicious="${5:-false}"
    local severity="${6:-info}"
    local _dj_default='{}'; local data_json="${7:-$_dj_default}"
    local mitre_csv="${8:-}"
    local ts; ts=$(iso_timestamp)
    local when=""
    if [ -n "${9:-}" ]; then
        _event_time "$9"
        [ -n "$_EVT_ISO" ] && when="\"event_time\":\"${_EVT_ISO}\",\"event_time_kind\":\"${_EVT_KIND}\","
    fi

    # A raw control character here means a collector interpolated unescaped
    # command output. One bad value would make the WHOLE evidence file
    # unparseable, so keep the text (escaped) and mark the finding instead.
    if _has_control_char "$data_json"; then
        log_warn "Finding $id: malformed data block preserved as raw text"
        data_json="{\"raw\":\"$(json_escape "$data_json")\",\"malformed_source\":true}"
    fi

    # Build MITRE array: "T1082","T1614"
    local mitre_arr=""
    if [ -n "$mitre_csv" ]; then
        mitre_arr=$(printf '%s' "$mitre_csv" | awk -F',' '
        {
            for (i = 1; i <= NF; i++) {
                gsub(/^[ \t]+|[ \t]+$/, "", $i)
                if (length($i) > 0) {
                    if (i > 1) printf ","
                    printf "\"" $i "\""
                }
            }
        }')
    fi

    local finding
    finding=$(printf \
        '{"id":"%s","category":"%s","subcategory":"%s","timestamp":"%s",%s"is_suspicious":%s,"severity":"%s","description":"%s","data":%s,"mitre_techniques":[%s]}' \
        "$(json_escape "$id")" \
        "$(json_escape "$category")" \
        "$(json_escape "$subcategory")" \
        "$ts" \
        "$when" \
        "$is_suspicious" \
        "$(json_escape "$severity")" \
        "$(json_escape "$description")" \
        "$data_json" \
        "$mitre_arr")

    if [ -z "$_FINDINGS_BUF" ]; then
        _FINDINGS_BUF="$finding"
    else
        _FINDINGS_BUF="${_FINDINGS_BUF},${finding}"
    fi

    _FINDINGS_TOTAL=$((_FINDINGS_TOTAL + 1))
    [ "$is_suspicious" = "true" ] && _FINDINGS_SUSPICIOUS=$((_FINDINGS_SUSPICIOUS + 1))

    case "$severity" in
        critical) _FINDINGS_CRITICAL=$((_FINDINGS_CRITICAL + 1)) ;;
        high)     _FINDINGS_HIGH=$((_FINDINGS_HIGH + 1))     ;;
        medium)   _FINDINGS_MEDIUM=$((_FINDINGS_MEDIUM + 1)) ;;
        low)      _FINDINGS_LOW=$((_FINDINGS_LOW + 1))       ;;
        *)        _FINDINGS_INFO=$((_FINDINGS_INFO + 1))     ;;
    esac

    # Separate severity tally counting ONLY suspicious findings -- this drives
    # the risk score, so purely informational captures (credential files that
    # exist, logs collected, inventories) never inflate it regardless of the
    # display severity used for sorting.
    if [ "$is_suspicious" = "true" ]; then
        case "$severity" in
            critical) _SUSP_CRITICAL=$((_SUSP_CRITICAL + 1)) ;;
            high)     _SUSP_HIGH=$((_SUSP_HIGH + 1))     ;;
            medium)   _SUSP_MEDIUM=$((_SUSP_MEDIUM + 1)) ;;
            low)      _SUSP_LOW=$((_SUSP_LOW + 1))       ;;
        esac
        log_susp "[$severity] $id: $description"
    else
        log_debug "[$severity] $id: $description"
    fi
}

# =============================================================================
# RISK SCORE  (0-100)
# Weighted: critical=40pts, high=20pts, medium=10pts, low=5pts
# =============================================================================
calc_risk_score() {
    local score
    # Only SUSPICIOUS findings contribute to the risk score.
    score=$(( (_SUSP_CRITICAL * 40) + (_SUSP_HIGH * 20) + (_SUSP_MEDIUM * 10) + (_SUSP_LOW * 5) ))
    [ "$score" -gt 100 ] && score=100
    echo "$score"
}

# =============================================================================
# CHAIN OF CUSTODY BLOCK
# Embedded in every output JSON file
# =============================================================================
_build_coc_block() {
    local findings_hash="${1:-}"
    local collected_at; collected_at=$(iso_timestamp)
    # Capture clock-sync status once per collector run (ISO/IEC 27037 time accuracy)
    if [ -z "${CLOCK_SYNCED:-}" ]; then detect_clock_sync; fi
    printf \
        '{"case_number":"%s","hostname":"%s","collected_at":"%s","time_zone":"UTC","clock_synchronized":"%s","clock_sync_source":"%s","clock_offset":"%s","tool_version":"%s","tool_name":"%s","investigator":"%s","privilege_level":"%s","distro":"%s","distro_version":"%s","distro_id":"%s","pkg_manager":"%s","init_system":"%s","collector":"%s","collector_start":"%s","findings_hash":"sha256:%s","collection_type":"%s","collection_impact":"%s","note":"Read-only collection. Do not modify this file."}' \
        "$(json_escape "${DFIR_CASE:-CASE-UNKNOWN}")" \
        "$(json_escape "$(target_host)")" \
        "$collected_at" \
        "$(json_escape "${CLOCK_SYNCED:-unknown}")" \
        "$(json_escape "${CLOCK_SOURCE:-none}")" \
        "$(json_escape "${CLOCK_OFFSET:-unknown}")" \
        "$TOOLKIT_VERSION" \
        "$TOOLKIT_NAME" \
        "$(json_escape "${DFIR_INV:-unknown}")" \
        "$(json_escape "${PRIVILEGE_LABEL:-unknown}")" \
        "$(json_escape "${DISTRO_NAME:-Unknown}")" \
        "$(json_escape "${DISTRO_VERSION:-}")" \
        "$(json_escape "${DISTRO_ID:-unknown}")" \
        "$(json_escape "${PKG_MGR:-unknown}")" \
        "$(json_escape "${INIT_SYSTEM:-unknown}")" \
        "$(json_escape "${_COLLECTOR_NAME:-unknown}")" \
        "$(json_escape "${_COLLECTOR_START:-}")" \
        "$(json_escape "$findings_hash")" \
        "$([ -n "${DFIR_ROOT:-}" ] && echo disk_image || echo live_response)" \
        "$([ -n "${DFIR_ROOT:-}" ] && echo "Read from a mounted disk image. The image was not changed by this tool." || echo "Live collection per NIST SP 800-86 sec 3: volatile state (page cache, atimes, process table) is necessarily touched. No target files modified by this tool.")"
}

# =============================================================================
# EMIT JSON
# Finalizes the collector run: hashes findings, builds CoC, writes output file.
# Prints the output file path on stdout so callers can capture it.
# =============================================================================
emit_json() {
    local out_dir="${DFIR_OUTPUT:-./Evidence}"
    local collector="${_COLLECTOR_NAME:-unknown}"

    # Build filename: collector_CASEID_TIMESTAMP.json
    local ts_file; ts_file=$(date -u '+%Y%m%dT%H%M%SZ' 2>/dev/null || date '+%Y%m%dT%H%M%SZ')
    local case_safe; case_safe=$(printf '%s' "${DFIR_CASE:-CASE-UNKNOWN}" | tr -cd '[:alnum:]_-')
    local out_file="${out_dir}/${collector}_${case_safe}_${ts_file}.json"

    local findings_hash; findings_hash=$(sha256_string "$_FINDINGS_BUF")
    local coc_block; coc_block=$(_build_coc_block "$findings_hash")
    local risk_score; risk_score=$(calc_risk_score)
    local collector_end; collector_end=$(iso_timestamp)

    local json
    json=$(printf \
        '{"collector":"%s","tool_version":"%s","collector_start":"%s","collector_end":"%s","chain_of_custody":%s,"summary":{"total_items":%d,"suspicious_count":%d,"risk_score":%d,"critical_count":%d,"high_count":%d,"medium_count":%d,"low_count":%d,"info_count":%d},"findings":[%s]}' \
        "$(json_escape "$collector")" \
        "$TOOLKIT_VERSION" \
        "$(json_escape "${_COLLECTOR_START:-}")" \
        "$(json_escape "$collector_end")" \
        "$coc_block" \
        "$_FINDINGS_TOTAL" \
        "$_FINDINGS_SUSPICIOUS" \
        "$risk_score" \
        "$_FINDINGS_CRITICAL" \
        "$_FINDINGS_HIGH" \
        "$_FINDINGS_MEDIUM" \
        "$_FINDINGS_LOW" \
        "$_FINDINGS_INFO" \
        "$_FINDINGS_BUF")

    printf '%s\n' "$json" > "$out_file" 2>/dev/null || {
        log_error "Failed to write output file: $out_file"
        return 1
    }

    # Never report success for evidence that no tool can parse.
    local _jrc=0; json_file_valid "$out_file" || _jrc=$?
    if [ "$_jrc" -eq 1 ]; then
        log_error "Collector '${collector}' wrote INVALID JSON (file kept): $out_file"
        return 1
    fi

    # Hash the final written file for external verification
    local file_hash; file_hash=$(sha256_file "$out_file")

    log_info "Collector '${collector}' complete"
    log_info "  Output : $out_file"
    log_info "  Totals : ${_FINDINGS_TOTAL} items, ${_FINDINGS_SUSPICIOUS} suspicious, risk=${risk_score}/100"
    log_info "  SHA256 : ${file_hash:-unavailable}"

    printf '%s' "$out_file"
}

# =============================================================================
# OUTPUT DIRECTORY MANAGEMENT
# =============================================================================
init_output_dir() {
    local out_dir="$1"
    if [ -z "$out_dir" ]; then
        log_error "Output directory not specified"
        return 1
    fi
    if [ ! -d "$out_dir" ]; then
        mkdir -p "$out_dir" 2>/dev/null || {
            log_error "Cannot create output directory: $out_dir"
            return 1
        }
        log_info "Created output directory: $out_dir"
    fi
    # Write test -- critical: fail early on read-only media runs
    local _wtest="${out_dir}/.dfir_write_test_$$"
    touch "$_wtest" 2>/dev/null || {
        log_error "Output directory is NOT writable: $out_dir"
        log_error "Use --output <writable-path> to specify a writable location"
        return 1
    }
    rm -f "$_wtest" 2>/dev/null || true
    log_info "Output directory confirmed writable: $out_dir"
    return 0
}

# =============================================================================
# ARGUMENT / ENV / INTERACTIVE RESOLUTION
# Priority: CLI arg > env var > interactive prompt > sensible default
# =============================================================================
# The case number becomes part of file names. A slash in it ("2026/014") once made every
# output file fail, so everything unusual becomes "_".
resolve_case_number() {
    local _raw _safe
    _raw=$(_case_number_raw "$1")
    _safe=$(printf '%s' "$_raw" | LC_ALL=C tr -c 'A-Za-z0-9._-' '_' | cut -c1-80)
    [ "$_safe" = "$_raw" ] || log_warn "Case number '${_raw}' is written as '${_safe}' in file names and evidence"
    printf '%s' "$_safe"
}

_case_number_raw() {
    # $1 = CLI arg value (may be empty)
    local arg="$1"
    local _default; _default="CASE-$(date -u '+%Y%m%d' 2>/dev/null || date '+%Y%m%d')"

    if   [ -n "$arg"              ]; then printf '%s' "$arg"
    elif [ -n "${DFIR_CASE:-}"    ]; then printf '%s' "$DFIR_CASE"
    elif [ -t 0                   ]; then
        printf 'Case number [%s]: ' "$_default" >&2
        IFS= read -r _input
        printf '%s' "${_input:-$_default}"
    else
        printf '%s' "$_default"
    fi
}

resolve_investigator() {
    local arg="$1"
    local _default; _default="${USER:-$(id -un 2>/dev/null || echo unknown)}"

    if   [ -n "$arg"              ]; then printf '%s' "$arg"
    elif [ -n "${DFIR_INV:-}"     ]; then printf '%s' "$DFIR_INV"
    elif [ -t 0                   ]; then
        printf 'Investigator name [%s]: ' "$_default" >&2
        IFS= read -r _input
        printf '%s' "${_input:-$_default}"
    else
        printf '%s' "$_default"
    fi
}

resolve_output_dir() {
    local arg="$1"
    local _default="${DFIR_SCRIPT_DIR:-$(pwd)}/Evidence"

    if   [ -n "$arg"              ]; then printf '%s' "$arg"
    elif [ -n "${DFIR_OUTPUT:-}"  ]; then printf '%s' "$DFIR_OUTPUT"
    else printf '%s' "$_default"
    fi
}
