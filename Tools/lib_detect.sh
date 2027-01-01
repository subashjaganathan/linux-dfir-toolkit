#!/usr/bin/env bash
# =============================================================================
# lib_detect.sh - Detection library for Linux DFIR Toolkit v1.0
#
# Provides: two-tier entropy analysis, package ownership check, suspicious
#           path/process/command detection, webshell patterns, rootkit
#           tripwires, brute-force velocity, AI/LLM indicators
#
# Requires: lib_common.sh sourced first (uses log_*, cmd_available, PKG_MGR)
# License:  MIT
# =============================================================================

[ "${LIB_DETECT_LOADED:-0}" = "1" ] && return 0
LIB_DETECT_LOADED=1

if [ "${LIB_COMMON_LOADED:-0}" != "1" ]; then
    echo "[ERROR] lib_detect.sh requires lib_common.sh to be sourced first" >&2
    return 1
fi

# =============================================================================
# LOAD UPDATABLE SIGNATURES (optional override file)
# Tools/signatures.conf lets analysts update IOCs without editing code.
# Sourced here; if absent, the built-in defaults below remain in effect.
# =============================================================================
_SIG_CONF="$(cd "$(dirname "${BASH_SOURCE:-$0}")" 2>/dev/null && pwd)/signatures.conf"
if [ -f "$_SIG_CONF" ] && [ -r "$_SIG_CONF" ]; then
    # shellcheck source=signatures.conf
    . "$_SIG_CONF" 2>/dev/null || true
    [ "${DFIR_DEBUG:-0}" = "1" ] && printf '[DEBUG] Loaded signatures: %s\n' "$_SIG_CONF" >&2
fi

# =============================================================================
# ENTROPY THRESHOLDS (two-tier design per design spec)
#   Binary threshold  : 7.2 bits/byte  -> packed / encrypted / compressed
#   Script threshold  : 5.5 bits/byte  -> obfuscated / base64-stuffed / AI-gen
# Values come from signatures.conf when present, else these defaults.
# =============================================================================
ENTROPY_BINARY_THRESHOLD="${SIG_ENTROPY_BINARY_THRESHOLD:-7.2}"
ENTROPY_SCRIPT_THRESHOLD="${SIG_ENTROPY_SCRIPT_THRESHOLD:-5.5}"
ENTROPY_SAMPLE_BYTES=65536       # Sample first 64 KB for performance

# File extensions treated as "scripts" for the lower threshold
SCRIPT_EXTENSIONS="sh|bash|py|pl|rb|php|js|lua|tcl|ps1|psm1|psd1|cgi|asp|aspx|jsp|jspx"

# =============================================================================
# SHANNON ENTROPY CALCULATION
# Samples first ENTROPY_SAMPLE_BYTES bytes via dd, counts byte frequencies
# with od+awk.  Returns a float (e.g. "7.4382") on stdout.
# Pure POSIX: uses dd, od, tr, grep, awk -- no python/perl needed.
# =============================================================================
calc_entropy() {
    local file="$1"
    local max_bytes="${2:-$ENTROPY_SAMPLE_BYTES}"

    if [ ! -r "$file" ]; then
        printf '0.0000'
        return
    fi

    dd if="$file" bs=1 count="$max_bytes" 2>/dev/null | \
    od -An -tu1 2>/dev/null | \
    tr ' ' '\n' | \
    grep -E '^[0-9]+$' | \
    awk '
    {
        freq[$1]++
        total++
    }
    END {
        if (total == 0) { printf "0.0000\n"; exit }
        entropy = 0.0
        for (byte in freq) {
            p = freq[byte] / total
            entropy -= p * (log(p) / log(2))
        }
        printf "%.4f\n", entropy
    }
    '
}

# =============================================================================
# FILE TYPE CLASSIFICATION (script vs binary) for entropy threshold selection
# Returns "script" or "binary" on stdout
# =============================================================================
_classify_file_type() {
    local file="$1"
    local ext="${file##*.}"

    # Extension-based check first (fast)
    if printf '%s' "$ext" | grep -qiE "^($SCRIPT_EXTENSIONS)$"; then
        echo "script"
        return
    fi

    # Fall back to `file` command if available
    if cmd_available file; then
        if file "$file" 2>/dev/null | grep -qiE '(text|script|source)'; then
            echo "script"
            return
        fi
    fi

    # Shebang check -- first 2 bytes are '#!'
    if [ -r "$file" ]; then
        if head -c 2 "$file" 2>/dev/null | grep -q '^#!'; then
            echo "script"
            return
        fi
    fi

    echo "binary"
}

# =============================================================================
# ENTROPY CLASSIFICATION (main entry point)
#
# Usage: classify_entropy <file> [file_type]
#   file_type: "binary" | "script" | "auto" (default)
#
# Sets globals:
#   ENTROPY_LAST_VALUE  - raw entropy value, e.g. "7.4382"
#   ENTROPY_LAST_LABEL  - "clean" | "script-obfuscated" | "binary-packed"
#   ENTROPY_LAST_TYPE   - "script" | "binary"
#
# Returns (echo): same as ENTROPY_LAST_LABEL
# =============================================================================
classify_entropy() {
    local file="$1"
    local file_type="${2:-auto}"

    if [ ! -r "$file" ]; then
        ENTROPY_LAST_VALUE="0.0000"
        ENTROPY_LAST_LABEL="unreadable"
        ENTROPY_LAST_TYPE="unknown"
        echo "unreadable"
        return
    fi

    [ "$file_type" = "auto" ] && file_type=$(_classify_file_type "$file")
    ENTROPY_LAST_TYPE="$file_type"

    local entropy; entropy=$(calc_entropy "$file")
    ENTROPY_LAST_VALUE="$entropy"

    # Use awk for float comparison (avoids bash portability issues with bc/dc)
    local label
    label=$(awk -v e="$entropy" -v bt="$ENTROPY_BINARY_THRESHOLD" \
                -v st="$ENTROPY_SCRIPT_THRESHOLD" -v ft="$file_type" '
    BEGIN {
        if (ft == "script") {
            print (e + 0 >= st + 0) ? "script-obfuscated" : "clean"
        } else {
            print (e + 0 >= bt + 0) ? "binary-packed" : "clean"
        }
    }')

    ENTROPY_LAST_LABEL="$label"
    echo "$label"
}

# Build the entropy data JSON fragment used in add_finding calls
# Usage: entropy_data_json <file>
entropy_data_json() {
    local file="$1"
    local label; classify_entropy "$file" >/dev/null; label=$ENTROPY_LAST_LABEL
    local pkg_owned; pkg_owned=$(check_pkg_owned "$file")
    printf '{"entropy_value":"%s","entropy_label":"%s","file_type":"%s","package_owned":"%s","threshold_used":"%s"}' \
        "$ENTROPY_LAST_VALUE" \
        "$label" \
        "$ENTROPY_LAST_TYPE" \
        "$pkg_owned" \
        "$([ "$ENTROPY_LAST_TYPE" = "script" ] && echo "$ENTROPY_SCRIPT_THRESHOLD" || echo "$ENTROPY_BINARY_THRESHOLD")"
}

# =============================================================================
# PACKAGE OWNERSHIP CHECK
# Returns: "dpkg:<package>" | "rpm:<package>" | "apk:<package>" | "unowned"
# Collectors use this to suppress false positives on compressed system binaries.
# =============================================================================
# own_preload FILE: asks the package system once about all paths in FILE (one per line), instead of once for each file.
# Needs bash 4.2 and dpkg; without them check_pkg_owned asks as before.
_bash42() { [ "${BASH_VERSINFO[0]:-0}" -gt 4 ] || { [ "${BASH_VERSINFO[0]:-0}" -eq 4 ] && [ "${BASH_VERSINFO[1]:-0}" -ge 2 ]; }; }
own_preload() {
    [ "${PKG_MGR:-}" = dpkg ] && _bash42 && cmd_available dpkg-query || return 0
    unset _OWNED; declare -gA _OWNED
    local p line own
    while IFS= read -r p; do
        case "$p" in /*) ;; *) continue ;; esac
        case "$p" in *[\*\?\[\\]*) continue ;; esac          # dpkg would read these as a pattern
        _OWNED["$p"]="-"
        case "$p" in /usr/lib*|/usr/bin/*|/usr/sbin/*) _OWNED["${p#/usr}"]="-" ;; /lib*|/bin/*|/sbin/*) _OWNED["/usr$p"]="-" ;; esac
    done < "$1"
    while IFS= read -r line; do
        case "$line" in "diversion by "*|"local diversion"*) continue ;; *": /"*) ;; *) continue ;; esac
        p="/${line#*: /}"; own="${line%%:*}"; own="${own%%,*}"
        [ "${_OWNED["$p"]:-}" = "-" ] && _OWNED["$p"]="$own"
    done < <(printf '%s\0' "${!_OWNED[@]}" | xargs -0 -n 2000 dpkg-query --search -- 2>/dev/null)
}

check_pkg_owned() {
    local file="$1"
    if [ "${PKG_MGR:-}" = dpkg ] && _bash42 && declare -p _OWNED >/dev/null 2>&1; then
        case "${_OWNED["$file"]:-}" in "") ;; -) printf 'unowned'; return ;; *) printf 'dpkg:%s' "${_OWNED["$file"]}"; return ;; esac
    fi

    case "${PKG_MGR:-unknown}" in
        dpkg)
            if cmd_available dpkg; then
                local pkg; pkg=$(dpkg -S "$file" 2>/dev/null | grep -vE '^(local )?diversion ' | head -1 | cut -d: -f1)    # a diversion is no owner
                [ -n "$pkg" ] && { printf 'dpkg:%s' "$pkg"; return; }
            fi
            ;;
        rpm)
            if cmd_available rpm; then
                local pkg; pkg=$(rpm -qf "$file" 2>/dev/null | head -1)
                if [ -n "$pkg" ] && ! printf '%s' "$pkg" | grep -qE '(not owned|is not owned)'; then
                    printf 'rpm:%s' "$pkg"; return
                fi
            fi
            ;;
        apk)
            if cmd_available apk; then
                local pkg; pkg=$(apk info --who-owns "$file" 2>/dev/null | awk '{print $NF}')
                [ -n "$pkg" ] && [ "$pkg" != "ERROR" ] && { printf 'apk:%s' "$pkg"; return; }
            fi
            ;;
    esac
    printf 'unowned'
}

# Path as it is on the examined system (evidence root taken off).
_logical() { if [ -n "${DFIR_ROOT:-}" ]; then printf '%s' "${1#"$DFIR_ROOT"}"; else printf '%s' "$1"; fi; }

# Is this file exactly what its package installed?  -> clean | changed | unowned
# "clean" is the only state that is trusted. The package list of this machine says
# nothing about a mounted image, so there every file counts as unowned.
_VERIFIED=" "; _CHANGED=""
_pkg_state() {
    local _f="$1" _own _pkg
    if [ -n "${DFIR_ROOT:-}" ]; then _STATE=unowned; return; fi
    _own=$(check_pkg_owned "$_f")
    # A link made by an install script: judge the program it points to.
    if [ "$_own" = "unowned" ] && [ -L "$_f" ]; then
        _f=$(readlink -f "$_f" 2>/dev/null); [ -n "$_f" ] && _own=$(check_pkg_owned "$_f")
    fi
    # /lib and /usr/lib are one folder on current systems; the package list knows one name.
    if [ "$_own" = "unowned" ]; then
        local _alt=""
        case "$_f" in /usr/lib*|/usr/bin/*|/usr/sbin/*) _alt="${_f#/usr}" ;; /lib*|/bin/*|/sbin/*) _alt="/usr$_f" ;; esac
        if [ -n "$_alt" ] && [ "$_alt" -ef "$_f" ]; then _own=$(check_pkg_owned "$_alt"); [ "$_own" != "unowned" ] && _f="$_alt"; fi
    fi
    if [ "$_own" = "unowned" ]; then _STATE=unowned; return; fi
    _pkg="${_own#*:}"
    case "$_VERIFIED" in
        *" $_pkg "*) ;;
        *)  _VERIFIED="${_VERIFIED}${_pkg} "
            case "$_own" in
                dpkg:*) _CHANGED="${_CHANGED}
$(dpkg -V "$_pkg" 2>/dev/null | grep -E '^..5' | sed 's/^.\{9\}[[:space:]]*\(c \)\{0,1\}[[:space:]]*//')" ;;
                rpm:*)  _CHANGED="${_CHANGED}
$(rpm -V --nodeps "$_pkg" 2>/dev/null | grep -E '^..5' | sed 's/^.\{9\}[[:space:]]*\([a-z] \)\{0,1\}[[:space:]]*//')" ;;
            esac ;;
    esac
    if printf '%s\n' "$_CHANGED" | grep -qxF "$_f"; then _STATE=changed; else _STATE=clean; fi
}

# True only for a file that is exactly what its package installed. "Owned by a package"
# is not enough: an attacker can change a packaged file.
is_pkg_clean() { local _STATE=""; _pkg_state "$(_logical "$1")"; [ "$_STATE" = "clean" ]; }

# Reads sign-in log lines in order. Output: kind|address|count|user|method|log line
#   BROKEN   at least 5 wrong passwords from an address, then a sign-in from it
#   NEWUSER  an account was made (count 1: after such a sign-in)
#   SIGNIN   every account and address that signed in, with how often
read_signins() {
    awk '
    function after(word,   i) { for (i = 1; i < NF; i++) if ($i == word) return $(i + 1); return "" }
    /Failed password/ {
        ip = after("from"); n = 1
        if (match($0, /repeated [0-9]+ times/)) n = substr($0, RSTART + 9, RLENGTH - 15) + 0
        if (ip != "") fails[ip] += n
    }
    / Accepted / {
        ip = after("from"); user = after("for"); how = after("Accepted"); if (ip == "") next
        if (fails[ip] >= 5 && !(ip in told)) { told[ip] = 1; broken = 1; print "BROKEN|" ip "|" fails[ip] "|" user "|" how "|" $0 }
        key = user "|" how; count[ip, key]++; last[ip, key] = $0; who[ip, key] = ip "|%|" key
    }
    /new user: name=/ { user = after("name"); if (match($0, /name=[^,]+/)) user = substr($0, RSTART + 5, RLENGTH - 5); print "NEWUSER||" (broken ? 1 : 0) "|" user "||" $0 }
    END { for (k in who) { split(who[k], p, "|"); print "SIGNIN|" p[1] "|" count[k] "|" p[3] "|" p[4] "|" last[k] } }'
}

# =============================================================================
# SUSPICIOUS PATH PATTERNS
# Returns 0 (suspicious) or 1 (clean)
# =============================================================================
is_suspicious_path() {
    local path="$1"
    printf '%s' "$path" | grep -qE \
        '^(/tmp/|/dev/shm/|/var/tmp/|/run/shm/|/proc/[0-9]+/fd/)|\.\./\.\.'
}

is_tmp_execution() {
    local path="$1"
    printf '%s' "$path" | grep -qE \
        '^(/tmp|/dev/shm|/var/tmp|/run/shm|/dev/\.|/proc/[0-9])'
}

# =============================================================================
# REVERSE SHELL COMMAND LINE PATTERNS
# Matches common one-liners: bash /dev/tcp, nc -e, python socket, socat exec
# =============================================================================
is_reverse_shell_cmdline() {
    local cmdline="$1"
    # Python branch broadened: real payloads use a socket variable
    # (s=socket.socket(); s.connect(...)), so match python -c ... socket ...
    # followed by connect/subprocess/pty rather than the literal socket.connect.
    printf '%s' "$cmdline" | grep -qiE \
        '(/dev/tcp/|/dev/udp/|bash[[:space:]]+-[il][^[[:space:]]]*[[:space:]]+>|mkfifo.*nc|ncat[[:space:]].*-e|nc[[:space:]]+-e[[:space:]]|python[23]?[[:space:]]+-c.*socket.*(connect|subprocess|pty)|python[23]?[[:space:]]+-c.*socket\.connect|perl[[:space:]]+-e[[:space:]].*socket|ruby[[:space:]]+-rsocket|php[[:space:]]+-r[[:space:]].*fsockopen|socat[[:space:]].*exec:|bash[[:space:]]+>&[[:space:]]*/dev/)'
}

# =============================================================================
# CRYPTO MINER INDICATORS
# Name/path contains known miner binary names or pool connection strings
# =============================================================================
is_miner_indicator() {
    local name_or_path="$1"
    # Pattern overridable via signatures.conf (SIG_MINER_NAMES). NOTE: the
    # default regex contains {16,}; a brace inside ${VAR:-default} would close
    # the expansion early, so set the fallback with an explicit assignment.
    local _pat="$SIG_MINER_NAMES"
    [ -z "$_pat" ] && _pat='(xmrig|xmr-stak|minerd|cpuminer|ccminer|cgminer|cryptonight|stratum\+tcp|kswapd0$|kdevtmpfsi|\.bin/[a-f0-9]{16,}|xmr[0-9a-f]{6})'
    printf '%s' "$name_or_path" | grep -qiE "$_pat"
}

# =============================================================================
# ROOTKIT TRIPWIRE FILE PATHS
# Known artifact paths for common Linux rootkits:
#   Azazel, Diamorphine, Reptile, Adore-ng, Necurs, Umbreon
# Overridable via signatures.conf (SIG_ROOTKIT_TRIPWIRES); default below.
# =============================================================================
_ROOTKIT_TRIPWIRES="${SIG_ROOTKIT_TRIPWIRES:-"
/usr/lib/.x
/usr/bin/.x
/dev/ttyop
/dev/pita
/usr/share/.path
/lib/security/.config
/etc/.hidden
/etc/cron.d/.sysconfig
/tmp/.ICE-unix/.0
/var/tmp/.tmp
/usr/lib/libselinux.so.0.bak
/etc/ld.so.preload
/usr/lib/libprocps.so.7.0.0.bak
/proc/.hidden
/dev/null.bak
/usr/bin/kswapd
/usr/sbin/sshd2
/etc/rc.d/init.d/.X
/tmp/.X11-unix/.X99
/dev/shm/.X
/usr/lib64/libprocps.so
"}"

check_rootkit_tripwires() {
    # Prints comma-separated list of present tripwire paths (empty if none)
    local found=""
    local path
    while IFS= read -r path; do
        [ -z "$path" ] && continue
        if [ -e "$path" ]; then
            found="${found}${path},"
        fi
    done <<EOF
$_ROOTKIT_TRIPWIRES
EOF
    printf '%s' "${found%,}"
}

is_rootkit_path() {
    local check_path="$1"
    printf '%s' "$_ROOTKIT_TRIPWIRES" | grep -qF "$check_path"
}

# =============================================================================
# PROCESS ANOMALY DETECTION
# =============================================================================
is_deleted_binary() {
    local pid="$1"
    local exe_link="/proc/${pid}/exe"
    [ ! -e "$exe_link" ] && return 1
    readlink "$exe_link" 2>/dev/null | grep -q '(deleted)' && return 0
    # Secondary check via maps
    grep -q '(deleted)' "/proc/${pid}/maps" 2>/dev/null && return 0
    return 1
}

# =============================================================================
# WEBSHELL PATTERN DETECTION
# Scans a file for common PHP/JSP/ASP webshell indicators
# Returns 0 if webshell patterns found
# =============================================================================
check_webshell_patterns() {
    local file="$1"
    [ ! -r "$file" ] && return 1

    # PHP: eval(base64_decode...), system($_GET/POST/REQUEST), preg_replace /e
    grep -qiE \
        '(eval[[:space:]]*\([[:space:]]*(base64_decode|str_rot13|gzinflate|gzuncompress|rawurldecode)[[:space:]]*\(|system[[:space:]]*\([[:space:]]*\$_(GET|POST|REQUEST|COOKIE)|passthru[[:space:]]*\([[:space:]]*\$_|shell_exec[[:space:]]*\([[:space:]]*\$_|exec[[:space:]]*\([[:space:]]*\$_|preg_replace[[:space:]]*\([^,]*\/e[ims]*[^,]*,|assert[[:space:]]*\([[:space:]]*\$_|call_user_func[[:space:]]*\([[:space:]]*\$_)' \
        "$file" 2>/dev/null && return 0

    # JSP/Java: Runtime.exec, ProcessBuilder, reflection-based exec
    grep -qiE \
        '(Runtime\.getRuntime\(\)\.exec[[:space:]]*\(|new[[:space:]]+ProcessBuilder[[:space:]]*\(|getParameter[[:space:]]*\([[:space:]]*"cmd|Class\.forName.*getMethod.*invoke)' \
        "$file" 2>/dev/null && return 0

    # ASP/ASPX: WScript.Shell, cmd.exe via CreateObject
    grep -qiE \
        '(CreateObject[[:space:]]*\([[:space:]]*"WScript\.Shell"|cmd\.exe|powershell\.exe.*-enc)' \
        "$file" 2>/dev/null && return 0

    # Generic: reverse shell indicators in any interpreted file
    grep -qiE \
        '(socket\.connect[[:space:]]*\(|subprocess\.Popen.*shell[[:space:]]*=[[:space:]]*True|os\.system[[:space:]]*\(|os\.popen[[:space:]]*\()' \
        "$file" 2>/dev/null && return 0

    return 1
}

# =============================================================================
# BRUTE-FORCE VELOCITY
# Returns count of auth failures in log file
# =============================================================================
count_auth_failures() {
    local log_file="$1"
    [ ! -r "$log_file" ] && echo "0" && return
    grep -ciE '(failed password|authentication failure|invalid user|failed publickey|pam_unix.*auth.*fail)' \
        "$log_file" 2>/dev/null || echo "0"
}

# Count unique source IPs in auth failures (high count = distributed attack)
count_unique_attack_ips() {
    local log_file="$1"
    [ ! -r "$log_file" ] && echo "0" && return
    grep -iE '(failed password|invalid user)' "$log_file" 2>/dev/null | \
    grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | \
    sort -u | wc -l | tr -d ' '
}

# =============================================================================
# AI / LLM INDICATOR DETECTION
# =============================================================================
is_llm_model_file() {
    local file="$1"
    local size=0

    case "$file" in
        *.gguf|*.ggml|*.safetensors|*.ot|*.pth)
            size=$(stat_size "$file")
            # Model files are typically >100 MB; skip small test fixtures
            awk -v s="$size" 'BEGIN { exit (s+0 > 104857600) ? 0 : 1 }' && return 0
            ;;
    esac
    return 1
}

is_llm_process() {
    local cmdline="$1"
    printf '%s' "$cmdline" | grep -qiE \
        '(ollama[[:space:]]|llama\.cpp|llama-server|llama-cpp|localai|koboldcpp|text-generation-webui|oobabooga|lmstudio|vllm[[:space:]]|triton-inference|tgi[[:space:]]|deepspeed|accelerate.*inference|stable-diffusion)'
}

# AI-assisted credential attack: >100 unique usernames tried suggests AI wordlist
is_ai_credential_attack() {
    local log_file="$1"
    [ ! -r "$log_file" ] && return 1
    local unique_users
    unique_users=$(grep -iE '(invalid user|failed password for invalid user)' "$log_file" 2>/dev/null | \
        grep -oE 'user [a-zA-Z0-9._@-]+' | sort -u | wc -l | tr -d ' ')
    awk -v u="$unique_users" 'BEGIN { exit (u+0 > 100) ? 0 : 1 }'
}

# =============================================================================
# ENVIRONMENT VARIABLE ANOMALY
# Returns 0 if suspicious
# =============================================================================
check_suspicious_env_var() {
    local name="$1"
    local value="$2"

    # Long base64-looking value in any env var
    printf '%s' "$value" | grep -qE '^[A-Za-z0-9+/]{60,}={0,2}$' && return 0
    # Suspicious var names
    printf '%s' "$name" | grep -qiE '^(C2_|CMD_|PAYLOAD|BACKDOOR|IMPLANT|STAGER)' && return 0
    # IP address embedded in value (C2 config)
    printf '%s' "$value" | grep -qE 'https?://[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}' && return 0
    # LD_PRELOAD pointing outside standard lib paths
    if [ "$name" = "LD_PRELOAD" ]; then
        printf '%s' "$value" | grep -qvE '^(/lib|/usr/lib|/usr/local/lib|/lib64|/usr/lib64)' && return 0
    fi
    return 1
}

# =============================================================================
# KERNEL PARAMETER ANOMALY
# Returns 0 if the sysctl key/value pair is suspicious
# =============================================================================
check_suspicious_sysctl() {
    local key="$1"
    local value="$2"

    case "$key" in
        # Disabled ASLR
        kernel.randomize_va_space)
            [ "$value" = "0" ] && return 0 ;;
        # SysRq enabled (useful for rootkit cleanup concealment)
        kernel.sysrq)
            [ "$value" = "1" ] && return 0 ;;
        # Kernel pointer leak -- useful for kernel exploits
        kernel.kptr_restrict)
            [ "$value" = "0" ] && return 0 ;;
        # Dmesg readable by non-root (info leak)
        kernel.dmesg_restrict)
            [ "$value" = "0" ] && return 0 ;;
        # ptrace scope 0 = any process can be attached (container escape risk)
        kernel.yama.ptrace_scope)
            [ "$value" = "0" ] && return 0 ;;
        # BPF JIT hardening disabled
        net.core.bpf_jit_harden)
            [ "$value" = "0" ] && return 0 ;;
        # IP forwarding (pivot/routing risk on endpoints)
        net.ipv4.ip_forward)
            [ "$value" = "1" ] && return 0 ;;
    esac
    return 1
}

# =============================================================================
# KNOWN SAFE SUID BINARY BASELINE
# Unrecognized SUID binaries get flagged; listed ones are skipped
# =============================================================================
_KNOWN_SUID_PATHS="
/bin/su
/bin/ping
/bin/ping6
/bin/mount
/bin/umount
/usr/bin/sudo
/usr/bin/passwd
/usr/bin/chfn
/usr/bin/chsh
/usr/bin/gpasswd
/usr/bin/newgrp
/usr/bin/pkexec
/usr/bin/at
/usr/bin/crontab
/usr/bin/ssh-agent
/usr/bin/wall
/usr/bin/write
/usr/bin/mount
/usr/bin/umount
/usr/bin/fusermount
/usr/bin/fusermount3
/usr/bin/bwrap
/usr/sbin/unix_chkpwd
/sbin/unix_chkpwd
/sbin/mount.nfs
/usr/lib/openssh/ssh-keysign
/usr/lib/dbus-1.0/dbus-daemon-launch-helper
/usr/lib/policykit-1/polkit-agent-helper-1
/usr/lib/eject/dmcrypt-get-device
/usr/libexec/polkit-agent-helper-1
"

is_known_suid() {
    printf '%s' "$_KNOWN_SUID_PATHS" | grep -qxF "$1"
}

# The memory tool AVML: first the copy in the toolkit's own Tools folder (USB drive), then the
# one installed on the machine. Sets _AVML (empty: none works), _AVML_FROM and _AVML_TMP.
# A USB drive often forbids running programs. Then the tool is started from a private folder
# in memory, so nothing is written to the disk under investigation.
find_avml() {
    local _dir="$1" _c _t
    _AVML=""; _AVML_FROM=""; _AVML_TMP=""; _AVML_NOTE=""
    for _c in "$_dir/avml-$(uname -m)" "$_dir/avml" "$_dir/avml-minimal"; do
        [ -f "$_c" ] && [ ! -L "$_c" ] || continue
        if "$_c" --version >/dev/null 2>&1; then _AVML="$_c"; _AVML_FROM="$_c"; return 0; fi
        _t=$(mktemp -d /dev/shm/dfir_avml.XXXXXX 2>/dev/null) || { _AVML_NOTE="$_c cannot be started here"; continue; }
        if cp "$_c" "$_t/avml" 2>/dev/null && chmod 700 "$_t/avml" && "$_t/avml" --version >/dev/null 2>&1; then
            _AVML="$_t/avml"; _AVML_FROM="$_c"; _AVML_TMP="$_t"; return 0
        fi
        rm -rf "$_t"
        _AVML_NOTE="$_c cannot be started here (wrong processor type, or programs are blocked)"
    done
    if cmd_available avml; then _AVML=$(command -v avml); _AVML_FROM="$_AVML"; return 0; fi
    return 1
}

# Copies the memory to file $1 with the tool find_avml found. What the tool says goes to _AVML_ERR.
# Newer versions want "avml acquire FILE", older ones "avml FILE".
run_avml() {
    if "$_AVML" --help 2>/dev/null | grep -q '^ *acquire '; then
        _AVML_ERR=$("$_AVML" acquire "$1" 2>&1 >/dev/null)
    else
        _AVML_ERR=$("$_AVML" "$1" 2>&1 >/dev/null)
    fi || return 1
    [ -s "$1" ]
}
