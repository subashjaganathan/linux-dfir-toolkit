#!/usr/bin/env bash
# =============================================================================
# 11_threat_hunt.sh - Threat Hunting Collector
# Linux DFIR Toolkit v1.1.1
#
# Collects: web root file scan, crypto miner indicators,
#           known rootkit file paths, suspicious /dev entries,
#           reverse shell artifacts, C2 beacon indicators,
#           supply chain attack indicators (package tampering)
#
# Detects:  PHP/JSP/ASP webshells (T1505.003), crypto miners (T1496),
#           rootkit file artifacts (T1014), reverse shell binaries,
#           packed binaries dropped in web roots,
#           LD_PRELOAD-based implants, /proc hiding
#
# MITRE:    T1505, T1496, T1014, T1059, T1027, T1574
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
init_collector "threat_hunt"

CAT="threat_hunt"
_seq=0
_id() { _seq=$((_seq+1)); printf 'HUNT-%03d' "$_seq"; }
_run() { eval "$*" 2>/dev/null || true; }

# -- SECTION 1: WEBSHELL DETECTION --------------------------------------------
log_info "Scanning web roots for webshells..."
_WEB_ROOTS="/var/www /srv/www /srv/http /opt/www /var/html /usr/share/nginx /var/www/html /home/*/public_html /usr/local/apache2/htdocs"
_WEB_EXTENSIONS="php phtml php3 php4 php5 php7 php8 phar jsp jspx asp aspx cfm cgi pl rb py"

for _wroot in $_WEB_ROOTS; do
    # Expand glob for home dirs
    for _wr_expanded in $( ls -d $_wroot 2>/dev/null ); do
        [ -d "$_wr_expanded" ] || continue
        log_debug "Scanning web root: $_wr_expanded"

        # Build find extension filter
        _ext_filter=""
        for _ext in $_WEB_EXTENSIONS; do
            [ -z "$_ext_filter" ] && _ext_filter="-name \"*.$_ext\"" || \
                _ext_filter="${_ext_filter} -o -name \"*.$_ext\""
        done

        # Find and scan web files
        find "$_wr_expanded" -type f \( \
            -name "*.php" -o -name "*.phtml" -o -name "*.php3" -o -name "*.php5" \
            -o -name "*.phar" -o -name "*.jsp" -o -name "*.jspx" \
            -o -name "*.asp" -o -name "*.aspx" -o -name "*.cgi" \
            -o -name "*.py"  -o -name "*.pl"  -o -name "*.rb" \
        \) 2>/dev/null | while IFS= read -r _wfile; do
            [ -r "$_wfile" ] || continue
            if check_webshell_patterns "$_wfile"; then
                _ws_hash=$(sha256_file "$_wfile")
                classify_entropy "$_wfile" "script" >/dev/null; _ws_entropy_label=$ENTROPY_LAST_LABEL
                add_finding "$(_id)" "$CAT" "webshell" \
                    "Webshell pattern detected: ${_wfile}" \
                    "true" "critical" \
                    "$(printf '{"file":"%s","sha256":"%s","entropy":"%s","entropy_label":"%s","root":"%s","stat":"%s"}' \
                        "$(json_escape "$_wfile")" "$(json_escape "$_ws_hash")" \
                        "$ENTROPY_LAST_VALUE" "$(json_escape "$_ws_entropy_label")" \
                        "$(json_escape "$_wr_expanded")" \
                        "$(json_escape "$(ls -la "$_wfile" 2>/dev/null)")")" \
                    "T1505.003" "file:${_wfile}"
            fi
        done

        # High-entropy files in web roots (obfuscated scripts)
        find "$_wr_expanded" -type f -name "*.php" -newer /etc/passwd 2>/dev/null | \
        while IFS= read -r _rphp; do
            [ -r "$_rphp" ] || continue
            classify_entropy "$_rphp" "script" >/dev/null; _rlabel=$ENTROPY_LAST_LABEL
            if [ "$_rlabel" = "script-obfuscated" ]; then
                add_finding "$(_id)" "$CAT" "obfuscated_web_file" \
                    "Recently modified high-entropy PHP file: ${_rphp} (entropy=${ENTROPY_LAST_VALUE})" \
                    "true" "high" \
                    "$(printf '{"file":"%s","entropy":"%s","modified_recently":true}' \
                        "$(json_escape "$_rphp")" "$ENTROPY_LAST_VALUE")" \
                    "T1505.003,T1027" "file:${_rphp}"
            fi
        done
    done
done

# -- SECTION 2: CRYPTO MINER DETECTION ----------------------------------------
log_info "Hunting for crypto miners..."

# Check running processes
_miner_procs=$(ps_all 2>/dev/null | grep -iE '(xmrig|xmr-stak|minerd|cpuminer|ccminer|cryptonight|kdevtmpfsi|kswapd0[[:space:]])' | grep -v grep)
if [ -n "$_miner_procs" ]; then
    add_finding "$(_id)" "$CAT" "running_miner" \
        "Crypto miner process detected in process list" "true" "critical" \
        "$(printf '{"processes":"%s"}' "$(json_escape "$_miner_procs")")" \
        "T1496"
fi

# Check for miner binaries in staging dirs and system paths
_miner_bins=$(find /tmp /var/tmp /dev/shm /usr/bin /usr/local/bin /opt /home \
    -type f \( -name "*xmrig*" -o -name "*minerd*" -o -name "*xmr*" \
    -o -name "kdevtmpfsi" -o -name "kswapd0" \) 2>/dev/null | head -20)
if [ -n "$_miner_bins" ]; then
    add_finding "$(_id)" "$CAT" "miner_binary" \
        "Crypto miner binary found on filesystem" "true" "critical" \
        "$(printf '{"files":"%s"}' "$(json_escape "$_miner_bins")")" \
        "T1496" "file:$(printf '%s' "$_miner_bins" | head -1)"
fi

# Check connections to mining pools. Port list overridable via signatures.conf
# (SIG_MINING_POOL_PORTS, space-separated) -> built into a regex alternation.
_pool_ports="${SIG_MINING_POOL_PORTS:-3333 4444 5555 7777 14444 45700}"
_pool_re=$(printf '%s' "$_pool_ports" | tr ' ' '|' | sed 's/||*/|/g; s/^|//; s/|$//')
_mining_conns=""
if cmd_available ss; then
    _mining_conns=$(ss -tnup 2>/dev/null | grep -E ":(${_pool_re})[[:space:]]" | grep -v LISTEN)
elif cmd_available netstat; then
    _mining_conns=$(netstat -tnup 2>/dev/null | grep -E ":(${_pool_re})[[:space:]]")
fi
if [ -n "$_mining_conns" ]; then
    add_finding "$(_id)" "$CAT" "mining_pool_connection" \
        "Connection to known mining pool port detected" "true" "critical" \
        "$(printf '{"connections":"%s"}' "$(json_escape "$_mining_conns")")" \
        "T1496,T1071"
fi

# High CPU processes (potential miner). --sort is procps-only; guard with a
# probe and parse the %CPU column from a BSD-style listing, else skip.
if ps aux >/dev/null 2>&1; then
    _high_cpu=$(ps aux 2>/dev/null | awk 'NR>1 && ($3+0) > 80 {print $0}' | head -5)
else
    _high_cpu=""
fi
if [ -n "$_high_cpu" ]; then
    # High CPU alone is a weak indicator (builds, DBs, app servers all peg CPU).
    # Informational unless the process name also matched a miner indicator above.
    add_finding "$(_id)" "$CAT" "high_cpu_process" \
        "Process(es) using >80% CPU (informational; correlate with miner indicators)" \
        "false" "info" \
        "$(printf '{"processes":"%s"}' "$(json_escape "$_high_cpu")")" \
        "T1496"
fi

# -- SECTION 3: ROOTKIT FILE TRIPWIRES ----------------------------------------
log_info "Checking rootkit file tripwires..."
_rk_found=$(check_rootkit_tripwires)
if [ -n "$_rk_found" ]; then
    add_finding "$(_id)" "$CAT" "rootkit_artifacts" \
        "Known rootkit artifact paths present" "true" "critical" \
        "$(printf '{"paths":"%s"}' "$(json_escape "$_rk_found")")" \
        "T1014"
fi

# Diamorphine: magic GID 63000
_diamond_check=$(find / -xdev -gid 63000 -type f 2>/dev/null | head -5)
if [ -n "$_diamond_check" ]; then
    add_finding "$(_id)" "$CAT" "diamorphine_indicator" \
        "Files with GID 63000 (Diamorphine rootkit magic GID)" "true" "critical" \
        "$(printf '{"files":"%s"}' "$(json_escape "$_diamond_check")")" \
        "T1014"
fi

# -- SECTION 4: REVERSE SHELL BINARIES ----------------------------------------
log_info "Scanning for reverse shell tools..."

# Check for common reverse shell facilitating tools in staging dirs
_revshell_tools=$(find /tmp /var/tmp /dev/shm -type f \( \
    -name "nc" -o -name "ncat" -o -name "netcat" -o -name "socat" \
    -o -name "nmap" -o -name "masscan" -o -name "chisel" \
    -o -name "frpc" -o -name "frps" -o -name "ligolo" \
\) 2>/dev/null)
if [ -n "$_revshell_tools" ]; then
    add_finding "$(_id)" "$CAT" "revshell_tools_tmp" \
        "Reverse shell / tunneling tools found in staging directories" "true" "critical" \
        "$(printf '{"files":"%s"}' "$(json_escape "$_revshell_tools")")" \
        "T1059,T1090" "file:$(printf '%s' "$_revshell_tools" | head -1)"
fi

# Check for named pipes (mkfifo - used in netcat reverse shells)
_named_pipes=$(find /tmp /var/tmp /dev/shm -type p 2>/dev/null)
if [ -n "$_named_pipes" ]; then
    add_finding "$(_id)" "$CAT" "named_pipes_tmp" \
        "Named pipes (FIFO) in staging dirs -- classic netcat reverse shell artifact" \
        "true" "high" \
        "$(printf '{"pipes":"%s"}' "$(json_escape "$_named_pipes")")" \
        "T1059" "file:$(printf '%s' "$_named_pipes" | head -1)"
fi

# -- SECTION 5: SUPPLY CHAIN / PACKAGE TAMPERING ------------------------------
log_info "Checking package integrity..."
if [ "$PKG_MGR" = "dpkg" ] && cmd_available debsums; then
    # Exclude /etc config files: admins legitimately edit conffiles, so debsums
    # flags them by design -- that is not tampering of a shipped binary.
    _failed_pkg=$(debsums -c 2>/dev/null | grep -v '^/etc/' | head -20)
    if [ -n "$_failed_pkg" ]; then
        add_finding "$(_id)" "$CAT" "package_tampering" \
            "Package integrity check failures on shipped files (debsums, excl. /etc conffiles)" "true" "high" \
            "$(printf '{"failed_files":"%s"}' "$(json_escape "$_failed_pkg")")" \
            "T1036,T1014"
    fi
elif [ "$PKG_MGR" = "rpm" ] && cmd_available rpm; then
    # '5'=checksum differs; exclude 'c' config files (rpm marks them) to avoid
    # flagging admin-edited configs as tampering.
    _failed_pkg=$(rpm -Va 2>/dev/null | grep -E '^..5' | grep -v ' c ' | head -20)
    if [ -n "$_failed_pkg" ]; then
        add_finding "$(_id)" "$CAT" "package_tampering" \
            "RPM package integrity check failures" "true" "high" \
            "$(printf '{"failed_files":"%s"}' "$(json_escape "$_failed_pkg")")" \
            "T1036,T1014"
    fi
fi

# -- SECTION 6: SUSPICIOUS CRON/SYSTEMD NETWORK CALLERS -----------------------
log_info "Hunting network-calling scheduled tasks..."
_cron_network=$(grep -r -iE '(wget|curl|nc[[:space:]]|ncat[[:space:]]|/dev/tcp)' \
    /etc/cron* /var/spool/cron* 2>/dev/null | grep -v '^#' | head -20)
if [ -n "$_cron_network" ]; then
    add_finding "$(_id)" "$CAT" "cron_network_caller" \
        "Cron jobs making network connections (review; stock crons like apt/certbot use curl/wget)" "true" "medium" \
        "$(printf '{"entries":"%s"}' "$(json_escape "$_cron_network")")" \
        "T1053,T1071"
fi

# -- SECTION 7: RECENTLY COMPILED BINARIES ------------------------------------
log_info "Checking for recently compiled binaries..."
if cmd_available find; then
    _recent_elf=$(find /tmp /var/tmp /dev/shm /home -type f -newer /etc/passwd 2>/dev/null | \
        while IFS= read -r _f; do
            [ -r "$_f" ] || continue
            # Check ELF magic via od (portable; no binary grep / bash-only quoting)
            is_elf_file "$_f" && printf '%s\n' "$_f"
        done | head -10)
    if [ -n "$_recent_elf" ]; then
        add_finding "$(_id)" "$CAT" "recent_elf_binaries" \
            "Recently created ELF binaries in user-writable locations (review; normal on dev/build/Kali hosts)" "true" "medium" \
            "$(printf '{"files":"%s"}' "$(json_escape "$_recent_elf")")" \
            "T1027,T1059" "file:$(printf '%s' "$_recent_elf" | head -1)"
    fi
fi

# -- SECTION 8: YARA SCAN (optional; if yara + rules present) -----------------
# Signature-based malware detection over high-risk directories. Uses a rules
# file from (in order): $DFIR_YARA_RULES env, Tools/yara_rules/*.yar, or skips.
log_info "Checking for YARA availability..."
if cmd_available yara; then
    _yara_rules="${DFIR_YARA_RULES:-}"
    if [ -z "$_yara_rules" ]; then
        _first_rule=$(ls "${TOOLKIT_ROOT}/Tools/yara_rules"/*.yar "${TOOLKIT_ROOT}/Tools/yara_rules"/*.yara 2>/dev/null | head -1)
        [ -n "$_first_rule" ] && _yara_rules="${TOOLKIT_ROOT}/Tools/yara_rules"
    fi
    if [ -n "$_yara_rules" ] && [ -e "$_yara_rules" ]; then
        log_info "Running YARA scan over high-risk directories..."
        _yara_target=""
        for _yd in /tmp /var/tmp /dev/shm /var/www /srv /opt /home; do
            [ -d "$_yd" ] && _yara_target="$_yara_target $_yd"
        done
        # -r recursive, -f fast, timeout guarded; compile all .yar in the dir
        _yhits=""
        if [ -d "$_yara_rules" ]; then
            for _rf in "$_yara_rules"/*.yar "$_yara_rules"/*.yara; do
                [ -r "$_rf" ] || continue
                _yhits="${_yhits}$(yara -r -f -w "$_rf" $_yara_target 2>/dev/null | head -100)
"
            done
        else
            _yhits=$(yara -r -f -w "$_yara_rules" $_yara_target 2>/dev/null | head -200)
        fi
        _yhits=$(printf '%s' "$_yhits" | grep -v '^$')
        if [ -n "$_yhits" ]; then
            _yc=$(printf '%s' "$_yhits" | grep -c .)
            add_finding "$(_id)" "$CAT" "yara_match" \
                "YARA rule matches: ${_yc} (signature-based malware detection)" \
                "true" "critical" \
                "$(printf '{"matches":"%s","rules":"%s"}' \
                    "$(json_escape "$_yhits")" "$(json_escape "$_yara_rules")")" \
                "T1059,T1027"
        else
            add_finding "$(_id)" "$CAT" "yara_scan" \
                "YARA scan completed with no matches (rules: ${_yara_rules})" "false" "info" \
                "$(printf '{"rules":"%s","result":"clean"}' "$(json_escape "$_yara_rules")")" "T1059"
        fi
    else
        add_finding "$(_id)" "$CAT" "yara_norules" \
            "YARA installed but no rules found -- place .yar files in Tools/yara_rules/ or set DFIR_YARA_RULES" \
            "false" "info" '{"yara":true,"rules":false}' "T1059"
    fi
else
    log_skip "yara not installed -- signature scan skipped (install yara for rule-based detection)"
fi

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
