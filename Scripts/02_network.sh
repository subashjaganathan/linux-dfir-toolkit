#!/usr/bin/env bash
# =============================================================================
# 02_network.sh - Network State Collector
# Linux DFIR Toolkit v1.2.0
#
# Collects: listening ports, established connections, ARP cache,
#           DNS resolvers, /etc/hosts, routing table, interface flags,
#           active network namespaces
#
# Detects:  suspicious outbound ports (C2 channels), hosts file tampering,
#           promiscuous interfaces (sniffing), reverse shell connections,
#           DNS hijack indicators, unusual network namespaces
#
# MITRE:    T1071, T1557, T1090, T1095, T1571, T1008
# =============================================================================

set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TOOLKIT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
. "${TOOLKIT_ROOT}/Tools/lib_common.sh"
. "${TOOLKIT_ROOT}/Tools/lib_detect.sh"

# Arg parsing (same pattern as 01)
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
init_collector "network"

CAT="network"
_seq=0
_id() { _seq=$((_seq+1)); printf 'NET-%03d' "$_seq"; }
_run() { eval "$*" 2>/dev/null || true; }

# Suspicious port list (common C2, reverse shell, miner pools).
# Overridable via Tools/signatures.conf (SIG_SUSPICIOUS_PORTS).
_SUSPICIOUS_PORTS="${SIG_SUSPICIOUS_PORTS:-4444 4445 1337 31337 6666 6667 6668 6669 1234 9999 8888 2222 4000 5555 8085 12345 54321}"

_is_suspicious_port() {
    local port="$1"
    for p in $_SUSPICIOUS_PORTS; do [ "$port" = "$p" ] && return 0; done
    return 1
}

# -- SECTION 1: LISTENING PORTS -----------------------------------------------
log_info "Collecting listening ports..."

_listen_raw=""
if cmd_available ss; then
    _listen_raw=$(_run 'ss -tlnup')
elif cmd_available netstat; then
    _listen_raw=$(_run 'netstat -tlnup')
else
    log_skip "Neither ss nor netstat available"
fi

add_finding "$(_id)" "$CAT" "listening_ports" \
    "Listening ports captured" "false" "info" \
    "$(printf '{"raw":"%s"}' "$(json_escape "$_listen_raw")")" "T1049"

# Parse and flag suspicious listening ports
while IFS= read -r _line; do
    [ -z "$_line" ] && continue
    _port=$(printf '%s' "$_line" | grep -oE ':[0-9]+[[:space:]]' | head -1 | tr -d ': ')
    [ -z "$_port" ] && continue
    if _is_suspicious_port "$_port"; then
        add_finding "$(_id)" "$CAT" "suspicious_port" \
            "Suspicious listening port: ${_port}" "true" "high" \
            "$(printf '{"port":"%s","line":"%s"}' "$_port" "$(json_escape "$_line")")" \
            "T1571"
    fi
done <<EOF
$_listen_raw
EOF

# -- SECTION 2: ESTABLISHED CONNECTIONS ---------------------------------------
log_info "Collecting established connections..."

_estab_raw=""
if cmd_available ss; then
    _estab_raw=$(_run 'ss -tnup state established')
elif cmd_available netstat; then
    _estab_raw=$(_run 'netstat -tnup | grep ESTABLISHED')
fi

add_finding "$(_id)" "$CAT" "established_connections" \
    "Established connections captured" "false" "info" \
    "$(printf '{"raw":"%s"}' "$(json_escape "$_estab_raw")")" "T1071"

# Flag connections to suspicious/high-numbered ports
_conn_suspicious=0
while IFS= read -r _line; do
    [ -z "$_line" ] && continue
    # Extract remote port from ss/netstat output
    _rport=$(printf '%s' "$_line" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+' | tail -1 | cut -d: -f2)
    [ -z "$_rport" ] && continue
    if _is_suspicious_port "$_rport"; then
        _conn_suspicious=$((_conn_suspicious + 1))
        add_finding "$(_id)" "$CAT" "suspicious_connection" \
            "Outbound connection to suspicious port: $_rport" "true" "high" \
            "$(printf '{"remote_port":"%s","line":"%s"}' "$_rport" "$(json_escape "$_line")")" \
            "T1071,T1095"
    fi
done <<EOF
$_estab_raw
EOF

# -- SECTION 3: ALL CONNECTIONS WITH PIDS -------------------------------------
_all_conns=""
if cmd_available ss; then
    _all_conns=$(_run 'ss -tnup')
elif cmd_available netstat; then
    _all_conns=$(_run 'netstat -tnup')
fi
add_finding "$(_id)" "$CAT" "all_connections" \
    "All TCP/UDP connections with PIDs captured" "false" "info" \
    "$(printf '{"raw":"%s"}' "$(json_escape "$_all_conns")")" "T1049"

# -- SECTION 4: ARP CACHE -----------------------------------------------------
log_info "Collecting ARP cache..."
_arp_raw=""
if cmd_available arp; then
    _arp_raw=$(_run 'arp -an')
elif [ -r /proc/net/arp ]; then
    _arp_raw=$(cat /proc/net/arp 2>/dev/null)
fi

add_finding "$(_id)" "$CAT" "arp_cache" \
    "ARP cache captured" "false" "info" \
    "$(printf '{"raw":"%s"}' "$(json_escape "$_arp_raw")")" "T1557"

# Detect duplicate IP->MAC entries (ARP poisoning indicator)
_arp_ips=$(printf '%s' "$_arp_raw" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | sort)
_arp_dupes=$(printf '%s' "$_arp_ips" | sort | uniq -d)
if [ -n "$_arp_dupes" ]; then
    add_finding "$(_id)" "$CAT" "arp_poisoning" \
        "Duplicate IPs in ARP cache -- possible ARP poisoning: $_arp_dupes" \
        "true" "high" \
        "$(printf '{"duplicate_ips":"%s","arp_table":"%s"}' \
            "$(json_escape "$_arp_dupes")" "$(json_escape "$_arp_raw")")" \
        "T1557"
fi

# -- SECTION 5: DNS CONFIGURATION ---------------------------------------------
log_info "Collecting DNS configuration..."
_resolv=""
[ -r /etc/resolv.conf ] && _resolv=$(cat /etc/resolv.conf 2>/dev/null)
_nsswitch=""
[ -r /etc/nsswitch.conf ] && _nsswitch=$(cat /etc/nsswitch.conf 2>/dev/null)

add_finding "$(_id)" "$CAT" "dns_config" \
    "DNS configuration captured" "false" "info" \
    "$(printf '{"resolv_conf":"%s","nsswitch":"%s"}' \
        "$(json_escape "$_resolv")" "$(json_escape "$_nsswitch")")" "T1071.004"

# Flag DNS servers that are private IPs used as resolvers (possible intercept)
_dns_servers=$(printf '%s' "$_resolv" | grep '^nameserver' | awk '{print $2}')
while IFS= read -r _dns; do
    [ -z "$_dns" ] && continue
    # Flag uncommon private DNS servers (not .1 of their subnet - common gateway)
    if printf '%s' "$_dns" | grep -qE '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)'; then
        _last_octet=$(printf '%s' "$_dns" | awk -F. '{print $4}')
        if [ "$_last_octet" != "1" ] && [ "$_last_octet" != "2" ]; then
            add_finding "$(_id)" "$CAT" "unusual_dns" \
                "Name lookups go to $_dns, a private address: confirm it is your own DNS server" \
                "false" "low" \
                "$(printf '{"dns_server":"%s"}' "$(json_escape "$_dns")")" \
                "T1071.004,T1557"
        fi
    fi
done <<EOF
$_dns_servers
EOF

# -- SECTION 6: /etc/hosts TAMPERING ------------------------------------------
log_info "Checking /etc/hosts for tampering..."
_hosts_raw=""
[ -r /etc/hosts ] && _hosts_raw=$(cat /etc/hosts 2>/dev/null)

add_finding "$(_id)" "$CAT" "hosts_file" \
    "/etc/hosts captured" "false" "info" \
    "$(printf '{"raw":"%s"}' "$(json_escape "$_hosts_raw")")" "T1565.001"

# Detect: non-loopback entries for localhost, or entries for common domains
_hosts_suspicious=""
# Common hijack targets
while IFS= read -r _hline; do
    [ -z "$_hline" ] && continue
    printf '%s' "$_hline" | grep -q '^#' && continue
    _hip=$(printf '%s' "$_hline" | awk '{print $1}')
    _hnames=$(printf '%s' "$_hline" | cut -d' ' -f2-)
    # localhost pointing anywhere other than 127.x or ::1
    if printf '%s' "$_hnames" | grep -qE '(^|[[:space:]])localhost([[:space:]]|$)'; then
        if ! printf '%s' "$_hip" | grep -qE '^(127\.|::1)'; then
            _hosts_suspicious="${_hosts_suspicious}${_hline}|"
        fi
    fi
    # Known security/update domains redirected
    if printf '%s' "$_hnames" | grep -qiE '(google\.com|microsoft\.com|ubuntu\.com|debian\.org|centos\.org|security\.debian|archive\.ubuntu|update\.|antivirus\.|virustotal)'; then
        if ! printf '%s' "$_hip" | grep -qE '^(127\.|::1)'; then
            _hosts_suspicious="${_hosts_suspicious}REDIRECT:${_hline}|"
        fi
    fi
done <<EOF
$_hosts_raw
EOF

if [ -n "$_hosts_suspicious" ]; then
    add_finding "$(_id)" "$CAT" "hosts_tampering" \
        "/etc/hosts tampering detected: suspicious entries found" \
        "true" "high" \
        "$(printf '{"suspicious_entries":"%s"}' "$(json_escape "${_hosts_suspicious%|}")")" \
        "T1565.001,T1557" "file:/etc/hosts"
fi

# -- SECTION 7: ROUTING TABLE --------------------------------------------------
log_info "Collecting routing table..."
_routes=""
if cmd_available ip; then
    _routes=$(_run 'ip route show')
elif cmd_available route; then
    _routes=$(_run 'route -n')
fi
add_finding "$(_id)" "$CAT" "routing_table" \
    "Routing table captured" "false" "info" \
    "$(printf '{"raw":"%s"}' "$(json_escape "$_routes")")" "T1090"

# -- SECTION 8: NETWORK INTERFACES --------------------------------------------
log_info "Collecting network interfaces..."
_ifaces=""
if cmd_available ip; then
    _ifaces=$(_run 'ip -s link show')
elif cmd_available ifconfig; then
    _ifaces=$(_run 'ifconfig -a')
fi
# This machine's own addresses: needed to link it with findings on other machines.
_addrs=$(_run 'ip -o addr show' | awk '{print $2, $4}')
[ -z "$_addrs" ] && _addrs=$(_run 'ifconfig -a' | awk '/^[a-z]/ {n = $1} /inet/ {print n, $2}')

add_finding "$(_id)" "$CAT" "interfaces" \
    "Network interfaces captured" "false" "info" \
    "$(printf '{"addresses":"%s","raw":"%s"}' "$(json_escape "$_addrs")" "$(json_escape "$_ifaces")")" "T1040"

# Detect promiscuous mode interfaces (sniffing)
_promisc=""
if [ -r /proc/net/dev ]; then
    # Check each interface flags via /sys
    for _iface_dir in /sys/class/net/*/flags; do
        [ -r "$_iface_dir" ] || continue
        _iface=$(basename "$(dirname "$_iface_dir")")
        _flags=$(cat "$_iface_dir" 2>/dev/null)
        # IFF_PROMISC = 0x100. flags file holds a hex string e.g. 0x1003.
        # Use bash arithmetic (handles 0x natively) -- avoids gawk-only and().
        _flags="${_flags:-0}"
        _promisc_set="no"
        case "$_flags" in
            0x*|[0-9]*)
                if [ $(( _flags & 256 )) -ne 0 ] 2>/dev/null; then
                    _promisc_set="yes"
                fi
                ;;
        esac
        if [ "$_promisc_set" = "yes" ]; then
            _promisc="${_promisc}${_iface} "
        fi
    done
fi
# Also check ip link output for PROMISC flag
if cmd_available ip; then
    _ip_promisc=$(ip link show 2>/dev/null | grep PROMISC | awk -F: '{print $2}' | tr -d ' ')
    [ -n "$_ip_promisc" ] && _promisc="${_promisc}${_ip_promisc} "
fi

if [ -n "$_promisc" ]; then
    add_finding "$(_id)" "$CAT" "promiscuous_interface" \
        "Promiscuous mode interface detected: ${_promisc} -- possible packet capture/sniffing" \
        "true" "high" \
        "$(printf '{"interfaces":"%s"}' "$(json_escape "$_promisc")")" \
        "T1040"
fi

# -- SECTION 9: ACTIVE NETWORK NAMESPACES -------------------------------------
log_info "Checking network namespaces..."
_netns=""
if cmd_available ip && [ "$IS_ROOT" = "1" ]; then
    _netns=$(_run 'ip netns list')
fi

if [ -n "$_netns" ]; then
    _ns_count=$(printf '%s' "$_netns" | grep -c .)
    _ns_suspicious="false"
    [ "$_ns_count" -gt 5 ] && _ns_suspicious="true"
    add_finding "$(_id)" "$CAT" "network_namespaces" \
        "Active network namespaces: ${_ns_count}" \
        "$_ns_suspicious" "$([ "$_ns_suspicious" = "true" ] && echo "medium" || echo "info")" \
        "$(printf '{"count":%d,"namespaces":"%s"}' "$_ns_count" "$(json_escape "$_netns")")" \
        "T1599"
fi

# -- SECTION 10: /proc/net STATS -----------------------------------------------
_tcp_stats=""
[ -r /proc/net/tcp  ] && _tcp_stats=$(wc -l < /proc/net/tcp 2>/dev/null)
_tcp6_stats=""
[ -r /proc/net/tcp6 ] && _tcp6_stats=$(wc -l < /proc/net/tcp6 2>/dev/null)
add_finding "$(_id)" "$CAT" "proc_net_stats" \
    "Kernel TCP socket counts: tcp=${_tcp_stats:-?} tcp6=${_tcp6_stats:-?}" \
    "false" "info" \
    "$(printf '{"tcp_connections":"%s","tcp6_connections":"%s"}' \
        "${_tcp_stats:-unknown}" "${_tcp6_stats:-unknown}")" \
    "T1049"

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
