#!/usr/bin/env bash
# =============================================================================
# 13_packet_capture.sh - Live Network Packet Capture Collector
# Linux DFIR Toolkit v1.0.0
#
# OPT-IN ONLY (blocks for the capture duration). Not part of default run.
# Invoke via: collect.sh --with-pcap   OR   run this script directly.
#
# Collects a timed packet capture to a .pcap file using the first available of:
#   tcpdump -> dumpcap (wireshark) -> tshark -> ip/ss snapshot fallback
#
# Always also captures a point-in-time connection + socket snapshot so there
# is network evidence even when no capture tool exists.
#
# Detects: capture written + hashed; flags if a known-C2 port appears in the
#          live snapshot.
#
# MITRE: T1040 (Network Sniffing - defensive), T1071, T1095
# =============================================================================

set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TOOLKIT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
. "${TOOLKIT_ROOT}/Tools/lib_common.sh"
. "${TOOLKIT_ROOT}/Tools/lib_detect.sh"

_ARG_CASE=""; _ARG_INV=""; _ARG_OUTPUT=""
_DURATION=60          # default capture seconds
_IFACE="any"
_MAX_MB=500
while [ $# -gt 0 ]; do
    case "$1" in
        --case)           _ARG_CASE="$2";       shift 2 ;;
        --case=*)         _ARG_CASE="${1#*=}";  shift   ;;
        --investigator)   _ARG_INV="$2";        shift 2 ;;
        --investigator=*) _ARG_INV="${1#*=}";   shift   ;;
        --output)         _ARG_OUTPUT="$2";     shift 2 ;;
        --output=*)       _ARG_OUTPUT="${1#*=}"; shift  ;;
        --duration)       _DURATION="$2";       shift 2 ;;
        --duration=*)     _DURATION="${1#*=}";  shift   ;;
        --iface)          _IFACE="$2";          shift 2 ;;
        --iface=*)        _IFACE="${1#*=}";     shift   ;;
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
init_collector "packet_capture"

CAT="packet_capture"
_seq=0
_id() { _seq=$((_seq+1)); printf 'PCAP-%03d' "$_seq"; }

# Sanitize duration (numeric only; default 60; cap at 3600)
case "$_DURATION" in
    ''|*[!0-9]*) _DURATION=60 ;;
esac
[ "$_DURATION" -gt 3600 ] 2>/dev/null && _DURATION=3600

# -- SECTION 1: POINT-IN-TIME SNAPSHOT (always, even with no capture tool) ----
log_info "Capturing point-in-time network snapshot..."
_snap=""
if cmd_available ss; then
    _snap=$(ss -tunap 2>/dev/null)
elif cmd_available netstat; then
    _snap=$(netstat -tunap 2>/dev/null)
fi
add_finding "$(_id)" "$CAT" "connection_snapshot" \
    "Point-in-time connection snapshot captured" "false" "info" \
    "$(printf '{"snapshot":"%s"}' "$(json_escape "$_snap")")" \
    "T1049"

# Flag known-C2 ports present in the snapshot
_c2_hits=$(printf '%s' "$_snap" | grep -oE ':(4444|1337|31337|6666|6667|9999|12345|54321)([[:space:]]|$)' | sort -u)
if [ -n "$_c2_hits" ]; then
    add_finding "$(_id)" "$CAT" "c2_port_live" \
        "Known C2/backdoor port active in live snapshot: $(printf '%s' "$_c2_hits" | tr '\n' ' ')" \
        "true" "high" \
        "$(printf '{"ports":"%s"}' "$(json_escape "$_c2_hits")")" \
        "T1071,T1095"
fi

# -- SECTION 2: REQUIRE ROOT FOR CAPTURE --------------------------------------
if [ "$IS_ROOT" != "1" ]; then
    log_warn "Packet capture requires root -- only the connection snapshot was collected"
    add_finding "$(_id)" "$CAT" "capture_skipped" \
        "Packet capture skipped: requires root privileges" "false" "info" \
        '{"reason":"not_root"}' "T1040"
    _output_file=$(emit_json) || { log_error "emit_json failed"; exit 1; }
    printf '%s\n' "$_output_file"
    exit 0
fi

# -- SECTION 3: TIMED PACKET CAPTURE ------------------------------------------
_pcap_dir="${DFIR_OUTPUT}/PCAP_$(hostname 2>/dev/null)_$(date -u '+%Y%m%dT%H%M%SZ' 2>/dev/null)"
mkdir -p "$_pcap_dir" 2>/dev/null
_pcap_file="${_pcap_dir}/capture.pcap"
_cap_method="none"

log_info "Starting ${_DURATION}s packet capture on interface '${_IFACE}' (max ${_MAX_MB}MB)..."

if cmd_available tcpdump; then
    _cap_method="tcpdump"
    # -G rotate seconds with -W 1 = stop after one interval; -i any; snaplen full
    timeout "$((_DURATION + 5))" tcpdump -i "$_IFACE" -nn -s 0 \
        -G "$_DURATION" -W 1 -C "$_MAX_MB" \
        -w "$_pcap_file" >/dev/null 2>&1 || true
elif cmd_available dumpcap; then
    _cap_method="dumpcap"
    timeout "$((_DURATION + 5))" dumpcap -i "$_IFACE" -a "duration:${_DURATION}" \
        -a "filesize:$((_MAX_MB * 1024))" -w "$_pcap_file" >/dev/null 2>&1 || true
elif cmd_available tshark; then
    _cap_method="tshark"
    timeout "$((_DURATION + 5))" tshark -i "$_IFACE" -a "duration:${_DURATION}" \
        -w "$_pcap_file" >/dev/null 2>&1 || true
else
    log_warn "No packet capture tool found (tcpdump/dumpcap/tshark) -- snapshot only"
    add_finding "$(_id)" "$CAT" "no_capture_tool" \
        "No packet capture tool available; install tcpdump for full PCAP. Snapshot collected instead." \
        "false" "info" '{"tools_checked":"tcpdump,dumpcap,tshark"}' "T1040"
    _output_file=$(emit_json) || { log_error "emit_json failed"; exit 1; }
    printf '%s\n' "$_output_file"
    exit 0
fi

# tcpdump -C may append a number to the filename; find the real output
[ ! -f "$_pcap_file" ] && _pcap_file=$(ls "${_pcap_dir}"/capture.pcap* 2>/dev/null | head -1)

if [ -n "$_pcap_file" ] && [ -s "$_pcap_file" ]; then
    _pcap_hash=$(sha256_file "$_pcap_file")
    _pcap_size=$(stat_size "$_pcap_file")
    add_finding "$(_id)" "$CAT" "pcap_captured" \
        "Packet capture written via ${_cap_method}: ${_pcap_file} (${_pcap_size} bytes)" \
        "false" "info" \
        "$(printf '{"file":"%s","method":"%s","duration_sec":%s,"interface":"%s","size_bytes":%s,"sha256":"%s"}' \
            "$(json_escape "$_pcap_file")" "$_cap_method" "$_DURATION" \
            "$(json_escape "$_IFACE")" "$_pcap_size" "$(json_escape "$_pcap_hash")")" \
        "T1040"
    log_info "PCAP: ${_pcap_file} (sha256: ${_pcap_hash})"
else
    add_finding "$(_id)" "$CAT" "pcap_empty" \
        "Capture via ${_cap_method} produced no data (no traffic, or interface '${_IFACE}' invalid)" \
        "false" "info" \
        "$(printf '{"method":"%s","interface":"%s"}' "$_cap_method" "$(json_escape "$_IFACE")")" \
        "T1040"
fi

_output_file=$(emit_json) || { log_error "emit_json failed in $(basename "$0")"; exit 1; }
printf '%s\n' "$_output_file"
