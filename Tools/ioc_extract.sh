#!/usr/bin/env bash
# =============================================================================
# ioc_extract.sh - IOC Extraction and Forensic Timeline Builder
# Linux DFIR Toolkit v1.0.0
#
# Post-collection pass over all JSON output:
#   - Extracts: IP addresses, file hashes (SHA256/MD5), file paths,
#               usernames, domain names, MITRE techniques observed
#   - Builds a unified forensic timeline sorted by timestamp
#   - Outputs: IOC_<CASE>_<TS>.json + TIMELINE_<CASE>_<TS>.json
#
# Requires: python3
# =============================================================================

set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TOOLKIT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
. "${TOOLKIT_ROOT}/Tools/lib_common.sh"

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

detect_distro

_PY=$(python_cmd)
if [ -z "$_PY" ]; then
    log_error "Python 3 (python3 or python) required for IOC extraction -- skipping"
    exit 1
fi

log_info "Extracting IOCs from Evidence in: $DFIR_OUTPUT"

"$_PY" - "$DFIR_OUTPUT" "$DFIR_CASE" "$DFIR_INV" << 'PYEOF'
import os, sys, json, glob, re, datetime

evidence_dir = sys.argv[1]
case_num     = sys.argv[2]
investigator = sys.argv[3]
now_str      = datetime.datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ')
ts_file      = datetime.datetime.utcnow().strftime('%Y%m%dT%H%M%SZ')

# Regex patterns for IOC extraction
RE_IPV4       = re.compile(r'\b(?!127\.|0\.|255\.)(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b')
RE_DOMAIN     = re.compile(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|co|ru|cn|info|biz|xyz|top|me|cc|pw|tk|ml|ga|cf|gq)\b')
RE_SHA256     = re.compile(r'\b[a-fA-F0-9]{64}\b')
RE_MD5        = re.compile(r'\b[a-fA-F0-9]{32}\b')
RE_URL        = re.compile(r'https?://[^\s\'"<>\]]+')
RE_EMAIL      = re.compile(r'\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b')

iocs = {
    'ip_addresses': set(),
    'domains': set(),
    'sha256_hashes': set(),
    'md5_hashes': set(),
    'urls': set(),
    'emails': set(),
    'suspicious_paths': set(),
    'suspicious_users': set(),
    'mitre_techniques': set(),
}

timeline_events = []
suspicious_findings = []

json_files = sorted(glob.glob(os.path.join(evidence_dir, '*.json')))
for jf in json_files:
    if 'IOC_' in os.path.basename(jf) or 'TIMELINE_' in os.path.basename(jf):
        continue
    try:
        with open(jf, 'r', errors='replace') as f:
            data = json.load(f)
    except Exception:
        continue

    collector = data.get('collector', 'unknown')
    findings = data.get('findings', [])

    for finding in findings:
        ts = finding.get('timestamp', '')
        desc = finding.get('description', '')
        is_susp = finding.get('is_suspicious', False)
        sev = finding.get('severity', 'info')
        mitre = finding.get('mitre_techniques', [])
        data_blob = json.dumps(finding.get('data', {}))

        # Extract MITRE techniques
        for t in mitre:
            iocs['mitre_techniques'].add(t)

        # Build timeline entry
        if ts:
            timeline_events.append({
                'timestamp': ts,
                'collector': collector,
                'id': finding.get('id', ''),
                'severity': sev,
                'is_suspicious': is_susp,
                'description': desc,
                'mitre': mitre,
            })

        # Track suspicious findings
        if is_susp:
            suspicious_findings.append({
                'id': finding.get('id', ''),
                'collector': collector,
                'severity': sev,
                'description': desc,
                'timestamp': ts,
                'mitre': mitre,
            })

        # Extract IOCs from description + data blob
        combined_text = desc + ' ' + data_blob

        for ip in RE_IPV4.findall(combined_text):
            # Skip RFC1918 / loopback / link-local that aren't suspicious
            parts = ip.split('.')
            if parts[0] not in ('10', '172', '192', '169', '127', '0', '255'):
                iocs['ip_addresses'].add(ip)
            # Include private IPs if in suspicious findings
            elif is_susp:
                iocs['ip_addresses'].add(ip)

        for domain in RE_DOMAIN.findall(combined_text):
            iocs['domains'].add(domain.lower())

        for h in RE_SHA256.findall(combined_text):
            iocs['sha256_hashes'].add(h.lower())

        # MD5 hashes (32 hex chars) -- skip any that are substrings of SHA256 hashes
        for h in RE_MD5.findall(combined_text):
            if h.lower() not in ' '.join(iocs['sha256_hashes']):
                iocs['md5_hashes'].add(h.lower())

        for url in RE_URL.findall(combined_text):
            iocs['urls'].add(url)

        for email in RE_EMAIL.findall(combined_text):
            iocs['emails'].add(email.lower())

        # Extract suspicious file paths from descriptions
        if is_susp and any(kw in desc.lower() for kw in ['/tmp/', '/dev/shm', 'deleted', 'rootkit', 'webshell', 'miner']):
            # Pull paths from description
            paths = re.findall(r'/[a-zA-Z0-9_./-]{5,}', desc)
            for p in paths:
                iocs['suspicious_paths'].add(p)

# Build IOC output
ioc_output = {
    'metadata': {
        'case_number': case_num,
        'investigator': investigator,
        'generated_at': now_str,
        'tool_version': '1.0.0',
        'source_files': len(json_files),
        'total_suspicious': len(suspicious_findings),
    },
    'iocs': {
        'ip_addresses': sorted(iocs['ip_addresses']),
        'domains': sorted(iocs['domains']),
        'sha256_hashes': sorted(iocs['sha256_hashes']),
        'md5_hashes': sorted(iocs['md5_hashes']),
        'urls': sorted(iocs['urls']),
        'emails': sorted(iocs['emails']),
        'suspicious_paths': sorted(iocs['suspicious_paths']),
        'mitre_techniques': sorted(iocs['mitre_techniques']),
    },
    'suspicious_findings_summary': sorted(suspicious_findings, key=lambda x: (
        ['critical','high','medium','low','info'].index(x.get('severity','info'))
        if x.get('severity','info') in ['critical','high','medium','low','info'] else 5
    )),
}

# Build timeline
timeline_sorted = sorted(timeline_events, key=lambda x: x.get('timestamp',''))
timeline_output = {
    'metadata': {
        'case_number': case_num,
        'investigator': investigator,
        'generated_at': now_str,
        'total_events': len(timeline_sorted),
        'suspicious_events': sum(1 for e in timeline_sorted if e.get('is_suspicious')),
    },
    'events': timeline_sorted,
}

# Write files
ioc_path = os.path.join(evidence_dir, f'IOC_{case_num}_{ts_file}.json')
tl_path  = os.path.join(evidence_dir, f'TIMELINE_{case_num}_{ts_file}.json')

with open(ioc_path, 'w') as f:
    json.dump(ioc_output, f, indent=2)

with open(tl_path, 'w') as f:
    json.dump(timeline_output, f, indent=2)

print(f'IOC: {ioc_path}')
print(f'TIMELINE: {tl_path}')
print(f'IPs: {len(iocs["ip_addresses"])}  Domains: {len(iocs["domains"])}  Hashes: {len(iocs["sha256_hashes"])}  MITRE: {len(iocs["mitre_techniques"])}')
print(f'Suspicious findings: {len(suspicious_findings)}')
PYEOF

log_info "IOC extraction complete"
