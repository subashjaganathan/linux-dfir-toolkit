#!/usr/bin/env bash
# =============================================================================
# ioc_extract.sh - IOC Extraction and Forensic Timeline Builder
# Linux DFIR Toolkit v1.1.1
#
# Post-collection pass over all JSON output:
#   - Extracts: IP addresses, file hashes (SHA256/MD5), file paths,
#               usernames, domain names, MITRE techniques observed
#   - Builds a unified forensic timeline sorted by timestamp
#   - Outputs: IOC_<CASE>_<TS>.json + TIMELINE_<CASE>_<TS>.json
#
# Optional VirusTotal enrichment (OFF by default -- preserves air-gapped
# operation). Enable by exporting DFIR_VT_API_KEY. Tunables:
#   DFIR_VT_TIER  (default public)  'public' = 4 lookups/min (default sleep 16s);
#                                   'premium' drops default sleep to 1s
#   DFIR_VT_MAX   (default 20)      max indicators to look up (rate-limit guard)
#   DFIR_VT_SLEEP (default 16/1)    seconds between lookups (overrides tier)
# Enriches file hashes first, then public IPs, then domains. Handles HTTP 404
# (not-found, benign), 401/403 (bad key -> stops), 429 (rate-limit -> backs off
# then stops). Only HASH/IP/DOMAIN LOOKUPS are made -- no files are ever
# uploaded. Results added to IOC_<CASE>.json under "enrichment" (malicious-first).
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
if [ -n "${DFIR_VT_API_KEY:-}" ]; then
    log_warn "VirusTotal enrichment ENABLED (DFIR_VT_API_KEY set) -- network calls will be made (max ${DFIR_VT_MAX:-20})"
else
    log_info "VirusTotal enrichment disabled (offline). Export DFIR_VT_API_KEY to enable."
fi

"$_PY" -I - "$DFIR_OUTPUT" "$DFIR_CASE" "$DFIR_INV" << 'PYEOF'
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
        # When it happened if known; otherwise when the collector saw it.
        ts = finding.get('event_time') or finding.get('timestamp', '')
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
                'time_kind': finding.get('event_time_kind') or 'seen by the collector',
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

# ---- OPTIONAL VirusTotal enrichment (opt-in; OFF unless DFIR_VT_API_KEY set) --
# Air-gapped by default: no network call is made unless an API key is provided.
# Priority order: file hashes first (most decisive), then public IPs, then
# domains -- capped and rate-limited to respect the API. Uses only the Python
# standard library (urllib); no third-party dependency.
enrichment = {'performed': False, 'note': 'set DFIR_VT_API_KEY to enable VirusTotal enrichment', 'results': []}
_vt_key = os.environ.get('DFIR_VT_API_KEY', '').strip()
if _vt_key:
    import urllib.request, urllib.error, time
    try:
        _vt_max   = int(os.environ.get('DFIR_VT_MAX', '20'))
    except ValueError:
        _vt_max = 20
    try:
        _vt_sleep = float(os.environ.get('DFIR_VT_SLEEP', '16'))
    except ValueError:
        _vt_sleep = 16.0
    # Public API allows 4 lookups/min; 'premium'/'paid' tier lifts that. When
    # DFIR_VT_TIER=premium and the user did not set an explicit sleep, drop the
    # inter-request delay so large IOC sets enrich fast.
    _vt_tier = os.environ.get('DFIR_VT_TIER', 'public').strip().lower()
    if _vt_tier in ('premium', 'paid', 'enterprise') and 'DFIR_VT_SLEEP' not in os.environ:
        _vt_sleep = 1.0

    # Prioritized worklist: (kind, endpoint, value)
    _work = []
    for h in sorted(iocs['sha256_hashes']): _work.append(('file', 'files', h))
    for h in sorted(iocs['md5_hashes']):    _work.append(('file', 'files', h))
    for ip in sorted(iocs['ip_addresses']): _work.append(('ip', 'ip_addresses', ip))
    for d in sorted(iocs['domains']):       _work.append(('domain', 'domains', d))

    def _vt_lookup(endpoint, value):
        url = 'https://www.virustotal.com/api/v3/%s/%s' % (endpoint, value)
        req = urllib.request.Request(url, headers={'x-apikey': _vt_key,
                                                   'Accept': 'application/json'})
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode('utf-8', 'replace'))

    _done = 0            # successful/attempted lookups that count against the cap
    _consec_429 = 0
    _abort = False
    for kind, endpoint, value in _work:
        if _abort or _done >= _vt_max:
            if _done >= _vt_max:
                enrichment['note'] = 'reached DFIR_VT_MAX=%d; raise it to enrich more' % _vt_max
            break
        rec = {'kind': kind, 'indicator': value}
        _sleep_after = True
        try:
            j = _vt_lookup(endpoint, value)
            attr = j.get('data', {}).get('attributes', {})
            stats = attr.get('last_analysis_stats', {}) or {}
            rec['malicious']   = stats.get('malicious', 0)
            rec['suspicious']  = stats.get('suspicious', 0)
            rec['harmless']    = stats.get('harmless', 0)
            rec['undetected']  = stats.get('undetected', 0)
            rec['reputation']  = attr.get('reputation')
            if attr.get('meaningful_name'): rec['name'] = attr.get('meaningful_name')
            rec['status'] = 'ok'
            _consec_429 = 0
        except urllib.error.HTTPError as he:
            if he.code == 404:
                rec['status'] = 'not_found'      # not in VT -- benign/common
                _consec_429 = 0
            elif he.code in (401, 403):
                rec['status'] = 'auth_error'
                enrichment['note'] = ('VirusTotal auth failed (HTTP %d) -- check DFIR_VT_API_KEY. '
                                      'Enrichment stopped.' % he.code)
                enrichment['results'].append(rec)
                _abort = True
                break
            elif he.code == 429:
                rec['status'] = 'rate_limited'
                _consec_429 += 1
                enrichment['results'].append(rec)
                # Back off (public API = 4/min). Give up after repeated limiting.
                time.sleep(max(_vt_sleep, 20.0))
                if _consec_429 >= 5:
                    enrichment['note'] = ('repeatedly rate-limited (HTTP 429) -- stopping. Raise '
                                          'DFIR_VT_SLEEP or set DFIR_VT_TIER=premium.')
                    _abort = True
                    break
                continue                          # do not count against the cap
            else:
                rec['status'] = 'http_error'; rec['detail'] = 'HTTP %d' % he.code
                _consec_429 = 0
        except Exception as ex:
            rec['status'] = 'error'; rec['detail'] = str(ex)[:160]
        enrichment['results'].append(rec)
        _done += 1
        if _sleep_after and _done < _vt_max and (kind, endpoint, value) != _work[-1]:
            time.sleep(_vt_sleep)

    enrichment['performed'] = True
    enrichment['looked_up'] = _done
    enrichment['tier'] = _vt_tier
    # Rank malicious first for the analyst
    enrichment['results'].sort(key=lambda r: r.get('malicious', 0), reverse=True)
    _flagged = sum(1 for r in enrichment['results'] if r.get('malicious', 0) > 0)
    print('VirusTotal enrichment: %d looked up, %d flagged malicious' % (_done, _flagged))

# Build IOC output
ioc_output = {
    'metadata': {
        'case_number': case_num,
        'investigator': investigator,
        'generated_at': now_str,
        'tool_version': '1.0.0',
        'source_files': len(json_files),
        'total_suspicious': len(suspicious_findings),
        'vt_enrichment': enrichment['performed'],
    },
    'enrichment': enrichment,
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
