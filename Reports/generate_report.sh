#!/usr/bin/env bash
# =============================================================================
# generate_report.sh - Professional HTML IR Report Generator
# Linux DFIR Toolkit
#
# Reads all JSON collector output + the collection manifest and generates a
# fully self-contained (air-gapped) HTML report with:
#   - Executive summary + risk gauge
#   - Collection status table (collected / failed / skipped, per collector)
#   - Host & system information
#   - Chain of custody (incl. clock-sync + collection-impact)
#   - MITRE ATT&CK technique heatmap
#   - Suspicious findings (severity-sorted)
#   - Per-collector detail
#   - Evidence file inventory with SHA256
#
# Output: Evidence/IR_Report_<CASE>_<TIMESTAMP>.html
# Requires: python3 or python.  Zero CDN / inline CSS for air-gapped use.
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
export DFIR_TOOL_VERSION="$TOOLKIT_VERSION"

detect_distro

_PY=$(python_cmd)
if [ -z "$_PY" ]; then
    log_error "Python 3 (python3 or python) required for HTML report generation -- skipping"
    exit 1
fi

log_info "Generating HTML report from Evidence in: $DFIR_OUTPUT"

"$_PY" -IB - << 'PYEOF'
import os, sys, json, glob, html, datetime, hashlib

evidence_dir = os.environ.get('DFIR_OUTPUT', './Evidence')
case_num     = os.environ.get('DFIR_CASE', 'UNKNOWN')
try:
    with open(os.path.join(os.environ['DFIR_SCRIPT_DIR'], 'Tools', 'hawk_mark.html'), encoding='utf-8') as _f:
        logo = _f.read().replace('@NAME@', 'Linux')
except (KeyError, OSError):
    logo = ''
investigator = os.environ.get('DFIR_INV', 'Unknown')
tool_version = os.environ.get('DFIR_TOOL_VERSION', '1.0')

# Canonical collector roster (friendly names) for the status table
ROSTER = [
    ('memory',        'Volatile Memory'),
    ('system_info',   'System Information'),
    ('network',       'Network State'),
    ('processes',     'Processes'),
    ('users',         'Users & Authentication'),
    ('persistence',   'Persistence Mechanisms'),
    ('logs',          'Logs (auth/journal/history)'),
    ('auditd',        'Audit Framework'),
    ('applogs',       'Application & Service Logs'),
    ('files',         'File System Artifacts'),
    ('kernel',        'Kernel & Modules'),
    ('credentials',   'Credentials'),
    ('containers',    'Containers'),
    ('threat_hunt',   'Threat Hunting'),
    ('ai_detection',  'AI / LLM Detection'),
    ('browser',       'Browser Forensics'),
    ('forensic_paths','Hooks, Remote Tools & User Traces'),
    ('packet_capture','Packet Capture (opt-in)'),
]

# ---- Load collector JSON files (skip IOC/TIMELINE/preservation) ----
json_files = sorted(glob.glob(os.path.join(evidence_dir, '*.json')))
collectors = {}            # collector name -> data
all_findings = []
total_suspicious = 0
total_items = 0
mitre_map = {}
risk_values = []

for jf in json_files:
    base = os.path.basename(jf)
    if base.startswith(('IOC_', 'TIMELINE_', 'preservation_', 'Collection_Report_')):
        continue
    try:
        with open(jf, 'r', errors='replace') as f:
            data = json.load(f)
    except Exception:
        continue
    name = data.get('collector', base)
    collectors[name] = data
    summary = data.get('summary', {})
    risk_values.append(summary.get('risk_score', 0))
    total_suspicious += summary.get('suspicious_count', 0)
    total_items += summary.get('total_items', 0)
    for finding in data.get('findings', []):
        all_findings.append(finding)
        for t in finding.get('mitre_techniques', []):
            mitre_map[t] = mitre_map.get(t, 0) + 1

# ---- Parse collection manifest for OK/FAIL status ----
manifest_status = {}   # collector number -> OK/FAIL
manifest_text = ''
for mf in glob.glob(os.path.join(evidence_dir, 'COLLECTION_MANIFEST_*.txt')):
    try:
        manifest_text = open(mf, errors='replace').read()
    except Exception:
        continue
    for line in manifest_text.splitlines():
        ls = line.strip()
        if ls.startswith('COLLECTOR '):
            parts = ls.split()
            if len(parts) >= 3:
                num = parts[1].rstrip(':')
                manifest_status[num] = 'OK' if 'OK' in ls else 'FAIL'

# Overall risk = highest single-collector risk (worst-case), capped 0-100
overall_risk = min(100, max(risk_values) if risk_values else 0)

SEV_COLORS = {'critical':'#dc2626','high':'#ea580c','medium':'#d97706','low':'#65a30d','info':'#0ea5e9'}
def sev_badge(sev):
    c = SEV_COLORS.get(sev, '#6b7280')
    return f'<span style="background:{c};color:#fff;padding:2px 8px;border-radius:12px;font-size:0.75em;font-weight:700;text-transform:uppercase">{html.escape(sev)}</span>'
def risk_color(s):
    return '#dc2626' if s>=70 else '#ea580c' if s>=40 else '#d97706' if s>=20 else '#16a34a'
def risk_label(s):
    return 'CRITICAL' if s>=70 else 'HIGH' if s>=40 else 'MEDIUM' if s>=20 else 'LOW'

now_str = datetime.datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ')
coc = next(iter(collectors.values()), {}).get('chain_of_custody', {}) if collectors else {}

# ---- Host/system info extracted from the system_info collector ----
host_info = {}
si = collectors.get('system_info')
if si:
    for f in si.get('findings', []):
        sub = f.get('subcategory'); d = f.get('data', {})
        if sub == 'kernel':   host_info['Kernel'] = d.get('kernel_release','')
        if sub == 'distro':   host_info['Distribution'] = d.get('distro_pretty','')
        if sub == 'uptime':   host_info['Uptime'] = d.get('uptime_string','')
        if sub == 'hostname': host_info['Hostname'] = d.get('hostname','')
        if sub == 'hardware': host_info['Hardware'] = f.get('description','').replace('Hardware: ','')

# ---- Collection status table data ----
ran_names = set(collectors.keys())
status_rows = []
collected = failed = skipped = 0
for name, friendly in ROSTER:
    if name in collectors:
        s = collectors[name].get('summary', {})
        status_rows.append((friendly, 'COLLECTED', s.get('total_items',0),
                            s.get('suspicious_count',0), s.get('risk_score',0)))
        collected += 1
    else:
        # Distinguish FAIL (in manifest) vs not-run/skipped
        status_rows.append((friendly, 'NOT COLLECTED', '-', '-', '-'))
        skipped += 1
# The collection report judges each collector by what it left behind, so its word counts more.
try:
    _cr = [f for f in glob.glob(os.path.join(evidence_dir, 'Collection_Report_*.json')) if not os.path.islink(f)]
    _items = json.load(open(max(_cr), encoding='utf-8', errors='replace')).get('items', []) if _cr else []
except (OSError, ValueError, AttributeError):
    _items = []
# Failures explicitly recorded in the manifest
failed = sum(1 for v in manifest_status.values() if v == 'FAIL')

# =============================================================================
# BUILD HTML
# =============================================================================
H = []
H.append(f'''<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Incident Response Report - {html.escape(case_num)}</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:system-ui,-apple-system,'Segoe UI',Arial,sans-serif;background:#0f172a;color:#e2e8f0;line-height:1.55}}
a{{color:#38bdf8;text-decoration:none}}
.container{{max-width:1380px;margin:0 auto;padding:0 24px}}
.banner{{background:#dc2626;color:#fff;padding:7px 24px;font-weight:700;text-align:center;font-size:0.8em;letter-spacing:.06em}}
header{{background:linear-gradient(135deg,#15233b,#0f172a);border-bottom:2px solid #334155;padding:26px 0}}
header h1{{font-size:1.7em;font-weight:800;color:#f8fafc;letter-spacing:.01em}}
header .sub{{color:#94a3b8;font-size:0.9em;margin-top:6px}}
.section{{margin:26px 0}}
.section h2{{font-size:1.15em;font-weight:700;color:#f1f5f9;border-bottom:1px solid #334155;padding-bottom:8px;margin-bottom:16px}}
.grid3{{display:grid;grid-template-columns:1fr 1fr 1fr;gap:18px;margin:18px 0}}
.grid2{{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin:18px 0}}
.card{{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:18px}}
.card h3{{font-size:0.8em;color:#94a3b8;text-transform:uppercase;letter-spacing:.05em;margin-bottom:8px}}
.card .big{{font-size:2.3em;font-weight:800}}
.gauge{{text-align:center}} .gauge .score{{font-size:3.6em;font-weight:900;line-height:1}}
.gauge .label{{font-weight:700;letter-spacing:.08em;margin-top:4px}}
table{{width:100%;border-collapse:collapse;font-size:0.85em}}
th{{background:#334155;color:#cbd5e1;font-weight:600;padding:9px 12px;text-align:left}}
td{{padding:7px 12px;border-bottom:1px solid #1e293b;vertical-align:top}}
tr:hover td{{background:#243049}}
.suspicious{{background:#3f0a0a !important}} .suspicious td{{border-bottom:1px solid #7f1d1d}}
.pill{{display:inline-block;padding:2px 9px;border-radius:12px;font-size:0.72em;font-weight:700}}
.ok{{background:#16a34a;color:#fff}} .miss{{background:#475569;color:#cbd5e1}} .failp{{background:#dc2626;color:#fff}}
.mitre-tag{{display:inline-block;background:#1d4ed8;color:#bfdbfe;padding:1px 6px;border-radius:4px;font-size:0.7em;margin:1px}}
.coc{{font-family:'Courier New',monospace;font-size:0.8em;background:#0b1120;padding:16px;border-radius:8px;border:1px solid #334155;white-space:pre-wrap}}
.kv{{display:grid;grid-template-columns:180px 1fr;gap:4px 16px;font-size:0.88em}}
.kv div:nth-child(odd){{color:#94a3b8}}
footer{{background:#15233b;border-top:1px solid #334155;padding:20px 0;margin-top:40px;text-align:center;color:#64748b;font-size:0.8em}}
footer strong{{color:#94a3b8}}
@media print{{body{{background:#fff;color:#000}} .card,.coc{{background:#f8fafc;border:1px solid #ccc}} th{{background:#e2e8f0;color:#000}}}}
</style></head><body>
<div class="banner">RESTRICTED &middot; FORENSIC EVIDENCE &middot; HANDLE PER CASE PROTOCOL &middot; NOT FOR DISTRIBUTION</div>
<header><div class="container">{logo}
  <h1>Incident Response Report</h1>
  <div class="sub">Case <strong>{html.escape(case_num)}</strong> &nbsp;|&nbsp; Investigator <strong>{html.escape(investigator)}</strong>
  &nbsp;|&nbsp; Host <strong>{html.escape(coc.get('hostname','?'))}</strong> &nbsp;|&nbsp; Generated <strong>{now_str}</strong></div>
</div></header>
<div class="container">''')

# ---- Executive Summary ----
rc = risk_color(overall_risk)
critical_count = sum(1 for f in all_findings if f.get('severity')=='critical')
high_count     = sum(1 for f in all_findings if f.get('severity')=='high')
medium_count   = sum(1 for f in all_findings if f.get('severity')=='medium')
H.append(f'''<div class="section" id="summary"><h2>Key Figures</h2>
<div class="grid3">
  <div class="card gauge"><h3>Overall Risk</h3>
    <div class="score" style="color:{rc}">{overall_risk}<span style="font-size:0.35em">/100</span></div>
    <div class="label" style="color:{rc}">{risk_label(overall_risk)}</div></div>
  <div class="card"><h3>Findings</h3><div class="big">{total_items}</div>
    <p style="color:#94a3b8;font-size:0.85em">{total_suspicious} flagged suspicious</p></div>
  <div class="card"><h3>Severity</h3>
    <p>Critical: <strong style="color:#dc2626">{critical_count}</strong></p>
    <p>High: <strong style="color:#ea580c">{high_count}</strong></p>
    <p>Medium: <strong style="color:#d97706">{medium_count}</strong></p></div>
</div>
<div class="grid3">
  <div class="card"><h3>Collectors Succeeded</h3><div class="big" style="color:#16a34a">{collected}</div></div>
  <div class="card"><h3>Collectors Failed</h3><div class="big" style="color:{'#dc2626' if failed else '#475569'}">{failed}</div></div>
  <div class="card"><h3>MITRE Techniques</h3><div class="big">{len(mitre_map)}</div></div>
</div></div>''')

# ---- What happened, what to do next (same rules as hawk.sh summary) ----
try:
    sys.path.insert(0, os.path.join(os.environ['DFIR_SCRIPT_DIR'], 'Tools'))
    import hawk_core
    _case = next(c for c in hawk_core.load(evidence_dir) if c['tool'] == 'Linux DFIR Toolkit')
    _a = hawk_core.analyse(_case)
    H.append('<style>#brief .mut{color:#94a3b8;font-size:0.85em}#brief ul{padding-left:20px}#brief li{margin:6px 0}#brief h3{margin:18px 0 6px}'
             '#brief .b{padding:2px 7px;border-radius:4px;font-size:0.72em;font-weight:700;color:#fff;background:#475569}'
             '#brief .critical{background:#dc2626}#brief .high{background:#ea580c}#brief .medium{background:#b45309}</style>'
             '<div class="section" id="brief"><h2>What Happened</h2><div class="card">'
             f'<p style="font-size:1.15em;font-weight:600">{html.escape(_a["headline"])}</p>'
             f'<p class="mut">How sure: {html.escape(_a["confidence"])}</p>' + hawk_core.briefing_html(_a) +
             '<p class="mut">Written by rules in the toolkit from the findings below. A person must confirm it '
             'before it is used. For event times see the Forensic Timeline.</p></div></div>')
except Exception as exc:
    H.append(f'<div class="section"><h2>What Happened</h2><div class="card"><p>This page could not be made: '
             f'{html.escape(str(exc))}. The findings below are complete.</p></div></div>')

# ---- Collection Status ----
H.append('<div class="section" id="status"><h2>Collection Status</h2>')
if _items:
    _names = {'Collected': 'COLLECTED', 'Partly': 'PARTLY', 'Failed': 'FAILED', 'NotStarted': 'NOT STARTED', 'Skipped': 'SKIPPED', 'NotHere': 'NOT ON THIS COMPUTER'}
    H.append('<table><tr><th>Item</th><th>Status</th><th>Why</th></tr>')
    for i in _items:
        why = ' '.join(str(r.get('text', '')) for r in i.get('reasons') or [] if r.get('kind') in ('fail', 'part', 'here'))
        H.append(f'<tr><td>{html.escape(str(i.get("name", "")))}</td><td><span class="pill {"ok" if i.get("status") == "Collected" else "miss"}">'
                 f'{html.escape(_names.get(i.get("status"), str(i.get("status"))))}</span></td><td>{html.escape(why)}</td></tr>')
    H.append('</table><p style="color:#94a3b8;font-size:0.82em;margin-top:8px">The file COLLECTION_REPORT_*.html also says what to do about each gap.</p></div>')
else:
    H.append('<table><tr><th>Collector</th><th>Status</th><th>Items</th><th>Suspicious</th><th>Risk</th></tr>')
    for friendly, st, items, susp, risk in status_rows:
        if st == 'COLLECTED':
            pill = '<span class="pill ok">COLLECTED</span>'
        else:
            pill = '<span class="pill miss">NOT COLLECTED</span>'
        rk = f'<span style="color:{risk_color(risk)}">{risk}</span>' if isinstance(risk,int) else risk
        H.append(f'<tr><td>{html.escape(friendly)}</td><td>{pill}</td><td>{items}</td><td>{susp}</td><td>{rk}</td></tr>')
    H.append('</table>')
    if failed:
        H.append(f'<p style="color:#fca5a5;margin-top:10px">{failed} collector(s) reported a failure in the collection manifest. '
                 'Review the COLLECTION_MANIFEST and re-run failed collectors (often a privilege or missing-tool issue).</p>')
    H.append('<p style="color:#94a3b8;font-size:0.82em;margin-top:8px">'
             '&quot;NOT COLLECTED&quot; means the collector was not selected, the subsystem is absent on this host, '
             'or it requires options/privileges not provided. This is expected, not necessarily an error.</p></div>')

# ---- Host & System Information ----
if host_info:
    H.append('<div class="section" id="host"><h2>Host &amp; System Information</h2><div class="card"><div class="kv">')
    for k in ['Hostname','Distribution','Kernel','Hardware','Uptime']:
        if host_info.get(k):
            H.append(f'<div>{html.escape(k)}</div><div>{html.escape(str(host_info[k]))}</div>')
    H.append('</div></div></div>')

# ---- Chain of Custody ----
H.append('<div class="section" id="coc"><h2>Chain of Custody</h2><div class="coc">')
for k, v in coc.items():
    H.append(f'{html.escape(str(k)):<24}: {html.escape(str(v))}\n')
H.append('</div>')
# What the tool can state, what running it changed, and room for the people who
# handled the evidence. A program cannot vouch for the last part.
H.append('''<p style="margin:14px 0 6px"><strong>What this record shows.</strong> Every evidence file was
hashed (SHA256) when it was written, so a later change can be detected. It is designed to support a chain of
custody. It does not replace one: who held the evidence, where, and when must be written down by people.</p>
<p style="margin:6px 0"><strong>What the collection itself changes.</strong> The toolkit does not edit or delete
files on the machine it examines, but a running machine is never left exactly as it was: the collector starts
processes and uses memory, reading files can update their last-access times, commands can add entries to system
logs, and the evidence is written to the output folder. If that folder is on the examined disk, it can overwrite
deleted data.</p>
<table><tr><th>Step</th><th>Name</th><th>Date and time (UTC)</th><th>Signature</th></tr>''')
for _step in ('Collected by', 'Handed over to', 'Checked by'):
    H.append(f'<tr><td>{_step}</td><td style="height:30px"></td><td></td><td></td></tr>')
H.append('</table></div>')

# ---- MITRE ATT&CK Heatmap ----
if mitre_map:
    H.append('<div class="section" id="mitre"><h2>MITRE ATT&amp;CK Technique Heatmap</h2><div style="display:flex;flex-wrap:wrap;gap:8px;padding:8px 0">')
    for tech, cnt in sorted(mitre_map.items(), key=lambda x:-x[1]):
        inten = min(220, 60+cnt*35)
        H.append(f'<div style="background:rgb({inten},{max(20,90-cnt*15)},30);color:#fff;padding:6px 11px;border-radius:6px;font-size:0.8em;font-weight:700">'
                 f'{html.escape(tech)} <span style="opacity:.8">x{cnt}</span></div>')
    H.append('</div></div>')

# ---- Correlation Highlights ----
# An indicator (IP or file path) that appears in SUSPICIOUS findings from more
# than one collector is high-confidence -- it links separate observations into
# a single incident (e.g. a /tmp binary flagged by files AND running in
# processes AND beaconing in network). Surface these first.
import re as _re
_ip_re = _re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b')
_path_re = _re.compile(r'/(?:tmp|dev/shm|var/tmp|home|root|var/www|opt)/[A-Za-z0-9._/\-]{2,}')
_ind = {}   # indicator -> set of collectors
for f in all_findings:
    if not f.get('is_suspicious'):
        continue
    coll = f.get('category', '?')
    blob = f.get('description', '') + ' ' + json.dumps(f.get('data', {}))
    for m in set(_ip_re.findall(blob)):
        if m.split('.')[0] in ('127', '0', '255'):
            continue
        _ind.setdefault(('ip', m), set()).add(coll)
    for m in set(_path_re.findall(blob)):
        _ind.setdefault(('path', m), set()).add(coll)
_correlated = sorted([(k, v) for k, v in _ind.items() if len(v) >= 2],
                     key=lambda x: -len(x[1]))
if _correlated:
    H.append('<div class="section" id="correlation"><h2>Correlation Highlights</h2>'
             '<p style="color:#94a3b8;font-size:0.9em">Indicators seen in suspicious findings '
             'from two or more collectors -- these link separate observations into a single, '
             'higher-confidence incident.</p>'
             '<table><tr><th>Type</th><th>Indicator</th><th>Seen by collectors</th></tr>')
    for (typ, val), colls in _correlated[:40]:
        H.append(f'<tr class="suspicious"><td>{html.escape(typ.upper())}</td>'
                 f'<td style="font-family:monospace">{html.escape(val)}</td>'
                 f'<td>{html.escape(", ".join(sorted(colls)))}</td></tr>')
    H.append('</table></div>')

def when_cell(f):
    t = str(f.get('event_time') or '')
    if not t:
        return '<span style="color:#94a3b8">not known</span>'
    kind = str(f.get('event_time_kind') or '')
    return html.escape(t[:19].replace('T', ' ')) + ('<div style="color:#94a3b8;font-size:0.85em">%s</div>' % html.escape(kind) if kind != 'event' else '')

# ---- Suspicious Findings ----
order = ['critical','high','medium','low','info']
susp = [f for f in all_findings if f.get('is_suspicious')]
if susp:
    H.append('<div class="section" id="suspicious"><h2>Suspicious Findings</h2><table>'
             '<tr><th>ID</th><th>Severity</th><th>Category</th><th>Description</th><th>When (UTC)</th><th>MITRE</th></tr>')
    for f in sorted(susp, key=lambda x: order.index(x.get('severity','info')) if x.get('severity','info') in order else 5):
        tags = ''.join(f'<span class="mitre-tag">{html.escape(t)}</span>' for t in f.get('mitre_techniques',[]))
        H.append(f'<tr class="suspicious"><td>{html.escape(f.get("id","?"))}</td><td>{sev_badge(f.get("severity","info"))}</td>'
                 f'<td>{html.escape(f.get("category","?"))}/{html.escape(f.get("subcategory","?"))}</td>'
                 f'<td>{html.escape(f.get("description",""))}</td><td>{when_cell(f)}</td><td>{tags}</td></tr>')
    H.append('</table><p style="color:#94a3b8;font-size:0.82em">Only findings with a known event time show one. '
             '"File last changed" is the last change of the file or its rights, which can be later than the attack.</p></div>')
else:
    H.append('<div class="section"><h2>Suspicious Findings</h2><div class="card">'
             'No suspicious indicators were flagged in this collection.</div></div>')

# ---- Log Collection Status (from 16_logcollect log_source_status finding) ----
_log_status = None
lc = collectors.get('logcollect')
if lc:
    for f in lc.get('findings', []):
        if f.get('subcategory') == 'log_source_status':
            _log_status = f.get('data', {})
            break
if _log_status and _log_status.get('sources'):
    coll = _log_status.get('collected', 0)
    unr  = _log_status.get('unreadable', 0)
    absent = _log_status.get('absent', 0)
    H.append('<div class="section" id="logstatus"><h2>Log Collection Status</h2>')
    H.append(f'<p style="color:#94a3b8;font-size:0.9em">'
             f'<strong style="color:#16a34a">{coll} collected</strong> &middot; '
             f'<strong style="color:{"#dc2626" if unr else "#475569"}">{unr} unreadable (failed)</strong> &middot; '
             f'<strong style="color:#64748b">{absent} absent / not present on host</strong></p>')
    H.append('<table><tr><th>Log source</th><th>Status</th><th>Size (bytes)</th></tr>')
    _badge = {
        'COLLECTED':  '<span class="pill ok">COLLECTED</span>',
        'UNREADABLE': '<span class="pill failp">UNREADABLE</span>',
        'ABSENT':     '<span class="pill miss">ABSENT</span>',
    }
    for entry in _log_status['sources'].split(';'):
        if not entry: continue
        parts = entry.split('|')
        if len(parts) < 3: continue
        path, st, sz = parts[0], parts[1], parts[2]
        pill = _badge.get(st, html.escape(st))
        H.append(f'<tr><td>{html.escape(path)}</td><td>{pill}</td>'
                 f'<td>{html.escape(sz) if st=="COLLECTED" else "-"}</td></tr>')
    H.append('</table>')
    if unr:
        H.append('<p style="color:#fca5a5;font-size:0.85em;margin-top:8px">'
                 'UNREADABLE sources were present but not accessible -- usually a privilege '
                 'issue. Re-run as root for complete log capture.</p>')
    H.append('<p style="color:#94a3b8;font-size:0.82em;margin-top:6px">'
             'The complete /var/log tree (including rotated and compressed logs) is also '
             'preserved as a hashed archive under RawLogs_&lt;case&gt;/.</p></div>')

# ---- Forensic Timeline (from TIMELINE_<case>_<ts>.json) ----
timeline_events = []
for tf in sorted(glob.glob(os.path.join(evidence_dir, 'TIMELINE_*.json'))):
    try:
        tdata = json.load(open(tf, errors='replace'))
        timeline_events = tdata.get('events', [])
    except Exception:
        pass
if timeline_events:
    total_ev = len(timeline_events)
    susp_ev = [e for e in timeline_events if e.get('is_suspicious')]
    # Chronological; interactive client-side search/filter over a larger cap.
    shown = sorted(timeline_events, key=lambda e: e.get('timestamp',''))
    CAP = 2000
    H.append('<div class="section" id="timeline"><h2>Forensic Timeline</h2>')
    H.append(f'<p style="color:#94a3b8;font-size:0.9em">{total_ev} events across all collectors '
             f'({len(susp_ev)} suspicious). Where no event time is known, the row shows when the collector saw it and says so. Times are UTC (see chain of custody for clock-sync status). '
             f'{"Showing first "+str(CAP)+" chronologically." if total_ev>CAP else ""}</p>')
    # Interactive controls (vanilla JS, no external dependencies -- air-gapped safe)
    H.append(
        '<div class="tl-controls" style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:10px 0">'
        '<input id="tlSearch" type="text" placeholder="Search timeline (text, collector, MITRE, path, IP)..." '
        'style="flex:1;min-width:240px;padding:8px 10px;background:#0f172a;border:1px solid #334155;'
        'border-radius:6px;color:#e2e8f0;font-size:0.9em">'
        '<span style="color:#94a3b8;font-size:0.85em">Severity:</span>'
        '<button class="tl-filter tl-active" data-sev="all" onclick="tlFilter(this)">All</button>'
        '<button class="tl-filter" data-sev="critical" onclick="tlFilter(this)">Critical</button>'
        '<button class="tl-filter" data-sev="high" onclick="tlFilter(this)">High</button>'
        '<button class="tl-filter" data-sev="medium" onclick="tlFilter(this)">Medium</button>'
        '<button class="tl-filter" data-sev="suspicious" onclick="tlFilter(this)">Suspicious only</button>'
        '<button class="tl-filter" onclick="tlExportCsv()">Export CSV</button>'
        '<span id="tlCount" style="color:#64748b;font-size:0.82em;margin-left:auto"></span>'
        '</div>'
        '<style>.tl-filter{padding:6px 12px;background:#1e293b;border:1px solid #334155;border-radius:6px;'
        'color:#cbd5e1;font-size:0.82em;cursor:pointer}.tl-filter:hover{background:#334155}'
        '.tl-active{background:#2563eb;border-color:#2563eb;color:#fff}'
        '#tlTable tr.tl-hidden{display:none}</style>')
    H.append('<table id="tlTable"><thead><tr><th>Timestamp (UTC)</th><th>Severity</th><th>Collector</th>'
             '<th>Event</th><th>MITRE</th></tr></thead><tbody>')
    for e in shown[:CAP]:
        sev = str(e.get('severity','info'))
        susp = '1' if e.get('is_suspicious') else '0'
        cls = ' class="suspicious"' if e.get('is_suspicious') else ''
        tags = ''.join(f'<span class="mitre-tag">{html.escape(t)}</span>' for t in e.get('mitre',[]))
        # data-* attributes drive client-side filtering; data-text is the search haystack
        hay = html.escape((str(e.get('timestamp',''))+' '+str(e.get('collector',''))+' '+
                           str(e.get('description',''))+' '+' '.join(e.get('mitre',[]))).lower())
        H.append(f'<tr{cls} data-sev="{html.escape(sev)}" data-susp="{susp}" data-text="{hay}">'
                 f'<td style="font-family:monospace;font-size:0.8em">{html.escape(str(e.get("timestamp","")))}'
                 f'<div style="color:#94a3b8">{html.escape("" if e.get("time_kind") in (None, "event") else str(e.get("time_kind")))}</div></td>'
                 f'<td>{sev_badge(sev)}</td>'
                 f'<td>{html.escape(str(e.get("collector","")))}</td>'
                 f'<td>{html.escape(str(e.get("description",""))[:200])}</td>'
                 f'<td>{tags}</td></tr>')
    H.append('</tbody></table>')
    # Filtering + CSV export logic (self-contained)
    H.append(
        '<script>(function(){'
        'var sev="all";'
        'function apply(){'
        'var q=(document.getElementById("tlSearch").value||"").toLowerCase();'
        'var rows=document.querySelectorAll("#tlTable tbody tr");var shown=0;'
        'rows.forEach(function(r){'
        'var okS=(sev==="all")||(sev==="suspicious"?r.getAttribute("data-susp")==="1":r.getAttribute("data-sev")===sev);'
        'var okQ=!q||(r.getAttribute("data-text")||"").indexOf(q)>-1;'
        'if(okS&&okQ){r.classList.remove("tl-hidden");shown++;}else{r.classList.add("tl-hidden");}});'
        'var c=document.getElementById("tlCount");if(c)c.textContent=shown+" of "+rows.length+" events shown";}'
        'window.tlFilter=function(btn){sev=btn.getAttribute("data-sev")||sev;'
        'if(btn.hasAttribute("data-sev")){document.querySelectorAll(".tl-filter[data-sev]").forEach(function(b){b.classList.remove("tl-active");});btn.classList.add("tl-active");}'
        'apply();};'
        'window.tlExportCsv=function(){'
        'var rows=document.querySelectorAll("#tlTable tbody tr");var out=["Timestamp,Severity,Collector,Event,MITRE"];'
        'rows.forEach(function(r){if(r.classList.contains("tl-hidden"))return;'
        'var c=r.querySelectorAll("td");var f=[];for(var i=0;i<c.length;i++){'
        'var t=(c[i].innerText||"").replace(/"/g,\'""\').replace(/\\s+/g," ").trim();f.push(\'"\'+t+\'"\');}'
        'out.push(f.join(","));});'
        'var blob=new Blob([out.join("\\n")],{type:"text/csv"});var a=document.createElement("a");'
        'a.href=URL.createObjectURL(blob);a.download="timeline_export.csv";a.click();};'
        'var s=document.getElementById("tlSearch");if(s)s.addEventListener("input",apply);apply();'
        '})();</script>')
    H.append('</div>')

# ---- Threat Intelligence Enrichment (from IOC_<case>.json, if VT was run) ----
vt = None
for jf in sorted(glob.glob(os.path.join(evidence_dir, 'IOC_*.json'))):
    try:
        idata = json.load(open(jf, errors='replace'))
        vt = idata.get('enrichment')
    except Exception:
        pass
if vt and vt.get('performed'):
    results = vt.get('results', [])
    flagged = [r for r in results if r.get('malicious', 0) > 0]
    H.append('<div class="section" id="threatintel"><h2>Threat Intelligence Enrichment</h2>')
    H.append(f'<p style="color:#94a3b8;font-size:0.9em">VirusTotal: {vt.get("looked_up",0)} indicator(s) looked up, '
             f'<span style="color:#f87171">{len(flagged)} flagged malicious</span>. '
             f'Enrichment is advisory intelligence, not evidence.</p>')
    if results:
        H.append('<table><tr><th>Indicator</th><th>Type</th><th>Malicious</th><th>Suspicious</th>'
                 '<th>Reputation</th><th>Name / Note</th></tr>')
        for r in sorted(results, key=lambda x: x.get('malicious',0), reverse=True):
            mal = r.get('malicious', 0)
            cls = ' class="suspicious"' if mal > 0 else ''
            note = html.escape(str(r.get('name', r.get('detail', ''))))[:80]
            H.append(f'<tr{cls}><td style="font-family:monospace;font-size:0.8em">{html.escape(str(r.get("indicator","")))}</td>'
                     f'<td>{html.escape(str(r.get("kind","")))}</td>'
                     f'<td style="color:{"#f87171" if mal>0 else "#94a3b8"}">{mal}</td>'
                     f'<td>{r.get("suspicious",0)}</td>'
                     f'<td>{html.escape(str(r.get("reputation","")))}</td>'
                     f'<td>{note}</td></tr>')
        H.append('</table>')
    H.append('</div>')

# ---- Per-Collector Detail ----
H.append('<div class="section" id="detail"><h2>Collector Detail</h2>')
for name, friendly in ROSTER:
    if name not in collectors: continue
    cdata = collectors[name]; s = cdata.get('summary', {})
    H.append(f'<div class="card" style="margin-bottom:16px"><h3 style="color:#f1f5f9;font-size:0.95em">'
             f'{html.escape(friendly)} &nbsp;&middot;&nbsp; Risk <span style="color:{risk_color(s.get("risk_score",0))}">{s.get("risk_score",0)}</span>'
             f' &nbsp;&middot;&nbsp; {s.get("total_items",0)} items &nbsp;&middot;&nbsp; {s.get("suspicious_count",0)} suspicious</h3>')
    H.append('<table><tr><th>ID</th><th>Subcategory</th><th>Severity</th><th>Description</th><th>MITRE</th></tr>')
    for f in cdata.get('findings', []):
        cls = ' class="suspicious"' if f.get('is_suspicious') else ''
        tags = ''.join(f'<span class="mitre-tag">{html.escape(t)}</span>' for t in f.get('mitre_techniques',[]))
        H.append(f'<tr{cls}><td>{html.escape(f.get("id","?"))}</td><td>{html.escape(f.get("subcategory","?"))}</td>'
                 f'<td>{sev_badge(f.get("severity","info"))}</td><td>{html.escape(f.get("description",""))}</td><td>{tags}</td></tr>')
    H.append('</table></div>')
H.append('</div>')

# ---- Evidence File Inventory (with SHA256) ----
# Recurse the whole evidence tree so ALL artifacts are listed -- including the
# /var/log archive (RawLogs_), packet capture (PCAP_), RAM image (RAM_), and
# preserved malware (Artifacts_) that live in subdirectories. Very large raw
# images are listed with size but hashed lazily (skip-hash above a threshold to
# keep report generation fast; their own collector JSON already records a hash).
HASH_LIMIT = 256 * 1024 * 1024   # 256 MB
inv_rows = []
for root, dirs, files in os.walk(evidence_dir):
    for name in files:
        fp = os.path.join(root, name)
        if fp.endswith('.html'):
            continue
        rel = os.path.relpath(fp, evidence_dir)
        try:
            sz = os.path.getsize(fp)
            if sz <= HASH_LIMIT:
                h = hashlib.sha256(open(fp, 'rb').read()).hexdigest()
            else:
                h = 'not-hashed-here (large; hash in collector JSON)'
        except Exception:
            sz = 0; h = 'unavailable'
        inv_rows.append((rel, sz, h))
inv_rows.sort()
H.append(f'<div class="section" id="evidence"><h2>Evidence File Inventory</h2>'
         f'<p style="color:#94a3b8;font-size:0.85em">{len(inv_rows)} files preserved in the evidence set (recursive).</p>'
         '<table><tr><th>File (relative path)</th><th>Size (bytes)</th><th>SHA256</th></tr>')
for rel, sz, h in inv_rows:
    H.append(f'<tr><td>{html.escape(rel)}</td><td>{sz}</td>'
             f'<td style="font-family:monospace;font-size:0.72em">{html.escape(h)}</td></tr>')
H.append('</table></div>')

# ---- Footer (author credit: Subash J only) ----
H.append(f'''<footer><div class="container">
  <strong>Linux DFIR Toolkit v{html.escape(tool_version)}</strong> &nbsp;|&nbsp; Developed by <a href="https://subashjaganathan.github.io/" target="_blank" rel="noopener noreferrer" style="color:inherit">Subash J</a><br>
  Method follows guidance in: RFC 3227 &middot; NIST SP 800-86 &middot; MITRE ATT&amp;CK (not a certification)<br>
  Report generated {now_str} &nbsp;|&nbsp; Case {html.escape(case_num)}<br>
  <span style="color:#475569">This report was generated by a program and has not been reviewed by a person unless signed above. Handle as case evidence.</span>
</div></footer></div></body></html>''')

report_path = os.path.join(evidence_dir, f'IR_Report_{case_num}_{datetime.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")}.html')
with open(report_path, 'w', encoding='utf-8') as rf:
    rf.write(''.join(H))
print(report_path)
PYEOF

_written=$(ls -t "${DFIR_OUTPUT}"/IR_Report_*.html 2>/dev/null | head -1)
if [ -n "$_written" ]; then
    _hash=$(sha256_file "$_written")
    log_info "HTML report written: $_written"
    log_info "  SHA256: $_hash"
    printf '%s\n' "$_written"
else
    log_error "Report generation failed"
    exit 1
fi
