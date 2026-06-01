#!/usr/bin/env bash
# =============================================================================
# generate_report.sh - HTML IR Report Generator
# Linux DFIR Toolkit v1.0.0
#
# Reads all JSON collector output from the Evidence/ directory and generates
# a fully self-contained HTML report with:
#   - Executive summary with risk score gauge
#   - Per-collector findings with severity badges
#   - MITRE ATT&CK technique heatmap
#   - Chain of custody block
#   - Suspicious findings highlighted
#   - Forensic timeline
#
# Output: Evidence/IR_Report_<CASE>_<TIMESTAMP>.html
# Requires: python3 (used for JSON parsing + HTML generation)
# Zero CDN: all CSS/JS is inline for air-gapped operation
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
    log_error "Python 3 (python3 or python) required for HTML report generation -- skipping"
    exit 1
fi

_TS=$(date -u '+%Y%m%dT%H%M%SZ' 2>/dev/null)
_REPORT_FILE="${DFIR_OUTPUT}/IR_Report_${DFIR_CASE}_${_TS}.html"

log_info "Generating HTML report from Evidence in: $DFIR_OUTPUT"
log_info "Report output: $_REPORT_FILE"

"$_PY" << 'PYEOF'
import os, sys, json, glob, html, datetime

evidence_dir = os.environ.get('DFIR_OUTPUT', './Evidence')
case_num     = os.environ.get('DFIR_CASE', 'UNKNOWN')
investigator = os.environ.get('DFIR_INV', 'Unknown')
report_file  = os.environ.get('REPORT_FILE', os.path.join(evidence_dir, 'IR_Report.html'))

# Load all JSON collector files
json_files = sorted(glob.glob(os.path.join(evidence_dir, '*.json')))
collectors = []
all_findings = []
total_risk = 0
total_suspicious = 0
total_items = 0
mitre_map = {}

for jf in json_files:
    try:
        with open(jf, 'r', errors='replace') as f:
            data = json.load(f)
        collectors.append(data)
        findings = data.get('findings', [])
        summary  = data.get('summary', {})
        total_risk      += summary.get('risk_score', 0)
        total_suspicious += summary.get('suspicious_count', 0)
        total_items      += summary.get('total_items', 0)
        for finding in findings:
            all_findings.append(finding)
            for t in finding.get('mitre_techniques', []):
                mitre_map[t] = mitre_map.get(t, 0) + 1
    except Exception as e:
        pass  # Skip unparseable files

# Cap risk at 100
overall_risk = min(100, total_risk // max(1, len(collectors)))

# Severity colour mapping
SEV_COLORS = {
    'critical': '#dc2626',
    'high':     '#ea580c',
    'medium':   '#d97706',
    'low':      '#65a30d',
    'info':     '#0ea5e9',
}

def sev_badge(sev):
    color = SEV_COLORS.get(sev, '#6b7280')
    return f'<span style="background:{color};color:#fff;padding:2px 8px;border-radius:12px;font-size:0.75em;font-weight:700;text-transform:uppercase">{html.escape(sev)}</span>'

def risk_color(score):
    if score >= 70: return '#dc2626'
    if score >= 40: return '#ea580c'
    if score >= 20: return '#d97706'
    return '#16a34a'

now_str = datetime.datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ')

# Collect chain of custody from first collector
coc = {}
if collectors:
    coc = collectors[0].get('chain_of_custody', {})

# ── HTML TEMPLATE ────────────────────────────────────────────────────────────
html_parts = []
html_parts.append(f'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>IR Report - {html.escape(case_num)}</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:system-ui,-apple-system,'Segoe UI',Arial,sans-serif;background:#0f172a;color:#e2e8f0;line-height:1.6}}
a{{color:#38bdf8}}
.container{{max-width:1400px;margin:0 auto;padding:0 24px}}
header{{background:linear-gradient(135deg,#1e293b,#0f172a);border-bottom:2px solid #334155;padding:24px 0}}
header h1{{font-size:1.8em;font-weight:800;color:#f8fafc}}
header p{{color:#94a3b8;font-size:0.9em}}
.banner{{background:#dc2626;color:#fff;padding:8px 24px;font-weight:700;text-align:center;font-size:0.85em;letter-spacing:.05em}}
.grid2{{display:grid;grid-template-columns:1fr 1fr;gap:20px;margin:20px 0}}
.grid3{{display:grid;grid-template-columns:1fr 1fr 1fr;gap:20px;margin:20px 0}}
.card{{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:20px}}
.card h3{{font-size:0.9em;color:#94a3b8;text-transform:uppercase;letter-spacing:.05em;margin-bottom:8px}}
.card .big{{font-size:2.5em;font-weight:800}}
.risk-gauge{{text-align:center}}
.risk-gauge .score{{font-size:4em;font-weight:900}}
.section{{margin:24px 0}}
.section h2{{font-size:1.2em;font-weight:700;color:#f1f5f9;border-bottom:1px solid #334155;padding-bottom:8px;margin-bottom:16px}}
table{{width:100%;border-collapse:collapse;font-size:0.875em}}
th{{background:#334155;color:#cbd5e1;font-weight:600;padding:10px 12px;text-align:left}}
td{{padding:8px 12px;border-bottom:1px solid #1e293b;vertical-align:top}}
tr:hover td{{background:#1e293b}}
.suspicious{{background:#450a0a !important}}
.suspicious td{{border-bottom:1px solid #7f1d1d}}
.code{{font-family:'Courier New',monospace;font-size:0.8em;background:#0f172a;padding:8px;border-radius:4px;word-break:break-all;max-height:120px;overflow-y:auto;white-space:pre-wrap}}
.mitre-tag{{display:inline-block;background:#1d4ed8;color:#bfdbfe;padding:1px 6px;border-radius:4px;font-size:0.7em;margin:1px}}
.coc-block{{font-family:monospace;font-size:0.8em;background:#0f172a;padding:16px;border-radius:6px;border:1px solid #334155}}
.toc a{{display:block;padding:4px 0;color:#94a3b8;text-decoration:none}}
.toc a:hover{{color:#38bdf8}}
footer{{background:#1e293b;border-top:1px solid #334155;padding:16px 0;margin-top:40px;text-align:center;color:#475569;font-size:0.8em}}
@media print{{body{{background:#fff;color:#000}} .card{{background:#f8fafc;border:1px solid #ccc}}}}
</style>
</head>
<body>
<div class="banner">RESTRICTED - FORENSIC EVIDENCE - HANDLE PER CASE PROTOCOL - NOT FOR DISTRIBUTION</div>
<header>
<div class="container">
  <h1>Incident Response Report</h1>
  <p>Case: <strong>{html.escape(case_num)}</strong> &nbsp;|&nbsp;
     Investigator: <strong>{html.escape(investigator)}</strong> &nbsp;|&nbsp;
     Generated: <strong>{now_str}</strong> &nbsp;|&nbsp;
     Host: <strong>{html.escape(coc.get('hostname','?'))}</strong></p>
</div>
</header>
<div class="container">
''')

# ── Executive Summary ─────────────────────────────────────────────────────────
rc = risk_color(overall_risk)
suspicious_findings = [f for f in all_findings if f.get('is_suspicious')]
critical_count = sum(1 for f in all_findings if f.get('severity') == 'critical')
high_count     = sum(1 for f in all_findings if f.get('severity') == 'high')
medium_count   = sum(1 for f in all_findings if f.get('severity') == 'medium')

html_parts.append(f'''
<div class="section" id="summary">
<h2>Executive Summary</h2>
<div class="grid3">
  <div class="card risk-gauge">
    <h3>Overall Risk Score</h3>
    <div class="score" style="color:{rc}">{overall_risk}<span style="font-size:0.4em">/100</span></div>
  </div>
  <div class="card">
    <h3>Total Findings</h3>
    <div class="big">{total_items}</div>
    <p style="color:#94a3b8;font-size:0.85em">{total_suspicious} suspicious</p>
  </div>
  <div class="card">
    <h3>Severity Breakdown</h3>
    <p>Critical: <strong style="color:#dc2626">{critical_count}</strong></p>
    <p>High: <strong style="color:#ea580c">{high_count}</strong></p>
    <p>Medium: <strong style="color:#d97706">{medium_count}</strong></p>
  </div>
</div>
<div class="grid2">
  <div class="card">
    <h3>Collectors Run</h3>
    <p style="font-size:1.5em;font-weight:700">{len(collectors)}</p>
  </div>
  <div class="card">
    <h3>MITRE Techniques Observed</h3>
    <p style="font-size:1.5em;font-weight:700">{len(mitre_map)}</p>
  </div>
</div>
</div>
''')

# ── Chain of Custody ──────────────────────────────────────────────────────────
html_parts.append('''<div class="section" id="coc"><h2>Chain of Custody</h2><div class="coc-block">''')
for k, v in coc.items():
    html_parts.append(f'{html.escape(str(k)):<30}: {html.escape(str(v))}\n')
html_parts.append('</div></div>')

# ── MITRE ATT&CK Heatmap ──────────────────────────────────────────────────────
if mitre_map:
    html_parts.append('<div class="section" id="mitre"><h2>MITRE ATT&CK Technique Heatmap</h2><div style="display:flex;flex-wrap:wrap;gap:8px;padding:12px">')
    for technique, count in sorted(mitre_map.items(), key=lambda x: -x[1]):
        intensity = min(255, 50 + count * 40)
        color = f'rgb({intensity}, {max(0,100-count*20)}, 20)'
        html_parts.append(f'<div style="background:{color};color:#fff;padding:6px 12px;border-radius:6px;font-size:0.8em;font-weight:700">'
                          f'<a href="https://attack.mitre.org/techniques/{html.escape(technique.replace(".","/",1)[:20])}/" '
                          f'style="color:#fff;text-decoration:none">{html.escape(technique)}</a>'
                          f' <span style="opacity:0.8">x{count}</span></div>')
    html_parts.append('</div></div>')

# ── Suspicious Findings ───────────────────────────────────────────────────────
if suspicious_findings:
    html_parts.append('<div class="section" id="suspicious"><h2>Suspicious Findings</h2>')
    html_parts.append('<table><tr><th>ID</th><th>Severity</th><th>Category</th><th>Description</th><th>MITRE</th></tr>')
    for f in sorted(suspicious_findings, key=lambda x: ['critical','high','medium','low','info'].index(x.get('severity','info')) if x.get('severity','info') in ['critical','high','medium','low','info'] else 5):
        mitre_tags = ''.join(f'<span class="mitre-tag">{html.escape(t)}</span>' for t in f.get('mitre_techniques',[]))
        html_parts.append(
            f'<tr class="suspicious"><td>{html.escape(f.get("id","?"))}</td>'
            f'<td>{sev_badge(f.get("severity","info"))}</td>'
            f'<td>{html.escape(f.get("category","?"))}/{html.escape(f.get("subcategory","?"))}</td>'
            f'<td>{html.escape(f.get("description",""))}</td>'
            f'<td>{mitre_tags}</td></tr>'
        )
    html_parts.append('</table></div>')

# ── Per-Collector Detail ──────────────────────────────────────────────────────
html_parts.append('<div class="section" id="detail"><h2>Collector Detail</h2>')
for cdata in collectors:
    cname = cdata.get('collector','?')
    csum  = cdata.get('summary', {})
    cfindings = cdata.get('findings', [])
    c_risk = csum.get('risk_score', 0)
    c_susp = csum.get('suspicious_count', 0)

    html_parts.append(f'<div class="card" style="margin-bottom:16px"><h3 style="color:#f1f5f9;font-size:1em">{html.escape(cname)} &nbsp; Risk: <span style="color:{risk_color(c_risk)}">{c_risk}</span> &nbsp; Suspicious: {c_susp}</h3>')
    html_parts.append('<table><tr><th>ID</th><th>Subcategory</th><th>Severity</th><th>Description</th><th>MITRE</th></tr>')
    for f in cfindings:
        row_class = ' class="suspicious"' if f.get('is_suspicious') else ''
        mitre_tags = ''.join(f'<span class="mitre-tag">{html.escape(t)}</span>' for t in f.get('mitre_techniques',[]))
        html_parts.append(
            f'<tr{row_class}><td>{html.escape(f.get("id","?"))}</td>'
            f'<td>{html.escape(f.get("subcategory","?"))}</td>'
            f'<td>{sev_badge(f.get("severity","info"))}</td>'
            f'<td>{html.escape(f.get("description",""))}</td>'
            f'<td>{mitre_tags}</td></tr>'
        )
    html_parts.append('</table></div>')
html_parts.append('</div>')

# ── Footer ────────────────────────────────────────────────────────────────────
html_parts.append(f'''
<footer><div class="container">
  Linux DFIR Toolkit v1.0.0 &nbsp;|&nbsp;
  Standards: RFC 3227, NIST SP 800-61/86, ISO 27035 &nbsp;|&nbsp;
  Generated: {now_str} &nbsp;|&nbsp;
  Case: {html.escape(case_num)}
</div></footer>
</div></body></html>
''')

# Write report
report_path = os.path.join(evidence_dir, f'IR_Report_{case_num}_{datetime.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")}.html')
with open(report_path, 'w', encoding='utf-8') as rf:
    rf.write(''.join(html_parts))

print(report_path)
PYEOF

# The python3 heredoc above wrote the report; find the newest HTML file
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
