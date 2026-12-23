#!/usr/bin/env bash
# =============================================================================
# preserve_artifacts.sh - Suspicious Artifact Preservation
# Linux DFIR Toolkit v1.2.0
#
# Post-collection pass: reads every JSON evidence file, extracts the actual
# file paths that detection flagged as suspicious (webshells, /tmp executables,
# deleted-binary paths, unsigned kernel modules, rootkit tripwires, miner
# binaries), then PRESERVES those real files into Artifacts/ with:
#   - a read-only copy of each file (metadata preserved: timestamps, perms)
#   - per-file SHA256
#   - a preservation manifest (JSON) with chain of custody
#
# This captures the malware/evidence itself for later deep analysis (sandbox,
# reverse engineering, YARA, VirusTotal) -- not just its path.
#
# Read-only with respect to the SOURCE system (only copies out, never modifies).
# Requires: python3 or python (for robust JSON parsing)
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
    log_error "Python 3 required for artifact preservation -- skipping"
    exit 1
fi

_ARTIFACT_DIR="${DFIR_OUTPUT}/Artifacts_${DFIR_CASE}"
log_info "Preserving flagged artifacts into: $_ARTIFACT_DIR"

# Python extracts candidate paths from the JSON; bash does the actual copying
# (so file ops are visible/auditable and use the same hashing tooling).
_CANDIDATES=$("$_PY" -I - "$DFIR_OUTPUT" << 'PYEOF'
import os, sys, json, glob, re
ev_dir = sys.argv[1]
paths = set()
# Regex to pull absolute paths out of free-text descriptions
path_re = re.compile(r'/[A-Za-z0-9._/\-]{4,}')

def harvest(obj):
    """Recursively pull strings that look like file paths from a finding's data."""
    if isinstance(obj, dict):
        for v in obj.values():
            harvest(v)
    elif isinstance(obj, list):
        for v in obj:
            harvest(v)
    elif isinstance(obj, str):
        for m in path_re.findall(obj):
            # newline-delimited multi-path fields
            for p in obj.split('\n'):
                p = p.strip()
                if p.startswith('/'):
                    # strip trailing "(deleted)" and decorations
                    p = p.split(' (deleted)')[0].strip()
                    paths.add(p)
            paths.add(m)

for jf in glob.glob(os.path.join(ev_dir, '*.json')):
    base = os.path.basename(jf)
    if base.startswith(('IOC_', 'TIMELINE_', 'preservation_')):
        continue
    try:
        data = json.load(open(jf, errors='replace'))
    except Exception:
        continue
    for f in data.get('findings', []):
        if not f.get('is_suspicious'):
            continue
        # Only preserve from finding types that reference real files
        sub = f.get('subcategory', '')
        keep = any(k in sub for k in (
            'webshell', 'tmp_execution', 'executables_in_tmp', 'tmp_executable',
            'packed', 'deleted_binary', 'unsigned_module', 'rootkit',
            'miner', 'obfuscated', 'hidden_files', 'recent_elf', 'recent_system',
            'ld', 'authorized_key', 'shell_rc'))
        if not keep:
            continue
        harvest(f.get('data', {}))
        harvest(f.get('description', ''))

# Emit only paths that exist as regular files, de-duplicated
out = []
seen = set()
for p in sorted(paths):
    if p in seen:
        continue
    seen.add(p)
    # Skip obvious noise / our own evidence dir
    if ev_dir in p:
        continue
    if os.path.isfile(p):
        out.append(p)
print('\n'.join(out))
PYEOF
)

if [ -z "$_CANDIDATES" ]; then
    log_info "No preservable suspicious files were flagged. Nothing to preserve."
    exit 0
fi

mkdir -p "$_ARTIFACT_DIR" 2>/dev/null || {
    log_error "Cannot create artifact directory: $_ARTIFACT_DIR"
    exit 1
}

_manifest="${_ARTIFACT_DIR}/preservation_manifest_${DFIR_CASE}.json"
_count=0
_collected_at=$(iso_timestamp)

{
    printf '{\n'
    printf '  "preservation_type": "suspicious_artifacts",\n'
    printf '  "tool_version": "%s",\n' "$TOOLKIT_VERSION"
    printf '  "chain_of_custody": {\n'
    printf '    "case_number": "%s",\n' "$(json_escape "$DFIR_CASE")"
    printf '    "investigator": "%s",\n' "$(json_escape "$DFIR_INV")"
    printf '    "hostname": "%s",\n' "$(json_escape "$(hostname 2>/dev/null)")"
    printf '    "collected_at": "%s",\n' "$_collected_at"
    printf '    "note": "Read-only preservation. Source files copied, not modified."\n'
    printf '  },\n'
    printf '  "artifacts": [\n'
} > "$_manifest"

_first=1
while IFS= read -r _src; do
    [ -z "$_src" ] && continue
    [ -f "$_src" ] || continue
    [ -r "$_src" ] || { log_warn "Cannot read (skipped): $_src"; continue; }

    # Flatten source path into a safe filename, keep original path in manifest
    _safe=$(printf '%s' "$_src" | sed 's#^/##; s#/#__#g')
    _dest="${_ARTIFACT_DIR}/${_safe}"

    # cp -p preserves mode/ownership/timestamps (forensic metadata)
    if cp -p "$_src" "$_dest" 2>/dev/null; then
        _hash=$(sha256_file "$_dest")
        _size=$(stat_size "$_dest")
        _perms=$(stat_perms "$_src")
        _owner=$(stat_owner "$_src")
        _count=$((_count + 1))
        [ "$_first" = "1" ] && _first=0 || printf ',\n' >> "$_manifest"
        printf '    {"original_path":"%s","preserved_as":"%s","sha256":"%s","size_bytes":%s,"permissions":"%s","owner":"%s"}' \
            "$(json_escape "$_src")" "$(json_escape "$_safe")" \
            "$_hash" "${_size:-0}" "$(json_escape "$_perms")" "$(json_escape "$_owner")" \
            >> "$_manifest"
        log_susp "Preserved: $_src (sha256: ${_hash})"
    else
        log_warn "Copy failed (skipped): $_src"
    fi
done <<EOF
$_CANDIDATES
EOF

{
    printf '\n  ],\n'
    printf '  "total_preserved": %d\n' "$_count"
    printf '}\n'
} >> "$_manifest"

# Restrict artifact dir perms (these are live malware copies)
chmod -R go-rwx "$_ARTIFACT_DIR" 2>/dev/null || true

log_info "================================================================"
log_info "ARTIFACT PRESERVATION COMPLETE"
log_info "  Preserved : ${_count} suspicious file(s)"
log_info "  Location  : ${_ARTIFACT_DIR}"
log_info "  Manifest  : ${_manifest}"
log_info "  NOTE: artifacts may be LIVE MALWARE -- handle in isolation."
log_info "================================================================"

printf '%s\n' "$_manifest"
