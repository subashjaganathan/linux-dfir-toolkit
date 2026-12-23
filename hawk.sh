#!/usr/bin/env bash
# =============================================================================
# hawk.sh - Explain, question and compare finished collections (Linux DFIR Toolkit)
#
#   ./hawk.sh summary EVIDENCE_DIR             plain-language result and next steps
#   ./hawk.sh ask "How did they get in?" EVIDENCE_DIR
#   ./hawk.sh compare OLD_DIR NEW_DIR          what changed between two collections
#   ./hawk.sh platform CASES_DIR -o all.html   one page for all machines
#   ./hawk.sh ui CASES_DIR                     easy web page, this computer only
#   ./hawk.sh mcp --root CASES_DIR             read-only server for AI assistants
#
# Offline, unless you add --ai to summary or ask. Works with Windows DFIR Toolkit
# evidence and Hawk Malware Scan reports too. Needs Python 3.6 or newer.
# =============================================================================
set -u
_here="$(cd "$(dirname "$0")" && pwd)"
for _py in python3 python; do
    if command -v "$_py" >/dev/null 2>&1 && "$_py" -I -c 'import sys; sys.exit(sys.version_info < (3, 6))' 2>/dev/null; then
        exec "$_py" -I "${_here}/Tools/hawk_core.py" "$@"
    fi
done
echo "[ERROR] hawk.sh needs Python 3.6 or newer. Copy the evidence to a computer that has it." >&2
exit 1
