#!/usr/bin/env bash
# =============================================================================
# hawk.sh - Explain, question and compare finished collections (Linux DFIR Toolkit)
#
#   ./hawk.sh summary EVIDENCE_DIR             plain-language result and next steps
#   ./hawk.sh ask "How did they get in?" EVIDENCE_DIR
#   ./hawk.sh compare OLD_DIR NEW_DIR          what changed between two collections
#   ./hawk.sh view EVIDENCE_DIR                make OPEN-RESULT.html, the page to look at everything collected
#   ./hawk.sh platform CASES_DIR -o all.html   one page for all machines
#   ./hawk.sh ui CASES_DIR                     easy web page, this computer only
#   ./hawk.sh case CASE_DIR                    read every file of a case: collections, copied files, other logs
#   ./hawk.sh search CASE_DIR WORDS            look through all records; --around R12, --user, --match, --csv
#   ./hawk.sh tree CASE_DIR COMPUTER           programs, each below the one that started it
#   ./hawk.sh mark CASE_DIR R12 --note "..."   keep a record, with a comment, also for the result
#   ./hawk.sh indicators CASE_DIR --add FILE    compare the case with addresses, names and hashes
#   ./hawk.sh known CASE_DIR --add FILE         known good files that searches can leave out
#   ./hawk.sh review CASE_DIR                  approve or reject findings
#   ./hawk.sh result CASE_DIR -o result.docx   one result from approved findings
#   ./hawk.sh report CASE_DIR -o REPORT_DIR    final report and report for the team, Word and web page
#   ./hawk.sh mcp --root CASES_DIR             server for AI assistants: they read, and suggest findings
#
# Offline, unless you add --ai to summary or ask. Works with Windows DFIR Toolkit
# evidence and Hawk Malware Scan reports too. Needs Python 3.6 or newer.
# =============================================================================
set -u
_here="$(cd "$(dirname "$0")" && pwd)"
for _py in python3 python; do
    if command -v "$_py" >/dev/null 2>&1 && "$_py" -I -c 'import sys; sys.exit(sys.version_info < (3, 6))' 2>/dev/null; then
        exec "$_py" -IB "${_here}/Tools/hawk_core.py" "$@"
    fi
done
echo "[ERROR] hawk.sh needs Python 3.6 or newer. Copy the evidence to a computer that has it." >&2
exit 1
