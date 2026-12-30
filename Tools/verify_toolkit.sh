#!/usr/bin/env bash
# =============================================================================
# verify_toolkit.sh - Toolkit Self-Integrity Verification
# Linux DFIR Toolkit
#
# Forensic credibility: proves the COLLECTION TOOL ITSELF was not modified
# before it ran. The evidence files are hashed already; this hashes the tool.
#
# Usage:
#   bash Tools/verify_toolkit.sh --generate   # write SHA256SUMS.toolkit (do once, on a trusted build)
#   bash Tools/verify_toolkit.sh              # verify current files vs the manifest
#   bash Tools/verify_toolkit.sh --print      # just print current hashes
#
# Exit codes: 0 = all match / generated; 1 = MISMATCH or missing manifest; 2 = error
# =============================================================================

set -u
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TOOLKIT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
. "${TOOLKIT_ROOT}/Tools/lib_common.sh"

_MODE="verify"
case "${1:-}" in
    --generate) _MODE="generate" ;;
    --print)    _MODE="print"    ;;
    --verify|"") _MODE="verify"  ;;
    -h|--help)
        printf 'Usage: %s [--generate|--verify|--print]\n' "$0" >&2
        exit 0 ;;
esac

_MANIFEST="${TOOLKIT_ROOT}/SHA256SUMS.toolkit"

# Integrity-check the CODE only (*.sh and the shared Tools/hawk_* files). signatures.conf is intentionally
# analyst-editable (its whole purpose is updatable IOCs), so it is excluded
# here -- otherwise every customized deployment would "fail" verification.
# The runtime collection manifest still records signatures.conf's hash for
# documentation. Evidence, git, docs and the tests (not part of the download) are excluded.
_list_files() {
    { find "$TOOLKIT_ROOT" -type f -name '*.sh' -not -path '*/.git/*' -not -path "$TOOLKIT_ROOT/test/*" 2>/dev/null
      find "$TOOLKIT_ROOT/Tools" -type f -name 'hawk_*' -not -path '*/__pycache__/*' 2>/dev/null; } | sort
}

# Compute "RELPATH  SHA256" lines for all source files
_compute() {
    local f rel hash
    _list_files | while IFS= read -r f; do
        rel="${f#"$TOOLKIT_ROOT"/}"
        hash=$(sha256_file "$f")
        printf '%s  %s\n' "${hash:-unreadable}" "$rel"
    done
}

case "$_MODE" in
    print)
        _compute
        ;;
    generate)
        _compute > "$_MANIFEST" 2>/dev/null || { log_error "Cannot write $_MANIFEST"; exit 2; }
        _n=$(grep -c . "$_MANIFEST" 2>/dev/null || true); _n=${_n:-0}
        _self=$(sha256_file "$_MANIFEST")
        log_info "Generated toolkit integrity manifest: $_MANIFEST"
        log_info "  Files hashed : $_n"
        log_info "  Manifest hash: $_self"
        printf '%s\n' "$_MANIFEST"
        ;;
    verify)
        if [ ! -f "$_MANIFEST" ]; then
            log_error "No integrity manifest found ($_MANIFEST). Run --generate on a trusted copy first."
            exit 1
        fi
        _fail=0; _checked=0
        # Re-hash current files and compare to the stored manifest
        _current=$(_compute)
        # Compare line-by-line on the stored manifest (path is field 2+)
        while IFS= read -r _line; do
            [ -z "$_line" ] && continue
            _exp_hash=$(printf '%s' "$_line" | awk '{print $1}')
            _rel=$(printf '%s' "$_line" | sed 's/^[^ ]*  //')
            _cur_hash=$(printf '%s' "$_current" | awk -v p="$_rel" '{ r=$0; sub(/^[^ ]*  /,"",r); if (r==p) print $1 }' | head -1)
            _checked=$((_checked + 1))
            if [ -z "$_cur_hash" ]; then
                log_error "  MISSING : $_rel (in manifest, not on disk)"
                _fail=1
            elif [ "$_cur_hash" != "$_exp_hash" ]; then
                log_error "  MODIFIED: $_rel"
                _fail=1
            fi
        done <<EOF
$(cat "$_MANIFEST" 2>/dev/null)
EOF
        # Detect NEW files not in the manifest
        printf '%s\n' "$_current" | while IFS= read -r _cl; do
            [ -z "$_cl" ] && continue
            _crel=$(printf '%s' "$_cl" | sed 's/^[^ ]*  //')
            grep -qF "  $_crel" "$_MANIFEST" 2>/dev/null || log_warn "  NEW     : $_crel (on disk, not in manifest)"
        done
        if [ "$_fail" -eq 0 ]; then
            log_info "TOOLKIT INTEGRITY VERIFIED: ${_checked} files all match SHA256SUMS.toolkit"
            exit 0
        else
            log_error "TOOLKIT INTEGRITY FAILED: one or more files differ from the trusted manifest"
            exit 1
        fi
        ;;
esac
