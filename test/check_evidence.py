#!/usr/bin/env python3
"""Audit a real collection folder: every evidence file must parse, none may have
fallen back to raw text, and no collector may have failed.

Usage: check_evidence.py EVIDENCE_DIR [expected-subcategory ...]
"""
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
expected = set(sys.argv[2:])
errors, seen, files = [], set(), 0

for path in sorted(root.glob("*.json")):
    files += 1
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        errors.append(f"{path.name}: {exc}")
        continue
    for finding in doc.get("findings", []) if isinstance(doc, dict) else []:
        if not isinstance(finding, dict):
            continue
        seen.add(finding.get("subcategory"))
        data = finding.get("data")
        if isinstance(data, dict) and data.get("malformed_source"):
            errors.append(f"{path.name}: {finding.get('subcategory')} has a malformed data block")

for manifest in root.glob("COLLECTION_MANIFEST_*.txt"):
    for line in manifest.read_text(errors="replace").splitlines():
        if line.startswith("COLLECTOR") and (": FAIL" in line or ": TIMEOUT" in line):
            errors.append(line)

if not any(p.stat().st_size > 100 for p in root.glob("SUMMARY_*.txt")):
    errors.append("no plain-language summary")
if files < 5:
    errors.append(f"only {files} evidence files found")
errors += [f"expected finding missing: {name}" for name in sorted(expected - seen)]

print(f"{files} evidence files, {len(seen)} finding types, {len(errors)} problem(s)")
for item in errors:
    print("  [FAIL]", item)
sys.exit(1 if errors else 0)
