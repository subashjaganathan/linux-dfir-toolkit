#!/usr/bin/env bash
# =============================================================================
# 26_temp_files.sh - Temporary folders, before the rest of the disk
# Linux DFIR Toolkit
#
# RFC 3227 (2.1) puts temporary file systems right after memory and processes: /dev/shm and
# often /tmp exist only in memory and are lost at the next restart. The copying itself, with
# its limits and the list of secrets it leaves out, is done by 24_raw_files.sh.
#
# MITRE: T1005, T1074
# =============================================================================
DFIR_RAW_PART=temp exec bash "$(cd "$(dirname "$0")" && pwd)/24_raw_files.sh" "$@"
