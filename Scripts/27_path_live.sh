#!/usr/bin/env bash
# =============================================================================
# 27_path_live.sh - The live paths (/proc, /sys) of your own path list, early
# Linux DFIR Toolkit
#
# Runs with the running programs, before the disk. 28_path_list.sh does the work.
# MITRE: T1005
# =============================================================================
DFIR_PATH_PART=live exec bash "$(cd "$(dirname "$0")" && pwd)/28_path_list.sh" "$@"
