#!/usr/bin/env bash
# =============================================================================
# collect.sh - Master Runner for Linux DFIR Toolkit v1.0
#
# Orchestrates all collectors in RFC 3227 order of volatility:
#   Most volatile first: memory/network/processes -> disk -> logs -> files
#
# Usage:
#   ./collect.sh [--case CASE_ID] [--investigator NAME] [--output DIR]
#                [--profile triage|full|everything] [--collectors 01,02,03]
#                [--archive] [--encrypt-to CERT.pem] [--debug] [--no-report] [--no-viewer]
#
# Env vars: DFIR_CASE, DFIR_INV, DFIR_OUTPUT
# Follows: RFC 3227 and NIST SP 800-86
# License:   MIT
# =============================================================================

set -u

# Evidence can hold password hashes and keys: only the user running this may read it.
umask 077

# Runs as root on a machine that may be attacked: never start a program from the current
# folder, or from a PATH folder that everyone can write to.
_clean_path=""
_old_ifs=$IFS; IFS=:
for _dir in $PATH; do
    case "$_dir" in /*) ;; *) continue ;; esac
    [ -d "$_dir" ] || continue
    if [ -n "$(find -L "$_dir" -maxdepth 0 -perm -0002 2>/dev/null)" ]; then continue; fi
    _clean_path="${_clean_path:+$_clean_path:}$_dir"
done
IFS=$_old_ifs
PATH=${_clean_path:-/usr/sbin:/usr/bin:/sbin:/bin}; export PATH

TOOLKIT_VERSION="1.0"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TOOLS_DIR="${SCRIPT_DIR}/Tools"
SCRIPTS_DIR="${SCRIPT_DIR}/Scripts"
REPORTS_DIR="${SCRIPT_DIR}/Reports"

# Source foundation library for logging + arg resolution
if [ ! -f "${TOOLS_DIR}/lib_common.sh" ]; then
    echo "[ERROR] Cannot find Tools/lib_common.sh - is this running from the toolkit root?" >&2
    exit 1
fi
export DFIR_SCRIPT_DIR="$SCRIPT_DIR"
. "${TOOLS_DIR}/lib_common.sh"
. "${TOOLS_DIR}/collection_report.sh"

# =============================================================================
# BANNER
# =============================================================================
print_banner() {
    printf '%s\n' "============================================================" >&2
    printf '%s\n' "  Linux DFIR Toolkit v${TOOLKIT_VERSION}" >&2
    printf '%s\n' "  Follows RFC 3227 and NIST SP 800-86 (no certificate)" >&2
    printf '%s\n' "  MITRE ATT&CK mapping embedded in all output" >&2
    printf '%s\n' "============================================================" >&2
}

# =============================================================================
# ARGUMENT PARSING
# =============================================================================
_ARG_CASE=""
_ARG_INV=""
_ARG_OUTPUT=""
_ARG_COLLECTORS=""
_ARG_PROFILE=""
_ARG_NO_REPORT=0
_ARG_NO_VIEWER=0
_ARG_AI=0                 # ask Claude for advice after collecting (sends a masked summary)
_ARG_FULL_MEMORY=0
_ARG_WITH_PCAP=0
_ARG_PCAP_DURATION=60
_ARG_PRESERVE=0
_ARG_ARCHIVE=0
_ARG_ENCRYPT_TO=""         # X.509 certificate the archive is encrypted to
_ARG_TIMEOUT=600          # per-collector hard timeout (seconds); 0 disables
_ARG_ROOT=""              # mounted-image root prefix for dead-disk triage
_ARG_SIGN=0               # GPG-sign the collection manifest
_ARG_RECOLLECT=""         # an earlier evidence folder: collect only what is missing there
_ARG_WITH_SKIPPED=0
_ARG_SEAL=0               # also collect files with passwords, into one encrypted file
_ARG_DISK=""              # disk to image after everything else
_ARG_EXTRA_LOGS=""        # extra application-log paths/globs outside /var/log

while [ $# -gt 0 ]; do
    case "$1" in
        --case)              _ARG_CASE="$2";         shift 2 ;;
        --case=*)            _ARG_CASE="${1#*=}";    shift   ;;
        --investigator)      _ARG_INV="$2";          shift 2 ;;
        --investigator=*)    _ARG_INV="${1#*=}";     shift   ;;
        --output)            _ARG_OUTPUT="$2";       shift 2 ;;
        --output=*)          _ARG_OUTPUT="${1#*=}";  shift   ;;
        --collectors)        _ARG_COLLECTORS="$2";   shift 2 ;;
        --collectors=*)      _ARG_COLLECTORS="${1#*=}"; shift ;;
        --profile)           _ARG_PROFILE="${2:-}"; shift; [ $# -gt 0 ] && shift ;;
        --profile=*)         _ARG_PROFILE="${1#*=}"; shift  ;;
        --encrypt-to)        _ARG_ENCRYPT_TO="${2:-}"; [ -n "$_ARG_ENCRYPT_TO" ] || _ARG_ENCRYPT_TO="(missing)"
                             shift; [ $# -gt 0 ] && shift ;;
        --encrypt-to=*)      _ARG_ENCRYPT_TO="${1#*=}"
                             [ -n "$_ARG_ENCRYPT_TO" ] || _ARG_ENCRYPT_TO="(missing)"; shift ;;
        --no-report)         _ARG_NO_REPORT=1;       shift   ;;
        --no-viewer)         _ARG_NO_VIEWER=1;       shift   ;;
        --ai)                _ARG_AI=1;              shift   ;;
        --full-memory)       _ARG_FULL_MEMORY=1;     shift   ;;
        --with-pcap)         _ARG_WITH_PCAP=1;       shift   ;;
        --pcap-duration)     _ARG_PCAP_DURATION="$2"; shift 2 ;;
        --pcap-duration=*)   _ARG_PCAP_DURATION="${1#*=}"; shift ;;
        --preserve)          _ARG_PRESERVE=1;        shift   ;;
        --archive)           _ARG_ARCHIVE=1;         shift   ;;
        --timeout)           _ARG_TIMEOUT="$2";      shift 2 ;;
        --timeout=*)         _ARG_TIMEOUT="${1#*=}"; shift   ;;
        --root)              _ARG_ROOT="$2";         shift 2 ;;
        --root=*)            _ARG_ROOT="${1#*=}";    shift   ;;
        --sign)              _ARG_SIGN=1;            shift   ;;
        --extra-logs)        _ARG_EXTRA_LOGS="$2";   shift 2 ;;
        --extra-logs=*)      _ARG_EXTRA_LOGS="${1#*=}"; shift ;;
        --recollect)         _ARG_RECOLLECT="${2:-}"; [ -n "$_ARG_RECOLLECT" ] || _ARG_RECOLLECT="(missing)"
                             shift; [ $# -gt 0 ] && shift ;;
        --recollect=*)       _ARG_RECOLLECT="${1#*=}"; shift ;;
        --with-skipped)      _ARG_WITH_SKIPPED=1;    shift   ;;
        --seal-sensitive)    _ARG_SEAL=1;            shift   ;;
        --disk-image)        _ARG_DISK="${2:-}"; [ -n "$_ARG_DISK" ] || _ARG_DISK="(missing)"
                             shift; [ $# -gt 0 ] && shift ;;
        --disk-image=*)      _ARG_DISK="${1#*=}";    shift   ;;
        --debug)             export DFIR_DEBUG=1;    shift   ;;
        -h|--help)
            printf 'Usage: %s [options]\n' "$0" >&2
            printf '  --case ID          Case number (env: DFIR_CASE)\n' >&2
            printf '  --investigator N   Investigator name (env: DFIR_INV)\n' >&2
            printf '  --output DIR       Evidence output directory (env: DFIR_OUTPUT)\n' >&2
            printf '  --collectors LIST  Comma-separated list e.g. 00,01,02\n' >&2
            printf '  --profile NAME     triage (volatile state, persistence, logs, priority 1 of the path list),\n' >&2
            printf '                     full (default) or everything (also the large, slow places)\n' >&2
            printf '  --seal-sensitive   Also collect files with passwords and keys, into one encrypted file\n' >&2
            printf '                     (asks for a password; needs written permission)\n' >&2
            printf '  --full-memory      Capture full RAM image (needs root; put avml in Tools/)\n' >&2
            printf '  --with-pcap        Run timed packet capture (blocks; needs root)\n' >&2
            printf '  --pcap-duration N  Packet capture seconds (default 60)\n' >&2
            printf '  --preserve         Copy flagged suspicious files into Artifacts/ (+SHA256)\n' >&2
            printf '  --archive          Bundle all evidence into a hashed .tar.gz for handover\n' >&2
            printf '  --encrypt-to CERT  Encrypt the archive to an X.509 certificate (implies --archive)\n' >&2
            printf '  --recollect DIR    Collect again only what failed or is incomplete in DIR (into a new folder)\n' >&2
            printf '  --with-skipped     With --recollect: also what was left out the first time\n' >&2
            printf '  --disk-image DEV   Afterwards also make a full image of this disk (hours, much space)\n' >&2
            printf '  --timeout N        Per-collector timeout in seconds (default 600; 0=off)\n' >&2
            printf '  --root DIR         Read a mounted disk image instead of this computer (env: DFIR_ROOT)\n' >&2
            printf '  --sign             GPG-sign the collection manifest (needs gpg + a secret key)\n' >&2
            printf '  --extra-logs LIST  Extra app-log paths/globs outside /var/log (env: DFIR_EXTRA_LOG_PATHS)\n' >&2
            printf '  --no-report        Skip the HTML report and the plain-language summary\n' >&2
            printf '  --no-viewer        Do not make OPEN-RESULT.html, the page to look at everything (hawk.sh view makes it later)\n' >&2
            printf '  --ai               Also ask Claude: sends a MASKED summary to Anthropic (needs\n' >&2
            printf '                     ANTHROPIC_API_KEY). Better run on your own computer afterwards:\n' >&2
            printf '                     ./hawk.sh summary EVIDENCE_DIR --ai\n' >&2
            printf '  --debug            Verbose debug logging\n' >&2
            exit 0
            ;;
        *)
            log_warn "Unknown argument: $1 (ignored)"
            shift
            ;;
    esac
done

print_banner

supply_basics "$TOOLS_DIR"
[ -z "$_BASIC_TMP" ] || trap 'rm -rf "$_BASIC_TMP"' EXIT
[ -z "$_BASIC_FROM" ] || log_info "Missing on this computer, taken from the toolkit's BusyBox:${_BASIC_FROM}"
[ -z "$_BASIC_NONE" ] || log_warn "Missing on this computer:${_BASIC_NONE}. Many files will not be found. Put a static busybox in ${TOOLS_DIR} and start again."

# A mounted disk image: every step below must read the image and never this computer.
_ARG_ROOT="${_ARG_ROOT:-${DFIR_ROOT:-}}"; unset DFIR_ROOT
if [ -n "$_ARG_ROOT" ] && [ "$_ARG_ROOT" != / ]; then
    if [ ! -d "$_ARG_ROOT/etc" ]; then log_error "--root: there is no Linux system in ${_ARG_ROOT} (no folder etc). Nothing was collected."; exit 1; fi
    DFIR_ROOT=$(cd "$_ARG_ROOT" && pwd -P); export DFIR_ROOT
    if ! in_image "$DFIR_ROOT/etc/passwd" && [ -e "$DFIR_ROOT/etc/passwd" ]; then log_error "--root: the account list of the image is a link to a file outside of it. Nothing was collected."; exit 1; fi
    if [ "$_ARG_FULL_MEMORY" = 1 ] || [ "$_ARG_WITH_PCAP" = 1 ] || [ -n "$_ARG_DISK" ]; then log_error "--full-memory, --with-pcap and --disk-image are for a running computer, not for --root. Nothing was collected."; exit 1; fi
fi
_IMAGE_STEPS="16,17,18,19,20,22,24,25,28,29"     # these read only what is below DFIR_ROOT

# --recollect: find out what is missing before anything is written.
CR_EARLIER=""; CR_OLD=""; CR_MODE="Full"
if [ -n "$_ARG_RECOLLECT" ]; then
    CR_OLD=$(find "$_ARG_RECOLLECT" -maxdepth 1 -type f -name 'COLLECTION_ITEMS_*.tsv' 2>/dev/null | head -n 1)
    if [ -z "$CR_OLD" ]; then
        log_error "There is no collection report in ${_ARG_RECOLLECT}. Give the folder of an earlier collection (made with the current version)."; exit 1
    fi
    _old() { awk -F '\t' -v k="#$1" '$1 == k { print $2; exit }' "$CR_OLD"; }
    if [ "$(_old host)" != "$(target_host)" ]; then
        log_error "That collection is from $(_old host), this computer is $(target_host). Run this on the same computer."; exit 1
    fi
    _gaps=$(cr_gaps "$CR_OLD" "$_ARG_WITH_SKIPPED")
    if [ -z "$_gaps" ]; then log_info "Nothing is missing in ${_ARG_RECOLLECT} that can be collected again."; exit 0; fi
    case "
$_gaps
" in *"
RAM
"*) _ARG_FULL_MEMORY=1; _gaps="$_gaps
00" ;; esac
    case "
$_gaps
" in *"
13
"*) _ARG_WITH_PCAP=1 ;; esac
    _ARG_COLLECTORS=$(printf '%s\n' "$_gaps" | grep -v RAM | sort -u | tr '\n' ',' | sed 's/,$//')
    CR_EARLIER=$(cd "$_ARG_RECOLLECT" && pwd); CR_MODE="Missing items again"
    [ -n "$_ARG_CASE" ]   || _ARG_CASE=$(_old case)
    [ -n "$_ARG_INV" ]    || _ARG_INV=$(_old investigator)
    [ -n "$_ARG_OUTPUT" ] || _ARG_OUTPUT="${CR_EARLIER}_again_$(date -u '+%Y%m%dT%H%M%SZ')"
    if [ -d "$_ARG_OUTPUT" ] && [ "$(cd "$_ARG_OUTPUT" && pwd)" = "$CR_EARLIER" ]; then
        log_error "The earlier evidence is sealed. Choose another folder."; exit 1
    fi
fi
[ -n "$_ARG_COLLECTORS" ] && [ -z "$CR_EARLIER" ] && CR_MODE="Only: $_ARG_COLLECTORS"

# --profile picks a preset collector list. An explicit --collectors list wins.
case "$_ARG_PROFILE" in
    ""|full) DFIR_PRIORITY=2 ;;
    everything) DFIR_PRIORITY=3; [ -n "$_ARG_COLLECTORS" ] || CR_MODE="Everything" ;;
    triage)
        DFIR_PRIORITY=1
        if [ -n "$_ARG_COLLECTORS" ]; then
            log_warn "--profile triage ignored: --collectors was given"
        else
            _ARG_COLLECTORS="00,01,02,03,04,05,06,14,19,23,26,27,28,29"; CR_MODE="Quick first look"
        fi ;;
    *)  log_error "Unknown profile '${_ARG_PROFILE}' (use triage, full or everything). Nothing was collected."
        exit 1 ;;
esac
# Collecting again: of the path list only the lines with a gap, with the priority of the first time.
unset DFIR_PATHS_AGAIN DFIR_PATHS_BEFORE
if [ -n "$CR_EARLIER" ]; then
    _p=$(cat "$CR_EARLIER"/PATHS_*.tsv 2>/dev/null | awk -F '\t' '$3 != "NotAsked" && $3 != "Never" && $2 > m { m = $2 } END { if (m) print m }')
    if [ -n "$_p" ]; then
        DFIR_PRIORITY="$_p"; DFIR_PATHS_AGAIN=$(mktemp) && cat "$CR_EARLIER"/PATHS_*.tsv > "$DFIR_PATHS_AGAIN" && export DFIR_PATHS_AGAIN
        DFIR_PATHS_BEFORE="$CR_EARLIER"; export DFIR_PATHS_BEFORE
    fi
fi
export DFIR_PRIORITY

if [ "$_ARG_SEAL" = 1 ] && [ -z "${DFIR_SECRETS_PASSWORD:-}" ]; then
    printf 'Password for the encrypted file (12 characters or more): ' >&2; read -rs DFIR_SECRETS_PASSWORD; printf '\nThe same password again: ' >&2; read -rs _again; printf '\n' >&2
    if [ "$DFIR_SECRETS_PASSWORD" != "$_again" ]; then log_error "The two passwords differ. Nothing was collected."; exit 1; fi
    unset _again
fi
if [ -n "${DFIR_SECRETS_PASSWORD:-}" ]; then
    if [ "${#DFIR_SECRETS_PASSWORD}" -lt 12 ]; then log_error "The password for the encrypted file needs 12 characters or more. Nothing was collected."; exit 1; fi
fi
_SECRETS_PW="${DFIR_SECRETS_PASSWORD:-}"; unset DFIR_SECRETS_PASSWORD     # only collector 28 gets it

# Check the certificate before collecting: finding out afterwards that the evidence
# cannot be encrypted would leave it in the clear on the target.
if [ -n "$_ARG_ENCRYPT_TO" ]; then
    _ARG_ARCHIVE=1
    if ! cmd_available openssl || ! cmd_available tar; then
        log_error "--encrypt-to needs openssl and tar. Nothing was collected."
        exit 1
    fi
    if ! printf 'probe' | openssl cms -encrypt -binary -aes-256-cbc -outform DER \
            -out /dev/null "$_ARG_ENCRYPT_TO" 2>/dev/null; then
        log_error "--encrypt-to: cannot encrypt to '${_ARG_ENCRYPT_TO}' (needs a PEM X.509 certificate, RSA). Nothing was collected."
        exit 1
    fi
    _ENCRYPT_FPR=$(openssl x509 -in "$_ARG_ENCRYPT_TO" -noout -fingerprint -sha256 2>/dev/null | sed 's/.*=//')
    log_info "Archive will be encrypted to certificate SHA256 ${_ENCRYPT_FPR}"
fi

# Resolve with priority: CLI arg > env var > interactive prompt > default
DFIR_CASE=$(resolve_case_number "$_ARG_CASE")
DFIR_INV=$(resolve_investigator "$_ARG_INV")
DFIR_OUTPUT=$(resolve_output_dir "$_ARG_OUTPUT")
# Temporary files belong on the evidence drive: on the examined disk they overwrite deleted files.
if mkdir -p "$DFIR_OUTPUT/.tmp" 2>/dev/null && [ -w "$DFIR_OUTPUT/.tmp" ]; then
    TMPDIR=$(cd "$DFIR_OUTPUT/.tmp" && pwd); export TMPDIR
fi
export DFIR_CASE DFIR_INV DFIR_OUTPUT

# Disk image: only the steps that read files, whatever was asked for.
if [ -n "${DFIR_ROOT:-}" ]; then
    if [ -n "$_ARG_COLLECTORS" ]; then
        _ARG_COLLECTORS=$(printf '%s' "$_ARG_COLLECTORS" | tr ',' '\n' | while read -r _n || [ -n "$_n" ]; do case ",$_IMAGE_STEPS," in *",$_n,"*) echo "$_n" ;; esac; done | tr '\n' ',')
        _ARG_COLLECTORS="${_ARG_COLLECTORS%,}"; [ -n "$_ARG_COLLECTORS" ] || { log_error "None of these collectors can read a disk image. Possible: ${_IMAGE_STEPS}"; exit 1; }
    else _ARG_COLLECTORS="$_IMAGE_STEPS"; fi
    CR_MODE="Disk image"
    log_info "Disk image: reading ${DFIR_ROOT}, nothing from this computer"
fi

# Extra application-log locations outside /var/log (merged with the standards-
# based defaults in Tools/extra_logs.conf by the log collector).
if [ -n "$_ARG_EXTRA_LOGS" ]; then
    export DFIR_EXTRA_LOG_PATHS="$_ARG_EXTRA_LOGS"
    log_info "Extra log paths requested: ${DFIR_EXTRA_LOG_PATHS}"
fi

detect_distro
check_privilege
detect_clock_sync

log_info "Case Number  : $DFIR_CASE"
log_info "Investigator : $DFIR_INV"
log_info "Output Dir   : $DFIR_OUTPUT"
log_info "Distro       : $DISTRO_PRETTY"
log_info "Init System  : $INIT_SYSTEM"
log_info "Privilege    : $PRIVILEGE_LABEL"

if ! init_output_dir "$DFIR_OUTPUT"; then
    log_error "Cannot initialise output directory. Aborting."
    exit 1
fi

# Write a session manifest immediately (collection started marker)
_COLLECTION_START=$(iso_timestamp)
DFIR_STARTED=$(epoch_seconds); export DFIR_STARTED
_MANIFEST="${DFIR_OUTPUT}/COLLECTION_MANIFEST_${DFIR_CASE}.txt"
_COLLECT_LOG="${_MANIFEST%.txt}.log"; : > "$_COLLECT_LOG" 2>/dev/null
if ! : > "$_MANIFEST"; then
    log_error "Cannot write to ${DFIR_OUTPUT}. Nothing was collected."
    exit 1
fi
{
    printf 'LINUX DFIR TOOLKIT v%s\n' "$TOOLKIT_VERSION"
    printf 'Case Number  : %s\n' "$DFIR_CASE"
    printf 'Investigator : %s\n' "$DFIR_INV"
    printf 'Hostname     : %s\n' "$(target_host)"
    printf 'Distro       : %s\n' "$DISTRO_PRETTY"
    printf 'Privilege    : %s\n' "$PRIVILEGE_LABEL"
    [ -z "$_BASIC_FROM" ] || printf 'From BusyBox :%s (not on this computer; busybox sha256 %s)\n' "$_BASIC_FROM" "$(sha256_file "$TOOLS_DIR/busybox")"
    [ -z "$_BASIC_NONE" ] || printf 'Missing      :%s\n' "$_BASIC_NONE"
    printf 'Started      : %s\n' "$_COLLECTION_START"
    printf 'Output Dir   : %s\n' "$DFIR_OUTPUT"
    printf 'Time Zone    : UTC (all timestamps)\n'
    printf 'Clock Sync   : %s (source: %s, offset: %s)\n' \
        "${CLOCK_SYNCED:-unknown}" "${CLOCK_SOURCE:-none}" "${CLOCK_OFFSET:-unknown}"
    printf 'Follows      : RFC 3227, NIST SP 800-86 (no certificate)\n'
    printf 'Collection   : LIVE RESPONSE. Per NIST SP 800-86 sec 3, live collection\n'
    printf '               necessarily touches volatile state (page cache, access\n'
    printf '               times, process table). This tool makes NO modifications\n'
    printf '               to target files; all output is written only to the\n'
    printf '               investigator-specified output directory.\n'
} > "$_MANIFEST"

# Record the toolkit's OWN script hashes in the manifest so each collection
# self-documents the exact tool state that produced the evidence (defensibility).
{
    printf '\n--- TOOLKIT INTEGRITY (SHA256 of tool scripts at run time) ---\n'
    find "$SCRIPT_DIR" -type f \( -name '*.sh' -o -name '*.conf' \) \
        -not -path '*/.git/*' 2>/dev/null | sort | while IFS= read -r _tf; do
        printf '%s  %s\n' "$(sha256_file "$_tf")" "${_tf#"$SCRIPT_DIR"/}"
    done
    # If a trusted manifest exists, note whether the tool verifies clean
    if [ -f "${SCRIPT_DIR}/SHA256SUMS.toolkit" ]; then
        if bash "${TOOLS_DIR}/verify_toolkit.sh" >/dev/null 2>&1; then
            printf 'TOOLKIT VERIFY: PASS (matches SHA256SUMS.toolkit)\n'
        else
            printf 'TOOLKIT VERIFY: WARN (differs from SHA256SUMS.toolkit -- review)\n'
        fi
    fi
} >> "$_MANIFEST"

# =============================================================================
# COLLECTOR REGISTRY, from what disappears first to what stays
#   NIST SP 800-86, 5.2.1.3: connections, login sessions, memory, processes, open files, settings
#   RFC 3227, 2.1: routing table, ARP cache, process table, memory; temporary files; disk; archives
# Network and live state take seconds; copying the memory takes minutes.
# Format: "NN:script_name:description"
# =============================================================================
ALL_COLLECTORS="
02:02_network.sh:Network connections ports ARP DNS routing interfaces
21:21_live_state.sh:Tracked connections sockets shared memory sessions disks networks capabilities
00:00_memory.sh:Volatile memory stats RWX maps deleted-open files RAM capture
03:03_processes.sh:Running processes deleted binaries memory maps
23:23_live_files.sh:Deleted programs and files still in use raw process data command output
27:27_path_live.sh:Live paths of your own list from proc and sys
26:26_temp_files.sh:Temporary folders and other folders that exist only in memory
01:01_system_info.sh:System information kernel distro uptime mounts env sysctl
17:17_timeline.sh:MACB bodyfile filesystem timeline timestomping detection
25:25_deleted_files.sh:Deleted files from the ext journal names times content
04:04_users.sh:Users groups sudoers login history UID0 accounts
05:05_persistence.sh:Cron systemd rc.local shell RCs LD_PRELOAD SSH keys
06:06_logs.sh:Auth logs journald bash history wtmp btmp brute force
14:14_auditd.sh:Audit framework execve account login events rule tamper
15:15_applogs.sh:Web db mail logs lastlog faillog cron boot package history
16:16_logcollect.sh:Complete raw /var/log preservation inventory hashes tamper
07:07_files.sh:SUID SGID world-writable recently modified orphaned files
08:08_kernel.sh:Kernel modules sysctl proc inconsistencies rootkit check
09:09_credentials.sh:SSH keys cloud credentials secrets in history
10:10_containers.sh:Docker Podman containers images mounts namespaces
11:11_threat_hunt.sh:Webshells reverse shells crypto miners rootkit paths YARA
12:12_ai_detection.sh:LLM tools model files AI-assisted attack indicators
18:18_browser.sh:Browser history downloads extensions credential stores Chromium Firefox
19:19_forensic_paths.sh:Hooks autoload remote-control tools tunnels USB history user traces
20:20_attack_patterns.sh:Password theft lateral movement data theft encryption signs with times
22:22_log_rules.sh:Community attack rules on audit log sign-in log system log histories processes
24:24_raw_files.sh:Original files etc units cron histories trash temporary folders packages
28:28_path_list.sh:Every path of your own list by priority
29:29_suspect_files.sh:Copies of programs and scripts that deserve a malware check
"
# Packet capture (13) is opt-in only via --with-pcap (it blocks for the
# capture duration), so it is NOT in the default volatility-ordered registry.

# =============================================================================
# FILTER COLLECTORS IF --collectors SPECIFIED
# =============================================================================
_should_run() {
    local num="$1"
    [ -z "$_ARG_COLLECTORS" ] && return 0
    printf '%s' "$_ARG_COLLECTORS" | tr ',' '\n' | grep -qxF "$num"
}

# =============================================================================
# RUN COLLECTORS
# Each is wrapped in error handling -- one failure never stops the rest
# =============================================================================
_PASSED=0
_FAILED=0
_SKIPPED=0
_OUTPUT_FILES=""

cr_init "${DFIR_OUTPUT}/COLLECTION_ITEMS_$(printf '%s' "$DFIR_CASE" | tr -c 'A-Za-z0-9._-' '_').tsv"
# Items of the first collection that are not collected again keep their result.
if [ -n "$CR_OLD" ]; then
    while IFS=$(printf '\t') read -r _n _rest; do
        case "$_n" in \#*|"") continue ;; esac
        printf '%s\n' "$_gaps" | grep -qxF "$_n" && continue
        _row=$(awk -F '\t' -v n="$_n" '$1 == n { print; exit }' "$CR_OLD")
        cr_set "$_n" "$(printf '%s' "$_row" | cut -f2)" "$(printf '%s' "$_row" | cut -f3)" "$(printf '%s' "$_row" | cut -f4)" \
            "$(printf '%s' "$_row" | cut -f5)" "$(printf '%s' "$_row" | cut -f6)" "first collection" "$(printf '%s' "$_row" | cut -f8)"
    done < "$CR_OLD"
fi
_not_asked() { # NUM: only when the first collection has nothing to say about it
    [ -n "$CR_OLD" ] && return
    if [ -n "${DFIR_ROOT:-}" ]; then case ",$_IMAGE_STEPS," in *",$1,"*) ;; *) cr_skip "$1" "Only possible on the running computer. This is a disk image." ""; return ;; esac; fi
    cr_skip "$1" "$([ "$CR_MODE" = "Quick first look" ] && echo "Not part of the quick first look." || echo "Not asked for: only the collectors ${_ARG_COLLECTORS} were run.")" "Run a full collection."
}

log_info "Starting collection (RFC 3227 volatility order)..."
log_info "Steps: $(printf '%s\n' "$ALL_COLLECTORS" | while IFS=: read -r _n _rest; do [ -n "$_n" ] && _should_run "$_n" && echo "$_n"; done | grep -c .)"
printf '%s\n' "------------------------------------------------------------" >&2

while IFS=: read -r _num _script _desc; do
    [ -z "$_num" ] && continue

    if ! _should_run "$_num"; then
        log_skip "Collector ${_num} skipped (not in --collectors list)"
        _not_asked "$_num"
        [ "$_num" = 00 ] && _not_asked RAM      # collector 00 makes the memory copy
        _SKIPPED=$((_SKIPPED + 1))
        continue
    fi

    _script_path="${SCRIPTS_DIR}/${_script}"

    if [ ! -f "$_script_path" ]; then
        log_error "Collector ${_num} script not found: ${_script_path}"
        cr_set "$_num" Failed 0 0 0 0 "" "$(cr_reason fail "This part of the toolkit is missing." "Use a complete copy of the toolkit.")"
        _FAILED=$((_FAILED + 1))
        continue
    fi

    for _try in 1 2; do
    log_info "Running collector ${_num}: ${_desc}"
    _col_start=$(epoch_seconds)

    # Collector 00 (memory) takes an extra flag for full RAM capture
    _extra_args=""
    if [ "$_num" = "00" ] && [ "$_ARG_FULL_MEMORY" = "1" ]; then
        _extra_args="--full-memory"
    fi

    # The path list can be long. It has limits of its own for each path.
    _limit="${_ARG_TIMEOUT:-0}"
    if [ "$_num" = 28 ]; then
        [ "$_limit" -gt 0 ] 2>/dev/null && [ "$_limit" -lt 5400 ] && _limit=5400
        [ -n "$_SECRETS_PW" ] && { DFIR_SECRETS_PASSWORD="$_SECRETS_PW"; export DFIR_SECRETS_PASSWORD; }
    else unset DFIR_SECRETS_PASSWORD; fi

    # Run collector; capture only stdout (the output file path).
    # Stderr (log messages AND shell errors) is kept in the collection log, so a
    # collector that dies leaves its reason in the evidence folder.
    cr_begin
    printf '\n===== COLLECTOR %s: %s =====\n' "$_num" "$_desc" >> "$_COLLECT_LOG"
    # Without these programs a step finds nothing and would look complete.
    for _t in $_BASIC_NONE; do grep -qE "(^|[^A-Za-z_])$_t " "$_script_path" 2>/dev/null && printf '[WARN ] Missing program: %s. This step may have found nothing because of that.\n' "$_t" >> "$_COLLECT_LOG"; done
    # </dev/null matters: this loop reads its list from standard input. A program such as
    # ausearch that also reads standard input would swallow the collectors still to come.
    # Subshell isolation: exit/set -e inside a collector cannot kill this runner.
    # A per-collector timeout prevents one slow/hung collector (e.g. a full-disk
    # scan on a huge filesystem) from stalling the entire collection.
    if [ "$_limit" -gt 0 ] 2>/dev/null && cmd_available timeout; then
        _out_file=$(timeout "$_limit" bash "$_script_path" \
            --case "$DFIR_CASE" \
            --investigator "$DFIR_INV" \
            --output "$DFIR_OUTPUT" \
            ${_extra_args:+$_extra_args} \
            ${DFIR_DEBUG:+--debug} </dev/null 2>>"$_COLLECT_LOG")
        _col_exit=$?
        if [ "$_col_exit" -eq 124 ] || [ "$_col_exit" -eq 137 ]; then
            log_error "  [TIMEOUT] Collector ${_num} exceeded ${_limit}s and was terminated"
            printf 'COLLECTOR %s: TIMEOUT (>%ss)\n' "$_num" "$_limit" >> "$_MANIFEST"
            cr_finish "$_num" timeout "" "$_limit" "$_try"
            log_info "  Result of ${_num}: ${CR_STATUS:-Failed}"
            _FAILED=$((_FAILED + 1))
            break
        fi
    else
        _out_file=$(bash "$_script_path" \
            --case "$DFIR_CASE" \
            --investigator "$DFIR_INV" \
            --output "$DFIR_OUTPUT" \
            ${_extra_args:+$_extra_args} \
            ${DFIR_DEBUG:+--debug} </dev/null 2>>"$_COLLECT_LOG")
        _col_exit=$?
    fi
    _col_end=$(epoch_seconds)
    _col_duration=$(( _col_end - _col_start ))

    if [ $_col_exit -eq 0 ] && [ -n "$_out_file" ] && [ -f "$_out_file" ]; then
        _hash=$(sha256_file "$_out_file")
        log_info "  [OK] Collector ${_num} completed in ${_col_duration}s -> $(basename "$_out_file")"
        _PASSED=$((_PASSED + 1))
        _OUTPUT_FILES="${_OUTPUT_FILES} ${_out_file}"
        printf 'COLLECTOR %s: OK  %s  sha256:%s\n' "$_num" "$_out_file" "$_hash" >> "$_MANIFEST"
        cr_finish "$_num" 0 "$_out_file" "$_col_duration" "$_try"
    elif [ "$_try" = 1 ]; then
        log_warn "  Collector ${_num} failed (exit=${_col_exit}). Trying once more."
        continue
    else
        log_error "  [FAIL] Collector ${_num} failed or produced no output (exit=${_col_exit}) -- see $(basename "$_COLLECT_LOG")"
        _FAILED=$((_FAILED + 1))
        printf 'COLLECTOR %s: FAIL\n' "$_num" >> "$_MANIFEST"
        cr_finish "$_num" 1 "" "$_col_duration" "$_try"
    fi
    log_info "  Result of ${_num}: ${CR_STATUS:-unknown}"
    break
    done
    [ "$_num" = 00 ] && cr_memory

done <<EOF
$ALL_COLLECTORS
EOF

# Every collector on the list must be accounted for. A short run is a failed run.
_PLANNED=$(printf '%s\n' "$ALL_COLLECTORS" | grep -c ':')
_MISSING=$((_PLANNED - _PASSED - _FAILED - _SKIPPED))
if [ "$_MISSING" -ne 0 ]; then
    log_error "${_MISSING} collector(s) never started. This collection is not complete."
    printf 'NOT STARTED: %s collector(s)\n' "$_MISSING" >> "$_MANIFEST"
    _FAILED=$((_FAILED + _MISSING))
fi

# =============================================================================
# OPT-IN PACKET CAPTURE (13) -- runs only with --with-pcap (blocks N seconds)
# =============================================================================
if [ "$_ARG_WITH_PCAP" = "1" ]; then
    _pcap_script="${SCRIPTS_DIR}/13_packet_capture.sh"
    if [ -f "$_pcap_script" ]; then
        log_info "Running packet capture (${_ARG_PCAP_DURATION}s) -- this will block..."
        cr_begin; _col_start=$(epoch_seconds)
        _pcap_out=$(bash "$_pcap_script" \
            --case "$DFIR_CASE" \
            --investigator "$DFIR_INV" \
            --output "$DFIR_OUTPUT" \
            --duration "$_ARG_PCAP_DURATION" \
            ${DFIR_DEBUG:+--debug} </dev/null 2>>"$_COLLECT_LOG")
        if [ -n "$_pcap_out" ] && [ -f "$_pcap_out" ]; then
            _hash=$(sha256_file "$_pcap_out")
            log_info "  [OK] Packet capture -> $(basename "$_pcap_out")"
            _PASSED=$((_PASSED + 1))
            printf 'COLLECTOR 13: OK  %s  sha256:%s\n' "$_pcap_out" "$_hash" >> "$_MANIFEST"
        else
            log_warn "  [WARN] Packet capture produced no JSON output"
        fi
        cr_finish 13 0 "$_pcap_out" $(( $(epoch_seconds) - _col_start )) 1
    else
        log_skip "13_packet_capture.sh not found"
    fi
elif [ -z "$CR_OLD" ]; then
    cr_skip 13 "A recording of the traffic was not asked for." "Add --with-pcap."
fi

# The disk image comes last: it takes hours, and live data cannot wait.
if [ -n "$_ARG_DISK" ]; then
    log_info "Making a full image of ${_ARG_DISK}. This can take hours..."
    cr_begin; _col_start=$(epoch_seconds)
    printf '\n===== DISK IMAGE: %s =====\n' "$_ARG_DISK" >> "$_COLLECT_LOG"
    _img=$(bash "${TOOLS_DIR}/disk_acquire.sh" --source "$_ARG_DISK" --output "${DFIR_OUTPUT}/DiskImage" \
        --case "$DFIR_CASE" --investigator "$DFIR_INV" </dev/null 2>>"$_COLLECT_LOG"); _col_exit=$?
    cr_finish DISK "$_col_exit" "$_img" $(( $(epoch_seconds) - _col_start )) 1
    if [ "$CR_STATUS" = Failed ]; then log_error "  [FAIL] Disk image"; _FAILED=$((_FAILED + 1)); else log_info "  [OK] Disk image: ${_img}"; _PASSED=$((_PASSED + 1)); fi
elif [ -z "$CR_OLD" ]; then
    cr_skip DISK "Not asked for. The collection takes the evidence itself; an image also has the empty space of the disk." "Add --disk-image /dev/sdX."
fi

# =============================================================================
# COLLECTION REPORT: before the other reports, and before the archive, so it is sealed.
# =============================================================================
_CR_SCREEN=$(cr_write)
if [ -s "${CR_HTML:-}" ]; then log_info "Collection report: ${CR_HTML}"; else log_error "The collection report could not be written."; fi

# =============================================================================
# IOC EXTRACTION
# =============================================================================
log_info "Running IOC extraction..."
_ioc_script="${TOOLS_DIR}/ioc_extract.sh"
if [ -f "$_ioc_script" ]; then
    bash "$_ioc_script" \
        --case "$DFIR_CASE" \
        --investigator "$DFIR_INV" \
        --output "$DFIR_OUTPUT" \
        ${DFIR_DEBUG:+--debug} 2>/dev/null
    log_info "IOC extraction complete"
else
    log_skip "ioc_extract.sh not found"
fi

# =============================================================================
# HTML REPORT GENERATION
# =============================================================================
if [ "$_ARG_NO_REPORT" = "0" ]; then
    log_info "Generating HTML IR report..."
    _report_script="${REPORTS_DIR}/generate_report.sh"
    if [ -f "$_report_script" ]; then
        bash "$_report_script" \
            --case "$DFIR_CASE" \
            --investigator "$DFIR_INV" \
            --output "$DFIR_OUTPUT" \
            ${DFIR_DEBUG:+--debug} 2>/dev/null
        log_info "Report generation complete"
    else
        log_skip "generate_report.sh not found"
    fi
fi

# =============================================================================
# PLAIN-LANGUAGE SUMMARY (offline; --ai adds advice from Claude)
# Runs before archiving so the summary is part of the hashed evidence.
# =============================================================================
if [ "$_ARG_NO_REPORT" = "0" ]; then
    _summary="${DFIR_OUTPUT}/SUMMARY_${DFIR_CASE}.txt"
    _py=$(python_cmd)
    # -I: ignore Python settings and modules planted in the environment or current folder
    if [ -n "$_py" ] && "$_py" -IB "${TOOLS_DIR}/hawk_core.py" summary "$DFIR_OUTPUT" \
            --html "${DFIR_OUTPUT}/SUMMARY_${DFIR_CASE}.html" > "$_summary" 2>>"$_COLLECT_LOG"; then
        log_info "Plain-language summary: ${_summary}"
        if [ "$_ARG_AI" = "1" ]; then
            log_warn "Sending a masked summary to the Claude API (--ai was given)"
            "$_py" -IB "${TOOLS_DIR}/hawk_core.py" summary "$DFIR_OUTPUT" --ai \
                --ai-log "${DFIR_OUTPUT}/AI_REQUEST_${DFIR_CASE}.json" \
                > "${DFIR_OUTPUT}/AI_ADVICE_${DFIR_CASE}.txt" 2>>"$_COLLECT_LOG"
            if grep -q '^AI ADVICE' "${DFIR_OUTPUT}/AI_ADVICE_${DFIR_CASE}.txt"; then
                log_info "Advice from Claude (not evidence): ${DFIR_OUTPUT}/AI_ADVICE_${DFIR_CASE}.txt"
            else
                rm -f "${DFIR_OUTPUT}/AI_ADVICE_${DFIR_CASE}.txt"
                log_warn "No advice from Claude: $(tail -n 2 "$_COLLECT_LOG" | head -n 1)"
            fi
        fi
    else
        # No usable Python here: list the findings from the log, worst first.
        {
            printf 'LINUX DFIR TOOLKIT: what needs checking on %s\n\n' "$(target_host)"
            for _sev in critical high medium low; do
                grep -aF "[$_sev]" "$_COLLECT_LOG" | grep -aF '[SUSP ]' | sed 's/^[^]]*\] *//'
            done
            printf '\nFor next steps and questions, copy this folder to a computer with Python and run:\n'
            printf '  ./hawk.sh summary EVIDENCE_DIR\n'
        } > "$_summary"
        [ "$_ARG_AI" = "1" ] && log_warn "--ai needs Python 3.6 or newer. Nothing was sent."
        log_info "Short summary (no usable Python here): ${_summary}"
    fi
fi

# =============================================================================
# ARTIFACT PRESERVATION (opt-in --preserve): copy flagged files into Artifacts/
# =============================================================================
if [ "$_ARG_PRESERVE" = "1" ]; then
    log_info "Preserving flagged suspicious artifacts..."
    _preserve_script="${TOOLS_DIR}/preserve_artifacts.sh"
    if [ -f "$_preserve_script" ]; then
        bash "$_preserve_script" \
            --case "$DFIR_CASE" \
            --investigator "$DFIR_INV" \
            --output "$DFIR_OUTPUT" \
            ${DFIR_DEBUG:+--debug} 2>/dev/null
        log_info "Artifact preservation complete"
    else
        log_skip "preserve_artifacts.sh not found"
    fi
fi

if [ "${TMPDIR:-}" = "$(cd "$DFIR_OUTPUT" && pwd)/.tmp" ]; then rm -rf "$TMPDIR"; unset TMPDIR; fi

# =============================================================================
# EVIDENCE ARCHIVING (opt-in --archive): master SHA256SUMS + tar.gz handover
# =============================================================================
if [ "$_ARG_ARCHIVE" = "1" ]; then
    log_info "Building master hash manifest and evidence archive..."
    _sha_manifest="${DFIR_OUTPUT}/SHA256SUMS_${DFIR_CASE}.txt"
    # Hash every evidence file (exclude the manifest being written)
    ( cd "$DFIR_OUTPUT" 2>/dev/null && \
      find . -type f ! -name "SHA256SUMS_*" -print 2>/dev/null | while IFS= read -r _ef; do
          _h=$(sha256_file "$_ef")
          printf '%s  %s\n' "$_h" "$_ef"
      done ) > "$_sha_manifest" 2>/dev/null
    log_info "  Hash manifest: $_sha_manifest"

    # Bundle everything into a tar.gz next to (not inside) the output dir
    if cmd_available tar; then
        _archive="${DFIR_OUTPUT%/}_${DFIR_CASE}_$(date -u '+%Y%m%dT%H%M%SZ' 2>/dev/null).tar.gz"
        _parent=$(dirname "$DFIR_OUTPUT")
        _base=$(basename "$DFIR_OUTPUT")
        if tar -czf "$_archive" -C "$_parent" "$_base" 2>/dev/null; then
            _archive_hash=$(sha256_file "$_archive")
            log_info "  Archive      : $_archive"
            log_info "  Archive SHA256: ${_archive_hash}"
            printf 'ARCHIVE: %s  sha256:%s\n' "$_archive" "$_archive_hash" >> "$_MANIFEST"
            if [ -n "$_ARG_ENCRYPT_TO" ]; then
                # CMS envelope: a random AES-256 key, itself encrypted to the certificate.
                # The target never holds anything that can decrypt the archive.
                if openssl cms -encrypt -binary -stream -aes-256-cbc -outform DER \
                        -in "$_archive" -out "${_archive}.cms" "$_ARG_ENCRYPT_TO" 2>/dev/null \
                        && [ -s "${_archive}.cms" ]; then
                    rm -f "$_archive"
                    _enc_hash=$(sha256_file "${_archive}.cms")
                    log_info "  Encrypted    : ${_archive}.cms"
                    log_info "  Encrypted SHA256: ${_enc_hash}"
                    log_warn "  The unencrypted output folder is still at ${DFIR_OUTPUT}. Remove it once the archive is verified."
                    printf 'ENCRYPTED: %s  sha256:%s  certificate-sha256:%s\n' \
                        "${_archive}.cms" "$_enc_hash" "$_ENCRYPT_FPR" >> "$_MANIFEST"
                else
                    rm -f "${_archive}.cms"
                    log_error "  Encryption failed. The archive is NOT encrypted: $_archive"
                    printf 'ENCRYPTED: FAILED (archive left unencrypted)\n' >> "$_MANIFEST"
                fi
            fi
        else
            log_warn "  tar archiving failed"
        fi
    else
        log_skip "tar not available -- hash manifest written, no archive"
    fi
fi

# =============================================================================
# FINAL SUMMARY
# =============================================================================
_COLLECTION_END=$(iso_timestamp)
printf 'Completed    : %s\n' "$_COLLECTION_END" >> "$_MANIFEST"
printf 'Collectors   : %d passed, %d failed, %d skipped\n' \
    "$_PASSED" "$_FAILED" "$_SKIPPED" >> "$_MANIFEST"

# Optional: GPG-sign the manifest for authenticity (integrity is already proven
# by the per-file SHA256; a signature adds attribution/non-repudiation).
if [ "$_ARG_SIGN" = "1" ]; then
    if cmd_available gpg && gpg --list-secret-keys >/dev/null 2>&1; then
        if gpg --armor --detach-sign --output "${_MANIFEST}.asc" "$_MANIFEST" 2>/dev/null; then
            log_info "Manifest GPG-signed: ${_MANIFEST}.asc"
        else
            log_warn "GPG signing failed (no default key or agent issue)"
        fi
    else
        log_warn "--sign requested but gpg / a secret key is unavailable -- manifest not signed"
    fi
fi

# =============================================================================
# VIEWER: OPEN-RESULT.html, the page to look at everything that was collected.
# Last of all: the evidence is listed, hashed and packed by now, and it is only read.
# =============================================================================
_VIEWER=""
if [ "$_ARG_NO_VIEWER" = "0" ] && [ "${DFIR_VIEWER:-1}" != "0" ]; then
    _py=$(python_cmd)
    _free=$(df -Pk "$DFIR_OUTPUT" 2>/dev/null | awk 'NR == 2 { print $4 }')
    if [ -z "$_py" ]; then
        log_info "The page to look at everything needs Python 3.6. On your own computer: ./hawk.sh view EVIDENCE_DIR"
    elif [ "${_free:-1048576}" -lt 1048576 ]; then
        log_info "The page to look at everything was not made: less than 1 GB is free. On your own computer: ./hawk.sh view EVIDENCE_DIR"
    else
        log_info "Making the page to look at everything..."
        _limit=""; cmd_available timeout && _limit="timeout $(( ${DFIR_VIEWER_MINUTES:-30} * 60 ))"
        # shellcheck disable=SC2086
        if nice -n 10 $_limit "$_py" -IB "${TOOLS_DIR}/hawk_core.py" view "$DFIR_OUTPUT" >/dev/null 2>>"$_COLLECT_LOG" && [ -s "${DFIR_OUTPUT}/OPEN-RESULT.html" ]; then
            _VIEWER="${DFIR_OUTPUT}/OPEN-RESULT.html"
        else
            rm -rf "${DFIR_OUTPUT:?}/Hawk_View"
            log_info "The page to look at everything was not made: $(tail -n 1 "$_COLLECT_LOG"). The evidence is complete without it."
        fi
    fi
fi

printf '%s\n' "============================================================" >&2
if [ "$_FAILED" -eq 0 ]; then log_info "COLLECTION COMPLETE"; else log_error "COLLECTION INCOMPLETE: ${_FAILED} collector(s) failed"; fi
log_info "  Collectors : ${_PASSED} passed | ${_FAILED} failed | ${_SKIPPED} skipped"
printf '%s\n' "$_CR_SCREEN" >&2
log_info "  Read first : ${CR_HTML}"
[ -n "$_VIEWER" ] && log_info "  Everything : ${_VIEWER}  (best on your own computer)"
log_info "  Output dir : ${DFIR_OUTPUT}"
log_info "  Manifest   : ${_MANIFEST}"
log_info "  Finished   : ${_COLLECTION_END}"
printf '%s\n' "============================================================" >&2
# 0 = everything collected, 1 = could not start, 2 = one or more collectors failed (same as Windows)
[ "$_FAILED" -eq 0 ] || exit 2
exit 0
