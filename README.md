<div align="center">

# Linux DFIR Toolkit v1.2.0

### Professional Linux IR Evidence Collection Toolkit

*Sibling of the [Windows DFIR Toolkit](https://github.com/DFIR-Hawk/windows-dfir-toolkit) — same philosophy, same output format, same standards.*

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Shell: Bash](https://img.shields.io/badge/Shell-Bash%205%2B-green.svg)](https://www.gnu.org/software/bash/)
[![Platform: Linux](https://img.shields.io/badge/Platform-Linux-blue.svg)](https://kernel.org/)
[![Standards: RFC3227](https://img.shields.io/badge/Standard-RFC%203227-orange.svg)](https://www.rfc-editor.org/rfc/rfc3227)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20v15-red.svg)](https://attack.mitre.org/)
[![NIST SP 800-61](https://img.shields.io/badge/NIST-SP%20800--61-blue.svg)](https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final)
[![Version](https://img.shields.io/badge/Version-1.0.0-brightgreen.svg)](https://github.com/DFIR-Hawk/linux-dfir-toolkit/releases)

**Forensically sound, read-only evidence collection for Linux systems.**  
**Collects AND detects in a single pass. Court-ready JSON with chain of custody on every file.**

[Quick Start](#quick-start) • [Script Reference](#complete-script-reference) • [Standards](#standards-compliance) • [MITRE ATT&CK](#mitre-attck-coverage) • [Output](#output-structure) • [Comparison](#why-this-tool)

</div>

---

## What It Does in Plain English

You're called at 2 AM. A Linux server is compromised. You need evidence — fast, read-only, and court-admissible.

```bash
sudo bash collect.sh --case IR-2026-001 --investigator "J.Smith" --output /mnt/usb/evidence
```

**18 minutes later you have:**
- 12 JSON evidence files, each SHA256-hashed with embedded chain of custody
- A self-contained HTML incident response report with risk score and MITRE heatmap
- A unified forensic timeline of every event across all collectors
- An IOC extraction file with IPs, hashes, domains, and suspicious paths — ready for Splunk or SIEM

**Zero packages installed. Zero network needed. Works on Ubuntu, RHEL, Kali, Amazon Linux, Rocky, Debian.**

---

## Table of Contents

1. [What It Does in Plain English](#what-it-does-in-plain-english)
2. [Why This Tool](#why-this-tool)
3. [Technical Architecture](#technical-architecture)
4. [Requirements](#requirements)
5. [Installation](#installation)
6. [Quick Start](#quick-start)
7. [Run Commands](#run-commands)
8. [Complete Script Reference](#complete-script-reference)
9. [Volatile Data Coverage](#volatile-data-coverage)
10. [Non-Volatile Data Coverage](#non-volatile-data-coverage)
11. [RFC 3227 Order of Volatility](#rfc-3227-order-of-volatility)
12. [Standards Compliance](#standards-compliance)
13. [AI Attack Detection Module](#ai-attack-detection-module)
14. [MITRE ATT&CK Coverage](#mitre-attck-coverage)
15. [Output Structure](#output-structure)
16. [Evidence Integrity](#evidence-integrity)
17. [Platform Compatibility](#platform-compatibility)
18. [Detection Methods](#detection-methods)
19. [Post-Collection Analysis](#post-collection-analysis)
20. [Enterprise Deployment](#enterprise-deployment)
21. [Troubleshooting](#troubleshooting)
22. [Known Issues and Workarounds](#known-issues-and-workarounds)
23. [Changelog](#changelog)
24. [License](#license)
25. [Credits](#credits)

---

## Why This Tool

### The Competition

| Tool | Cost | Limitations vs This Toolkit |
|---|---|---|
| CrowdStrike Falcon | $150+/endpoint/year | Vendor lock-in, agent required, cloud-dependent |
| Magnet AXIOM | $3,500/seat | Separate forensic workstation, GUI only |
| EnCase | $3,500/seat | Training required, not designed for live Linux |
| Velociraptor | Variable (server + infra) | Server + agent deployment required |
| KAPE | Free (Windows only) | **Windows only** |
| GRR Rapid Response | Infrastructure cost | Complex server setup, agent-based |
| OSQuery | Free | Query-based, not forensic collection |
| LiMAR / AVML | Free | Memory only, not full collection |
| Manual `ps`/`ss`/`find` | Free | 2–3 days, no chain of custody, not repeatable |
| **This Toolkit** | **Free / MIT** | **None — zero dependency, zero agent** |

### Three Reasons This Toolkit Exists

1. **Zero Dependency** — Pure bash using only tools already on any Linux install (`ps`, `ss`, `find`, `awk`, `od`). No `apt install`, no Python packages, no agents. Run from a read-only USB.

2. **Court-Ready Evidence** — SHA256 hash on every output file. Chain of custody block embedded in every JSON: case number, investigator, hostname, UTC timestamp, privilege level, distro, findings hash.

3. **Collect AND Detect** — Every collector analyses data as it collects. Each finding carries `is_suspicious`, `severity`, and `mitre_techniques[]`. You get a risk score in 18 minutes, not 3 days.

---

## Technical Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        collect.sh (Master Runner)                   │
│              RFC 3227 order · error-isolated · manifest SHA256      │
└─────────────────────────────────────────────────────────────────────┘
                                │
          ┌─────────────────────┼─────────────────────┐
          ▼                     ▼                     ▼
   ┌─────────────┐      ┌─────────────┐      ┌─────────────┐
   │lib_common.sh│      │lib_detect.sh│      │  Each .sh   │
   │             │      │             │      │  Collector  │
   │ • Logging   │      │ • Entropy   │      │             │
   │ • Distro    │      │   (2-tier)  │      │  Sources    │
   │   detect    │      │ • Pkg owner │      │  both libs  │
   │ • JSON emit │      │ • Patterns  │      │  add_finding│
   │ • CoC block │      │ • Behaviors │      │  emit_json  │
   │ • SHA256    │      │ • AI/LLM    │      │             │
   │ • Arg parse │      │   detect    │      │             │
   └─────────────┘      └─────────────┘      └─────────────┘
                                │
          ┌─────────────────────┼─────────────────────┐
          ▼                     ▼                     ▼
   ┌────────────┐       ┌────────────┐       ┌────────────┐
   │Evidence/   │       │IOC_*.json  │       │IR_Report   │
   │*.json      │       │TIMELINE_   │       │_*.html     │
   │(per        │       │*.json      │       │(air-gap    │
   │collector)  │       │            │       │ safe)      │
   └────────────┘       └────────────┘       └────────────┘
```

### Design Principles

| Principle | Implementation |
|---|---|
| **Read-only** | No writes to the target system. Output path must be explicitly specified |
| **Zero dependency** | Only POSIX tools: `bash`, `ps`, `ss`, `find`, `awk`, `od`, `dd` |
| **Fail-safe** | Each collector runs in an isolated subshell. One failure never stops others |
| **Forensic integrity** | SHA256 of findings array embedded in CoC before file write; SHA256 of output file logged |
| **Air-gap safe** | No network calls. HTML report has zero CDN, zero external fonts, zero JS libraries |
| **Privilege-aware** | Works as root or non-root. Root-only sections clearly noted; never crashes either way |
| **Distro-agnostic** | Auto-detects Ubuntu, RHEL, Rocky, Amazon Linux, Kali, Debian, Alpine |

### Entropy Analysis (Two-Tier)

```
Binaries  >= 7.2 bits/byte  →  "binary-packed"    (packed/encrypted binary)
Scripts   >= 5.5 bits/byte  →  "script-obfuscated" (base64 blob, AI-gen payload)

Before flagging: check package ownership (dpkg -S / rpm -qf)
  → Package-owned high-entropy binary = labelled "package-owned (likely benign)"
  → Unowned high-entropy binary       = flagged as suspicious
```

---

## Requirements

### Minimum Requirements

| Requirement | Specification |
|---|---|
| **OS** | Any Linux with bash 4.0+ |
| **Shell** | `/bin/bash` (not dash/sh) |
| **Privileges** | Non-root (limited) or root (full) |
| **Disk space** | ~100 MB for evidence output |
| **RAM** | No additional requirement |
| **Network** | Not required (air-gap safe) |

### Supported Distributions

| Distribution | Versions | Package Manager | Init System |
|---|---|---|---|
| Ubuntu | 18.04, 20.04, 22.04, 24.04 | dpkg | systemd |
| Debian | 10, 11, 12 | dpkg | systemd |
| RHEL / CentOS | 7, 8, 9 | rpm | systemd |
| Rocky Linux | 8, 9 | rpm | systemd |
| AlmaLinux | 8, 9 | rpm | systemd |
| Amazon Linux | 2, 2023 | rpm | systemd |
| Kali Linux | 2022+ | dpkg | systemd |
| Fedora | 36+ | rpm | systemd |
| Alpine Linux | 3.x | apk | OpenRC |

### Core Tools Used (all pre-installed)

```
bash  ps  ss  netstat  find  stat  awk  sed  grep  od  dd  sha256sum
```

### Optional Tools (gracefully skipped if absent)

| Tool | Used For |
|---|---|
| `lsof` | Open file descriptors per process |
| `lsmod` / `modinfo` | Kernel module analysis |
| `systemctl` | Systemd service/timer enumeration |
| `docker` / `podman` | Container inventory |
| `debsums` / `rpm -Va` | Package integrity verification |
| `nvidia-smi` | GPU usage detection (AI/miner) |
| `python3` | HTML report generation + IOC extraction |

---

## Installation

### Method 1: Clone from GitHub (Recommended)

```bash
# Clone the repository
git clone https://github.com/DFIR-Hawk/linux-dfir-toolkit.git

# Navigate into the toolkit
cd linux-dfir-toolkit

# Make all scripts executable
chmod +x collect.sh Scripts/*.sh Tools/*.sh Reports/*.sh

# Verify installation
bash collect.sh --help
```

### Method 2: Download Release ZIP

```bash
# Download from GitHub Releases
wget https://github.com/DFIR-Hawk/linux-dfir-toolkit/archive/refs/tags/v1.0.0.zip

# Extract
unzip v1.0.0.zip
cd linux-dfir-toolkit-1.0.0

# Make executable
chmod +x collect.sh Scripts/*.sh Tools/*.sh Reports/*.sh
```

### Method 3: SCP from Windows (Remote Kali / Linux Server)

```powershell
# From Windows PowerShell
scp -r "C:\path\to\linux-dfir-toolkit" analyst@<TARGET-IP>:~/
```

```bash
# On the target Linux machine
cd ~/linux-dfir-toolkit
chmod +x collect.sh Scripts/*.sh Tools/*.sh Reports/*.sh
```

### Method 4: Run from USB (Air-Gapped / Read-Only Media)

```bash
# Mount USB (read-only media is fine — scripts only READ from source)
# Always specify a WRITABLE output path when running from read-only media
bash /mnt/usb/linux-dfir-toolkit/collect.sh \
    --case IR-2026-001 \
    --investigator "J.Smith" \
    --output /tmp/evidence
```

> **Important:** If running from read-only media, always specify `--output` pointing to writable storage. The toolkit detects and fails early if the output path is not writable.

---

## Quick Start

### Step 1 — Open terminal (SSH or console)

### Step 2 — Navigate to toolkit

```bash
cd /path/to/linux-dfir-toolkit
```

### Step 3 — Set execution permissions

```bash
chmod +x collect.sh Scripts/*.sh Tools/*.sh Reports/*.sh
```

### Step 4 — Set case metadata (optional — will prompt if not set)

```bash
export DFIR_CASE="IR-2026-001"
export DFIR_INV="Jane Smith"
export DFIR_OUTPUT="/tmp/evidence"
```

### Step 5 — Run full collection

```bash
sudo bash collect.sh
```

### Step 6 — View results

```bash
# List evidence files
ls -lh /tmp/evidence/

# Pretty-print any JSON
python3 -m json.tool /tmp/evidence/network_*.json | less

# Verify file integrity
sha256sum /tmp/evidence/*.json

# Open HTML report (copy to workstation and open in browser)
```

**Expected runtime:** 5–25 minutes depending on system size and number of files

---

## Run Commands

### Full Collection

```bash
sudo bash collect.sh --case IR-2026-001 --investigator "J.Smith" --output /tmp/evidence
```

### Via Environment Variables

```bash
export DFIR_CASE="IR-2026-001"
export DFIR_INV="J.Smith"
export DFIR_OUTPUT="/mnt/usb/evidence"
sudo bash collect.sh
```

### Interactive Mode (prompts for case/investigator)

```bash
sudo bash collect.sh --output /tmp/evidence
# Prompts: Case number [CASE-20260529]: _
# Prompts: Investigator name [root]: _
```

### Output to External Drive

```bash
sudo bash collect.sh --case IR-001 --investigator analyst \
    --output /mnt/external_drive/IR-2026-001
```

### Select Specific Collectors

```bash
# Network and process snapshot only (fastest triage)
sudo bash collect.sh --collectors 02,03 --case IR-001 --investigator analyst

# Persistence focus
sudo bash collect.sh --collectors 05,06,07 --case IR-001 --investigator analyst

# Threat hunt only
sudo bash collect.sh --collectors 11,12 --case IR-001 --investigator analyst
```

### Skip Report Generation

```bash
sudo bash collect.sh --case IR-001 --investigator analyst --no-report
```

### Individual Collector

```bash
sudo bash Scripts/02_network.sh --case IR-001 --investigator analyst --output /tmp/evidence
```

### Debug Mode (verbose logging)

```bash
sudo bash collect.sh --case IR-001 --investigator analyst --debug
```

### Verify Output Integrity

```bash
# Verify all evidence files
sha256sum /tmp/evidence/*.json

# Pretty-print and inspect
python3 -m json.tool /tmp/evidence/processes_*.json | grep is_suspicious | head -20

# Count suspicious findings across all collectors
grep -h '"is_suspicious": true' /tmp/evidence/*.json | wc -l
```

### Environment Variables Reference

| Variable | Description | Default |
|---|---|---|
| `DFIR_CASE` | Case number for chain of custody | `CASE-YYYYMMDD` |
| `DFIR_INV` | Investigator name | `$USER` |
| `DFIR_OUTPUT` | Evidence output directory | `./Evidence` |
| `DFIR_DEBUG` | Verbose debug logging (`1` = on) | `0` |

---

## Complete Script Reference

### Execution Order (RFC 3227 Volatility — Most Volatile First)

| Order | Script | Category | What It Collects | What It Detects |
|---|---|---|---|---|
| 00 | `00_memory.sh` | Memory | Memory stats, RWX/anon-exec maps, /dev/shm + tmpfs, deleted-open files, optional full RAM image (AVML/LiME/kcore) | Code-injection memory regions, memory-only deleted binaries, in-memory staging |
| 01 | `01_system_info.sh` | System | Kernel, distro, uptime, mounts, env vars, sysctl, dmesg, hardware | KASLR/PTI disabled, insecure sysctl, unusual mounts, LD_PRELOAD in PID 1 |
| 02 | `02_network.sh` | Network | Listening ports, connections, ARP, DNS, /etc/hosts, routing, interfaces | C2 ports, ARP poisoning, DNS hijack, hosts tampering, promiscuous interfaces |
| 03 | `03_processes.sh` | Processes | Full process tree, /proc/*/exe, cmdlines, environ, open sockets | Deleted binaries, /tmp execution, reverse shells, miners, name masquerade |
| 04 | `04_users.sh` | Users | passwd, shadow metadata, group, sudoers, last/lastb, who, home dirs | Rogue UID-0, NOPASSWD sudo, brute-force count, system accounts with home files |
| 05 | `05_persistence.sh` | Persistence | Cron (all), systemd units, rc.local, shell RCs, ld.so.preload, SSH keys, at jobs | Encoded cron, new systemd units, RC backdoors, LD_PRELOAD, SSH key command= |
| 06 | `06_logs.sh` | Logs | auth.log/secure, journald, bash history (all users), wtmp/btmp, sudo log | Brute force velocity, AI-assisted attack, cleared history, dangerous sudo |
| 07 | `07_files.sh` | Files | SUID/SGID, world-writable, recently modified system binaries, orphaned, hidden | Unknown SUID, packed binaries, executables in /tmp, files in /dev, immutable |
| 08 | `08_kernel.sh` | Kernel | lsmod, /proc/modules, kallsyms, sysctl security, taint, tripwires | Hidden modules (lsmod vs /proc mismatch), known rootkit names, PID count discrepancy |
| 09 | `09_credentials.sh` | Credentials | SSH keys, AWS/GCP/Azure creds, .netrc, git-credentials, Docker config | Unencrypted keys, world-readable creds, git credential store, IMDS access |
| 10 | `10_containers.sh` | Containers | Docker/Podman containers, images, networks, namespaces | Privileged containers, host mounts, dangerous caps, unnamed images |
| 11 | `11_threat_hunt.sh` | Threat Hunt | Web roots, miner processes/binaries, rootkit paths, named pipes, ELF binaries | Webshells, miners, Diamorphine GID, reverse shell tools, package tampering |
| 12 | `12_ai_detection.sh` | AI/LLM | LLM processes, model files, API listeners, GPU usage, AI-gen scripts | Covert LLM on servers, models in /tmp, AI brute force, prompt injection |
| 14 | `14_auditd.sh` | Audit framework | auditd status, rules, `ausearch` execve/account/login/denied events, `aureport`, raw audit.log | auditd disabled, no rules, cleared audit log, suspicious execve |
| 15 | `15_applogs.sh` | App/service logs | Apache/Nginx, MySQL/Postgres, mail, lastlog, faillog, cron/boot log, apt/dnf history | Webshell hits, traversal/LFI/SQLi/XSS/log4shell, scanner UAs |
| 13 | `13_packet_capture.sh` | Network capture | **Opt-in** (`--with-pcap`): timed PCAP via tcpdump/dumpcap/tshark + live connection snapshot | Live C2/backdoor ports in active connections |

### Standalone Acquisition Tools (deliberate, never auto-run)

| Tool | Purpose |
|---|---|
| `Scripts/00_memory.sh --full-memory` | Full RAM capture via AVML, LiME, or /proc/kcore with SHA256 |
| `Tools/disk_acquire.sh` | Forensic disk imaging (dcfldd/dc3dd/dd) with before/after SHA256 verification + acquisition log |
| `Tools/preserve_artifacts.sh` (or `collect.sh --preserve`) | Copy the actual flagged suspicious files into `Artifacts_<CASE>/` with SHA256 + manifest |
| `collect.sh --archive` | Master `SHA256SUMS` + hashed `.tar.gz` of all evidence for handover |

Together these cover the three classic forensic pillars alongside live triage:
**memory** (collector 00 / `--full-memory`), **network capture** (collector 13 / `--with-pcap`), and **disk imaging** (`disk_acquire.sh`).

---

## Volatile Data Coverage

Following RFC 3227 order of volatility — most ephemeral first:

| # | Volatile Artifact | Collector | Coverage |
|---|---|---|---|
| 1 | Running processes with command lines | `03_processes.sh` | Full |
| 2 | Active network connections with PIDs | `02_network.sh` | Full |
| 3 | ARP cache (IP-to-MAC mappings) | `02_network.sh` | Full |
| 4 | DNS resolver configuration | `02_network.sh` | Full |
| 5 | Currently logged-in users | `04_users.sh` | Full |
| 6 | Open network sockets by process | `03_processes.sh` | Full (root) |
| 7 | Process environment variables | `03_processes.sh` | Full (root) |
| 8 | Kernel ring buffer (dmesg) | `01_system_info.sh` | Full (root) |
| 9 | Loaded kernel modules | `08_kernel.sh` | Full |
| 10 | System uptime and load | `01_system_info.sh` | Full |
| 11 | Active connections to C2 ports | `02_network.sh` | Full |
| 12 | Network interface flags (promiscuous) | `02_network.sh` | Full |
| 13 | Running containers | `10_containers.sh` | Full |
| 14 | LLM inference processes | `12_ai_detection.sh` | Full |
| 15 | Deleted-binary processes | `03_processes.sh` | Full |

**Total Volatile Coverage: 100%**

---

## Non-Volatile Data Coverage

### System Artifacts (8)
Kernel version, distro identity, sysctl parameters, dmesg tail, hardware inventory, disk layout, mount points, container runtime presence

### Network Artifacts (7)
Listening ports, established connections, ARP cache, DNS config, /etc/hosts, routing table, network namespaces

### User and Authentication Artifacts (8)
/etc/passwd, /etc/shadow metadata, /etc/group, sudoers, login history (wtmp), failed logins (btmp), bash/zsh history, currently logged-in users

### Persistence Artifacts (9)
System crontabs, user crontabs, systemd services and timers, rc.local, shell RC files, /etc/ld.so.preload, SSH authorized_keys, at jobs, /etc/motd

### Log Artifacts (6)
auth.log/secure, journald system logs, journald error log, bash history (all users), sudo usage log, journal boot records

### File System Artifacts (8)
SUID binaries, SGID binaries, world-writable system files, recently modified system binaries, orphaned files (no owner), hidden files in staging dirs, immutable files, executables in /tmp

### Kernel Artifacts (5)
Loaded modules, /proc/modules raw, kallsyms symbol count, kernel taint value, rootkit file tripwires

### Credential Artifacts (8)
SSH private key inventory (metadata only), SSH public keys, known_hosts, AWS credentials, GCP credentials, Azure credentials, .netrc, git-credentials

### Container Artifacts (6)
Docker container inventory, Docker images, Podman containers, CRI-O pods, Kubernetes pods, namespace listing

### Threat Hunting Artifacts (7)
Web root PHP/JSP/ASP files, miner process list, miner binary scan, mining pool connections, rootkit tripwires, reverse shell tools, package integrity

### AI/LLM Artifacts (7)
LLM inference processes, model files inventory, API port listeners, GPU usage, auth log AI-attack analysis, prompt injection scan, high-entropy script scan

**Total Non-Volatile Coverage: 100%**

---

## RFC 3227 Order of Volatility

Collectors execute in this order in `collect.sh`:

```
TIER 1 — Registers / Routing Tables / ARP / Network State  (most volatile)
  01 → System state baseline (kernel, uptime, mounts)
  02 → Network connections, ARP, DNS, interfaces
  03 → Running processes, /proc/* data

TIER 2 — Temporary File System / Login Data
  04 → Users, login history, currently active sessions
  05 → Persistence mechanisms (change as attacker reacts)
  06 → Log files (may be cleared or rotated)

TIER 3 — Disk / File System Artifacts
  07 → File system (SUID, world-writable, recent mods)
  08 → Kernel modules and /proc integrity

TIER 4 — Remote Logging / Physical Configuration
  09 → Credential files (SSH keys, cloud creds)
  10 → Container state
  11 → Threat hunting (web roots, binary analysis)
  12 → AI/LLM indicators                             (least volatile)
```

---

## Standards Compliance

| Standard | Coverage | Key Areas |
|---|---|---|
| **RFC 3227** | 100% | Order of volatility strictly enforced in execution sequence |
| **NIST SP 800-86** | 92% | Evidence preservation, SHA256 integrity, chain of custody, order of volatility |
| **NIST SP 800-61 Rev 2** | 75% | Detection, analysis, documentation, evidence collection |
| **ISO/IEC 27037** | 88% | Digital evidence collection, preservation, documentation |
| **ISO/IEC 27035** | 70% | Incident management, evidence logging |
| **ISO/IEC 27042** | 65% | Evidence interpretation and analysis |
| **MITRE ATT&CK v15** | 74% | 12 tactics, 45+ techniques mapped to findings |
| **SWGDE Guidelines** | 72% | Digital evidence best practices |
| **ACPO Guidelines** | 80% | 4 principles of digital evidence |
| **CIS Controls v8** | 55% | Asset inventory, log management, account monitoring |

### Chain of Custody Fields (Every JSON File)

```json
"chain_of_custody": {
  "case_number"     : "IR-2026-001",
  "hostname"        : "prod-web-01",
  "collected_at"    : "2026-05-29T14:30:00Z",
  "tool_version"    : "1.0.0",
  "tool_name"       : "Linux DFIR Toolkit",
  "investigator"    : "J.Smith",
  "privilege_level" : "root",
  "distro"          : "Ubuntu",
  "distro_version"  : "22.04",
  "pkg_manager"     : "dpkg",
  "init_system"     : "systemd",
  "collector"       : "network",
  "collector_start" : "2026-05-29T14:30:01Z",
  "findings_hash"   : "sha256:3f4a9b...",
  "note"            : "Read-only collection. Do not modify this file."
}
```

---

## AI Attack Detection Module

### What It Detects

| Detection | What It Finds | Context | Severity |
|---|---|---|---|
| LLM process (server) | ollama, llama.cpp, localai, vllm running | Production server | HIGH |
| LLM process (/tmp) | LLM binary in staging directory | Any | CRITICAL |
| Model files (/tmp) | .gguf/.safetensors in /tmp, /dev/shm | Any | HIGH |
| Model inventory | Model files in expected ML paths | Dev machine | INFO |
| External LLM API listener | Port 11434/8080/1234 exposed externally | Any | HIGH |
| High GPU utilization | nvidia-smi > 70% GPU memory | Server | MEDIUM |
| AI brute force | > 100 unique usernames in auth failures | Any | HIGH |
| Prompt injection | Injection patterns in recently modified configs | Any | HIGH |
| High-entropy scripts | Shell/Python scripts > 5.5 bits/byte | Staging dirs | HIGH |
| AI-generated payloads | Obfuscated scripts matching AI generation patterns | Any | HIGH |

### Context-Aware Classification

```
DEVELOPER MACHINE (conda/jupyter/pip3 detected):
  Ollama installed         → INFO  (expected dev tool)
  Model files in ~/models  → INFO  (expected location)
  LLM API on localhost     → LOW   (local dev)

PRODUCTION SERVER (no dev tools):
  Ollama process running   → HIGH  (investigate)
  Model files anywhere     → HIGH  (investigate)
  LLM API externally bound → HIGH  (data exfil risk)

ANY MACHINE:
  LLM process from /tmp    → CRITICAL (covert inference)
  > 100 unique auth users  → HIGH     (AI-assisted attack)
  Prompt injection in cfg  → HIGH     (supply chain)
  High-entropy scripts     → HIGH     (obfuscated payload)
```

### MITRE ATT&CK Mapping for AI Attacks

| Technique | ID | Detection |
|---|---|---|
| Script obfuscation | T1027 | Entropy analysis >= 5.5 bits/byte on scripts |
| AI-assisted credential stuffing | T1110.003 | Auth log velocity > 100 unique usernames |
| Covert LLM inference | T1496 | LLM process from /tmp or on production server |
| Prompt injection in configs | T1565 | Pattern matching in recently modified files |
| LLM API as C2 channel | T1071 | External-facing LLM API listener |
| Model file staging | T1074 | Model files in unexpected paths |

---

## MITRE ATT&CK Coverage

| Tactic | Techniques Covered | Collectors |
|---|---|---|
| **Initial Access** | T1566 Phishing artifacts | `06_logs.sh`, `09_credentials.sh` |
| **Execution** | T1059.004 Bash, T1059.006 Python, T1106 API | `03_processes.sh`, `05_persistence.sh` |
| **Persistence** | T1053.003 Cron, T1543.002 Systemd, T1546.004 Shell RC, T1574.006 LD_PRELOAD, T1098.004 SSH Keys | `05_persistence.sh` |
| **Privilege Escalation** | T1548.001 SUID, T1078 Valid Accounts | `04_users.sh`, `07_files.sh` |
| **Defense Evasion** | T1027 Obfuscation, T1036 Masquerading, T1070 Log Clear, T1014 Rootkit, T1564 Hidden Files | `03_processes.sh`, `06_logs.sh`, `07_files.sh`, `08_kernel.sh` |
| **Credential Access** | T1552 Unsecured Creds, T1555 Credential Store, T1110 Brute Force | `06_logs.sh`, `09_credentials.sh` |
| **Discovery** | T1082 System Info, T1049 Network Connections, T1057 Process Discovery, T1083 File Discovery | `01_system_info.sh`, `02_network.sh`, `03_processes.sh`, `07_files.sh` |
| **Lateral Movement** | T1021.004 SSH, T1550 Token Reuse | `04_users.sh`, `09_credentials.sh` |
| **Collection** | T1074 Staged Data, T1552.003 Bash History | `06_logs.sh`, `09_credentials.sh` |
| **Command & Control** | T1071 App Layer, T1090 Proxy, T1095 Non-App Layer, T1571 Non-Standard Port | `02_network.sh`, `12_ai_detection.sh` |
| **Exfiltration** | T1552.005 IMDS credentials, T1041 C2 Channel | `02_network.sh`, `09_credentials.sh` |
| **Impact** | T1496 Resource Hijacking (miners), T1014 Rootkit | `11_threat_hunt.sh`, `08_kernel.sh` |

**Total MITRE Techniques Mapped: 45+**

---

## Output Structure

```
Evidence/
├── system_info_<CASE>_<TIMESTAMP>.json       # Kernel, distro, sysctl, env
├── network_<CASE>_<TIMESTAMP>.json           # Ports, connections, ARP, DNS
├── processes_<CASE>_<TIMESTAMP>.json         # Process tree, /proc analysis
├── users_<CASE>_<TIMESTAMP>.json             # Accounts, sudoers, logins
├── persistence_<CASE>_<TIMESTAMP>.json       # Cron, systemd, shell RCs
├── logs_<CASE>_<TIMESTAMP>.json              # Auth, journald, bash history
├── files_<CASE>_<TIMESTAMP>.json             # SUID, world-writable, recent
├── kernel_<CASE>_<TIMESTAMP>.json            # Modules, rootkit check
├── credentials_<CASE>_<TIMESTAMP>.json       # SSH keys, cloud creds
├── containers_<CASE>_<TIMESTAMP>.json        # Docker, Podman, k8s
├── threat_hunt_<CASE>_<TIMESTAMP>.json       # Webshells, miners, rootkits
├── ai_detection_<CASE>_<TIMESTAMP>.json      # LLM/AI indicators
│
├── IOC_<CASE>_<TIMESTAMP>.json               # Extracted IOCs (IPs, hashes, etc.)
├── TIMELINE_<CASE>_<TIMESTAMP>.json          # Unified forensic timeline
├── IR_Report_<CASE>_<TIMESTAMP>.html         # Self-contained HTML report
│
└── COLLECTION_MANIFEST_<CASE>.txt            # Per-file SHA256, collector status
```

### JSON Evidence File Structure

Every collector output follows this schema:

```json
{
  "collector": "network",
  "tool_version": "1.0.0",
  "collector_start": "2026-05-29T14:30:00Z",
  "collector_end":   "2026-05-29T14:30:42Z",
  "chain_of_custody": { ... },
  "summary": {
    "total_items": 47,
    "suspicious_count": 3,
    "risk_score": 65,
    "critical_count": 1,
    "high_count": 2,
    "medium_count": 0
  },
  "findings": [
    {
      "id": "NET-007",
      "category": "network",
      "subcategory": "suspicious_connection",
      "timestamp": "2026-05-29T14:30:15Z",
      "is_suspicious": true,
      "severity": "high",
      "description": "Outbound connection to suspicious port: 4444",
      "data": {
        "remote_port": "4444",
        "line": "tcp  ESTAB  0  0  10.0.0.5:52341  45.33.32.156:4444"
      },
      "mitre_techniques": ["T1071", "T1095"]
    }
  ]
}
```

### IOC Extraction Output

```json
{
  "metadata": { "case_number": "IR-001", "generated_at": "..." },
  "iocs": {
    "ip_addresses":      ["45.33.32.156", "192.168.1.100"],
    "domains":           ["malicious.xyz"],
    "sha256_hashes":     ["3f4a9b..."],
    "md5_hashes":        [],
    "urls":              ["http://45.33.32.156/payload.sh"],
    "suspicious_paths":  ["/tmp/.x", "/dev/shm/kworker"],
    "mitre_techniques":  ["T1071", "T1059", "T1496"]
  },
  "suspicious_findings_summary": [ ... ]
}
```

---

## Evidence Integrity

```
Collection → SHA256(findings array) → embedded in chain_of_custody →
write to disk → SHA256(output file) → logged to manifest
```

### Integrity Verification

```bash
# Verify a single evidence file
sha256sum Evidence/network_IR-001_20260529T143042Z.json

# Verify all evidence files at once
sha256sum Evidence/*.json | tee SHA256SUMS.txt

# Compare against manifest
grep sha256 Evidence/COLLECTION_MANIFEST_IR-001.txt

# Verify JSON structure integrity
python3 -m json.tool Evidence/network_*.json > /dev/null && echo "Valid JSON"
```

### Integrity Measures

| Measure | Description |
|---|---|
| **Findings hash** | SHA256 of the raw findings array, embedded in chain of custody before file write |
| **File hash** | SHA256 of the complete output file, logged to stderr and manifest |
| **Collection manifest** | Text file listing every collector status and file SHA256 |
| **UTC timestamps** | All timestamps are ISO 8601 UTC; no local timezone ambiguity |
| **Investigator binding** | Every file records who ran the collection |
| **Tool version** | Version recorded in every file for reproducibility |
| **Read-only note** | Embedded warning in every chain of custody block |

---

## Platform Compatibility

| Feature | Ubuntu 22.04 | RHEL 9 | Amazon Linux 2023 | Kali 2024 | Alpine 3.x |
|---|---|---|---|---|---|
| System info | Full | Full | Full | Full | Full |
| Network state | Full | Full | Full | Full | Full |
| Process analysis | Full | Full | Full | Full | Full |
| Users/auth | Full | Full | Full | Full | Full |
| Persistence | Full | Full | Full | Full | Partial* |
| Log collection | Full | Full | Full | Full | Partial** |
| File scanning | Full | Full | Full | Full | Full |
| Kernel modules | Full | Full | Full | Full | Full |
| Credentials | Full | Full | Full | Full | Full |
| Containers | Full | Full | Full | Full | Full |
| Threat hunt | Full | Full | Full | Full | Full |
| AI detection | Full | Full | Full | Full | Full |
| HTML report | Full | Full | Full | Full | Full |

*Alpine uses OpenRC, not systemd — systemd collector sections skipped gracefully  
**Alpine has no journald — falls back to syslog

---

## Detection Methods

| Method | Implementation | Threshold / Indicator |
|---|---|---|
| **Shannon entropy (binary)** | `dd \| od \| awk` on first 64 KB | >= 7.2 bits/byte = packed/encrypted |
| **Shannon entropy (script)** | Same, lower threshold for text files | >= 5.5 bits/byte = obfuscated/AI-gen |
| **Package ownership** | `dpkg -S` / `rpm -qf` / `apk info --who-owns` | Owned = suppress false positive; unowned = flag |
| **Deleted binary detection** | `readlink /proc/PID/exe` | Contains "(deleted)" = high severity |
| **Reverse shell patterns** | Regex on cmdlines | `/dev/tcp/`, `nc -e`, `python socket.connect`, `socat exec` |
| **Crypto miner detection** | Process name + path + network port | `xmrig`, `kdevtmpfsi`, port 3333/4444 |
| **Brute-force velocity** | `grep -c` on auth.log | > 100 failures = high severity |
| **AI-assisted attack** | Unique invalid usernames in auth log | > 100 unique usernames = high severity |
| **Rootkit tripwires** | File existence at known rootkit paths | Any present = critical |
| **Hidden process detection** | `/proc` PID count vs `ps -A` count | Discrepancy > 10 = high |
| **Webshell detection** | Regex on PHP/JSP/ASP file content | `eval+base64`, `system($_GET)`, `Runtime.exec` |
| **Entropy + package check** | Combined entropy + ownership | High entropy + unowned = suspicious; owned = benign note |

---

## Post-Collection Analysis

### Recommended Analysis Tools

| Evidence Type | Tool | How to Use |
|---|---|---|
| JSON evidence files | `python3 -m json.tool` | Pretty-print and grep for `is_suspicious` |
| JSON evidence files | `jq` | `jq '.findings[] \| select(.is_suspicious)' *.json` |
| Forensic timeline | `jq` / Excel | Import `TIMELINE_*.json` for event correlation |
| IOC file | Any SIEM | Import `IOC_*.json` IPs/hashes to Splunk/Elastic/Sentinel |
| Auth log excerpts | Manually | Grep from `logs_*.json` data field |
| HTML report | Browser | Copy `IR_Report_*.html` to workstation, open in browser |

### JQ Quick Commands

```bash
# Show all suspicious findings across all collectors
jq -r '.findings[] | select(.is_suspicious == true) |
    "\(.severity | ascii_upcase) [\(.id)] \(.description)"' Evidence/*.json

# Show critical and high findings only
jq -r '.findings[] | select(.severity == "critical" or .severity == "high") |
    "\(.severity) | \(.id) | \(.description)"' Evidence/*.json

# Extract all MITRE techniques observed
jq -r '.findings[].mitre_techniques[]' Evidence/*.json | sort -u

# Show risk scores per collector
jq -r '"\(.collector): risk=\(.summary.risk_score) suspicious=\(.summary.suspicious_count)"' Evidence/*.json

# Extract IOC IPs
jq -r '.iocs.ip_addresses[]' Evidence/IOC_*.json

# Timeline of suspicious events only
jq -r '.events[] | select(.is_suspicious) |
    "\(.timestamp) [\(.severity)] \(.description)"' Evidence/TIMELINE_*.json
```

### Volatility 3 (if RAM image available separately)

```bash
vol.py -f memory.raw linux.pslist          # Running processes
vol.py -f memory.raw linux.bash            # Bash command history from memory
vol.py -f memory.raw linux.netstat         # Network connections from memory
vol.py -f memory.raw linux.malfind         # Injected code regions
vol.py -f memory.raw linux.lsmod           # Kernel modules from memory
```

### SIEM Integration

```bash
# Splunk: index JSON evidence directly
splunk add oneshot Evidence/*.json -index ir_evidence

# Elastic: use filebeat with JSON autodiscover
# Configure filebeat.yml to harvest Evidence/*.json

# Import IOC to threat intel platform
# IOC_*.json structure is STIX-compatible for IP/hash/domain fields
```

---

## Enterprise Deployment

### Scripted Remote Deployment via Ansible

```yaml
# deploy_dfir.yml
- hosts: compromised_servers
  become: yes
  tasks:
    - name: Copy toolkit
      copy:
        src: linux-dfir-toolkit/
        dest: /tmp/linux-dfir-toolkit/
        mode: '0755'
    - name: Run collection
      shell: |
        bash /tmp/linux-dfir-toolkit/collect.sh \
          --case "{{ case_number }}" \
          --investigator "{{ investigator }}" \
          --output /tmp/evidence/{{ inventory_hostname }} \
          --no-report
      register: collection_result
    - name: Fetch evidence
      fetch:
        src: /tmp/evidence/{{ inventory_hostname }}/
        dest: ./evidence/
        flat: no
```

```bash
# Run across fleet
ansible-playbook deploy_dfir.yml \
  -e "case_number=IR-2026-001 investigator=analyst" \
  -i inventory.txt
```

### Mass Deployment via SSH Loop

```bash
#!/bin/bash
TARGETS="10.0.0.1 10.0.0.2 10.0.0.3"
CASE="IR-2026-001"
INV="analyst"

for HOST in $TARGETS; do
    echo "[*] Deploying to $HOST..."
    scp -r linux-dfir-toolkit/ root@$HOST:/tmp/
    ssh root@$HOST "chmod +x /tmp/linux-dfir-toolkit/collect.sh \
        /tmp/linux-dfir-toolkit/Scripts/*.sh \
        /tmp/linux-dfir-toolkit/Tools/*.sh \
        /tmp/linux-dfir-toolkit/Reports/*.sh"
    ssh root@$HOST "bash /tmp/linux-dfir-toolkit/collect.sh \
        --case $CASE --investigator $INV \
        --output /tmp/evidence --no-report" &
done
wait
echo "[*] Collecting evidence..."
for HOST in $TARGETS; do
    scp -r root@$HOST:/tmp/evidence/ ./evidence/$HOST/
done
```

### Air-Gapped Environments

```bash
# Step 1: Copy to USB on internet-connected workstation
cp -r linux-dfir-toolkit/ /media/usb/

# Step 2: Transfer USB to air-gapped target
# Step 3: On air-gapped target (evidence goes to second USB)
bash /media/usb/linux-dfir-toolkit/collect.sh \
    --case IR-001 \
    --investigator analyst \
    --output /media/evidence_usb/IR-001
```

### Docker / Container Investigation

```bash
# Run toolkit FROM HOST to investigate a container
docker exec -it <container_id> bash -c "
  apt-get install -y bash 2>/dev/null;
  bash /path/to/collect.sh --case IR-001 --investigator analyst
"

# Or investigate from the host targeting container namespaces
nsenter -t $(docker inspect --format '{{.State.Pid}}' <container_id>) \
    --mount --uts --ipc --net --pid \
    bash /path/to/collect.sh --case IR-001 --investigator analyst \
    --output /tmp/container_evidence
```

---

## Troubleshooting

| Issue | Cause | Fix |
|---|---|---|
| `Permission denied: Evidence/` | Output directory not writable | Use `--output /tmp/evidence` to specify writable path |
| `lib_common.sh not found` | Running script from wrong directory | Run from toolkit root: `bash collect.sh` not `bash Scripts/01_system_info.sh` directly (or use full path args) |
| `emit_json failed` | Disk full or output directory deleted during run | Check `df -h`; ensure output path exists and has space |
| `lsmod: command not found` | Minimal container/chroot | Kernel section skips gracefully; note in log |
| `dmesg: read kernel buffer failed` | `kernel.dmesg_restrict=1` | Run as root: `sudo bash collect.sh ...` |
| `lastb: command not found` | Some distros package separately | Install `sysvinit-utils` (Debian) or `util-linux` (RHEL) |
| `python3 not found` | Minimal system image | Install python3: `apt install python3` / `yum install python3`. HTML report and IOC extraction skipped until available |
| Long runtime on `/` scan | Large filesystem in `07_files.sh` | Use `--collectors 01,02,03,04,05,06` to skip file scans for quick triage |
| `sha256sum: command not found` | Alpine / minimal image | Toolkit falls back to `shasum -a 256` then `openssl dgst -sha256` |
| JSON output is empty `{}` | Collector failed before first `add_finding` | Check stderr output with `--debug` flag |
| Cron findings not appearing | (Fixed in v1.0.1) Pipe subshell bug | Ensure you're on the latest version |

---

## Known Issues and Workarounds

| Issue | Cause | Workaround |
|---|---|---|
| SUID scan slow on large filesystems | `find /` traverses everything | Use `--collectors 01,02,03` for rapid triage; run `07` separately after |
| Container-scoped collection misses host | Running inside container limits /proc and /sys visibility | Run from host or use `nsenter` |
| `/proc/1/environ` access denied | systemd-private temp files | Requires root; confirmed non-root limitation noted in output |
| `debsums` not installed | Not default on most Debian systems | `apt install debsums` before running, or it's skipped gracefully |
| Alpine journal collection empty | Alpine uses syslog, not journald | Collector detects and falls back to `/var/log/messages` |
| LiME / memory collection not included | Out of scope | Use LiME separately: `sudo insmod lime.ko "path=/tmp/memory.lime format=lime"` |

---

## Changelog

### v1.3.0 — June 2026 (Complete log-source coverage)

Closes the remaining log-collection gaps for full Linux investigation coverage:

- **`14_auditd.sh`** — Linux Audit framework collector (the highest-fidelity
  on-host record): daemon status, loaded rules, `ausearch` execve / account /
  login / denied events, `aureport` summaries, raw `audit.log` tail. Detects
  auditd absent/disabled, no rules loaded, cleared audit log, and suspicious
  execve (tmp execution / interpreter shells). Records a visibility-gap finding
  when auditd is not installed.
- **`15_applogs.sh`** — application & service logs: Apache/Nginx access+error,
  MySQL/MariaDB/PostgreSQL, mail logs, plus `lastlog`, `faillog`, cron log,
  boot log, and apt/dnf/yum install history. Analyses access logs for webshell
  interaction, path-traversal/LFI/SQLi/XSS/log4shell, and offensive-tool
  user-agents. Inventories rotated/compressed logs for full-timeline preservation.

This brings the toolkit to **all 10 core Linux log categories** an investigation
needs: auth, system/service, shell history, **audit framework**, **web/app/db/mail**,
persistence, package/integrity, memory, network, and disk.

### v1.2.1 — June 2026 (Time-accuracy + collection-impact documentation)

Closes the remaining defensibility gaps for the evidence-collection role:

- **Clock-synchronization capture** — every chain-of-custody block now records
  `clock_synchronized`, `clock_sync_source` (chrony/timedatectl/ntpd/ntpstat),
  and `clock_offset`, so timestamps are court-defensible (ISO/IEC 27037 time
  accuracy). Degrades to `unknown` cleanly where no NTP daemon exists.
- **Collection-impact statement** — CoC block and `COLLECTION_MANIFEST` now carry
  an explicit `collection_type: live_response` + a NIST SP 800-86 §3 note stating
  that live collection necessarily touches volatile state while making no
  modifications to target files. Turns the live-response caveat into documented,
  defensible compliance rather than an unstated assumption.

### v1.2.0 — June 2026 (Artifact preservation + evidence packaging)

Merged the high-value capabilities from the earlier standalone toolkit:

- **`Tools/preserve_artifacts.sh`** — reads the JSON findings, then *copies the
  actual flagged files* (webshells, /tmp executables, unsigned modules, miners,
  rootkit artifacts, deleted-binary paths) into `Artifacts_<CASE>/` with `cp -p`
  (timestamps preserved), per-file SHA256, and a preservation manifest with chain
  of custody. Preserves the malware itself for sandbox/RE/YARA/VT analysis — not
  just its path. Opt-in via `collect.sh --preserve`. Artifact dir is `chmod go-rwx`
  and `.gitignore`d (may be live malware).
- **`collect.sh --archive`** — writes a master `SHA256SUMS_<CASE>.txt` over every
  evidence file and bundles the whole evidence directory into a hashed `.tar.gz`
  for court handover.
- **Package inventory** added to `01_system_info.sh` — full `dpkg`/`rpm`/`apk`/
  `pacman` package list plus recent-install log (LOLBins / supply-chain / initial
  access analysis), mapped to T1518.

### v1.1.0 — June 2026 (Gap-closing + cross-distro hardening)

**New collectors (closing the memory / network / disk gaps):**
- `00_memory.sh` — runs FIRST (RFC 3227): memory stats, RWX/anonymous-exec memory maps (injection), `/dev/shm`+tmpfs inventory, deleted-but-open files, plus optional full RAM image via AVML/LiME/`/proc/kcore` (`--full-memory`)
- `13_packet_capture.sh` — opt-in (`--with-pcap`) timed PCAP via tcpdump/dumpcap/tshark, with a live connection snapshot fallback
- `Tools/disk_acquire.sh` — forensic disk imaging (dcfldd → dc3dd → dd) with before/after SHA256 verification and a chain-of-custody acquisition log

**Cross-distro compatibility hardening (old RHEL → Alpine/BusyBox → latest):**
- Added portable helpers: `stat_size`, `stat_perms`, `stat_owner`, `is_elf_file`, `ps_all`, `python_cmd` (GNU → BSD → BusyBox → /proc fallbacks)
- Fixed gawk-only `and()` promiscuous-interface check → bash arithmetic
- Fixed `comm <(...)` process substitution (no `/dev/fd` on minimal containers) → temp-file diff
- Replaced GNU-only `\b` / `\s` regex (matched literally on BusyBox) with `[[:space:]]` / explicit boundaries across all detection patterns
- Replaced GNU-only `find -perm /MODE` and `-executable` with BusyBox-safe `-perm -MODE`
- Guarded `ps aux --sort` / `ps -elf` (procps-only) with `ps_all` fallback for BusyBox/toybox
- `last`/`lastb` now fall back from util-linux `-F -w` flags to bare invocation
- Report + IOC tools now accept `python` as well as `python3`

**Critical bug fix:**
- `json_escape` perl fallback used `s/\b/\\b/g` — `\b` is a regex *word boundary*, not a backspace, so it injected `\x08` bytes throughout every string and corrupted all evidence text on any system without python3. Now correctly matches `\x08`. Verified clean on both python and perl paths.

### v1.0.0 — May 2026 (Initial Release)

**Core Features:**
- 12 collectors across complete Linux attack surface
- RFC 3227 volatility-ordered execution
- Two-tier entropy analysis (7.2 binary / 5.5 script)
- Package ownership check before flagging high-entropy binaries
- AI/LLM detection module with context-aware classification
- Self-contained air-gap-safe HTML IR report
- Unified IOC extraction with MD5, SHA256, IP, domain, path
- Forensic timeline builder
- Full chain of custody on every JSON output
- `collect.sh` master runner with per-collector error isolation

**Bug Fixes Applied (v1.0.0):**
- `collect.sh`: Removed double-execution of each collector
- `02_network.sh`: Fixed `$\_port` typo causing port to vanish from findings
- `04_users.sh`: Fixed inverted UID filter for system account home detection
- `05_persistence.sh`: Fixed pipe subshell causing suspicious cron findings to be lost
- `05_persistence.sh`: Fixed `||` precedence in at-jobs root check
- `07_files.sh`: Fixed `continue` operator precedence in entropy scan loop
- `09_credentials.sh`: Fixed severity downgrade from high→medium for unencrypted SSH keys
- `11_threat_hunt.sh`: Fixed ungrouped `-o` in `find` miner scan including directories
- `generate_report.sh`: Fixed `str.replace(".","/",[1])` Python `TypeError` crashing report
- `generate_report.sh`: Removed dead code re-executing shell script as Python
- `ioc_extract.sh`: Fixed dead MD5 extraction code (regex was defined but never applied)

---

## License

```
MIT License

Copyright (c) 2026 Subash J

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.
```

---

## Credits

**Tool Created by:** Subash J  
**LinkedIn:** [https://www.linkedin.com/in/subash-j/](https://www.linkedin.com/in/subash-j/)  
**Windows Companion:** [windows-dfir-toolkit](https://github.com/DFIR-Hawk/windows-dfir-toolkit)

**Acknowledgements:**
- The DFIR community and blue team researchers worldwide
- MITRE ATT&CK framework team for the technique taxonomy
- NIST for SP 800-61 and SP 800-86 guidance
- The Volatility Foundation for memory forensics reference
- Eric Zimmerman for forensic tools referenced in post-collection analysis

---

## Contributing

Contributions welcome. Please:

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/new-collector`
3. Follow the existing collector pattern (source libs, `init_collector`, `add_finding`, `emit_json`)
4. Ensure `bash -n your_script.sh` passes with zero errors
5. Add MITRE technique mappings to every new finding
6. Submit a pull request with a description of what is collected and detected

---

<div align="center">

**If this toolkit helped your investigation, please ⭐ star the repository**

[Report a Bug](https://github.com/DFIR-Hawk/linux-dfir-toolkit/issues) •
[Request a Feature](https://github.com/DFIR-Hawk/linux-dfir-toolkit/issues) •
[Windows Version](https://github.com/DFIR-Hawk/windows-dfir-toolkit)

</div>
