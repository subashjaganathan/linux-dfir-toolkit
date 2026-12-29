<div align="center">

# Linux DFIR Toolkit v1.2.0

### Professional Linux Incident Response Evidence Collection Toolkit

*Sibling of the [Windows DFIR Toolkit](https://github.com/subashjaganathan/windows-dfir-toolkit) -- same philosophy, output format, and standards.*

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Shell: Bash](https://img.shields.io/badge/Shell-Bash%204%2B-green.svg)](https://www.gnu.org/software/bash/)
[![Platform: Linux](https://img.shields.io/badge/Platform-Linux-blue.svg)](https://kernel.org/)
[![Standard: RFC 3227](https://img.shields.io/badge/Standard-RFC%203227-orange.svg)](https://www.rfc-editor.org/rfc/rfc3227)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red.svg)](https://attack.mitre.org/)
[![Version](https://img.shields.io/badge/Version-1.2.0-brightgreen.svg)](https://github.com/subashjaganathan/linux-dfir-toolkit/releases)

**Evidence collection for Linux with no dependencies, designed to support sound forensic practice.**
**Collects AND detects in a single pass. JSON output with a hash and origin details for every file.**

</div>

---

## What it does, in one paragraph

A compromised Linux host needs evidence collected fast, without altering the
system, in a form that holds up later. Run one command and ~2 minutes later you
have: a plain-language summary with next steps, structured JSON evidence from 20
collectors (each finding mapped to MITRE ATT&CK), the complete `/var/log` tree preserved and hashed, a self-contained
HTML incident report with a risk score, a forensic timeline, and an IOC file --
every artifact SHA256-hashed with an embedded chain of custody. Pure bash, no
packages to install, works air-gapped, runs on any major distribution.

```bash
sudo bash collect.sh --case IR-2026-001 --investigator "J. Smith" --output /mnt/evidence
```

---

## Table of Contents

1. [Why this toolkit](#why-this-toolkit)
2. [Quick start](#quick-start)
3. [Command-line options](#command-line-options)
4. [What it collects](#what-it-collects)
5. [What it detects](#what-it-detects)
6. [Output](#output)
   - [Explain, ask, compare](#explain-ask-compare)
7. [Standards compliance](#standards-compliance)
8. [Design principles](#design-principles)
9. [Requirements & compatibility](#requirements--compatibility)
10. [Integrity & validation](#integrity--validation)
11. [Scope & limitations](#scope--limitations)
12. [Troubleshooting](#troubleshooting)
13. [License & credits](#license--credits)

---

## Why this toolkit

Good tools exist, and some do a part of this job better. Read in December 2026 on the makers' public pages.
We did not compare results side by side for Linux.

| Tool | Better than this toolkit at | This toolkit adds |
|---|---|---|
| [UAC](https://github.com/tclahr/uac) (free) | Runs on any Unix-like system: also AIX, BSD, ESXi, macOS, NetScaler, Solaris. Writes to cloud storage | It also judges what it collects: rules, attack patterns, report, next steps |
| [Velociraptor](https://docs.velociraptor.app/) | Hunting on many managed machines from one server. It also has an [offline collector](https://docs.velociraptor.app/docs/deployment/offline_collections/) that needs no server | A plain-language report with levels, other explanations and next steps, made on the spot |
| [Magnet AXIOM Cyber](https://magnetforensics.com/products/magnet-axiom-cyber/) (paid) | Remote collection from Windows, Mac and Linux, also off the company network, with a vendor behind it | Free, open code, runs from a USB drive in one command |
| EDR products (paid) | They were recording before the attack and can isolate the machine | Works where no EDR was installed |

Use something else when you must collect from many machines at once, recover deleted files from a disk image,
or need a vendor to stand behind the result.

Three reasons it exists:

1. **Zero dependency** -- pure bash using tools already present on any Linux host (`ps`, `ss`, `find`, `awk`, `od`). Can run from read-only media.
2. **Verifiable** -- SHA256 on every output file; chain of custody (case, investigator, host, UTC time, clock-sync status, distro, findings hash) embedded in every JSON.
3. **Collect *and* detect** -- every collector analyses as it collects; each finding carries `is_suspicious`, `severity`, and `mitre_techniques[]`. You get a risk score in minutes.

---

## Quick start

```bash
# 1. Transfer and unzip on the target (or run from USB / read-only media)
unzip linux-dfir-toolkit-v1.1.1.zip
cd linux-dfir-toolkit

# 2. Make executable
chmod +x collect.sh Scripts/*.sh Tools/*.sh Reports/*.sh

# 3. Run a full collection as root (best coverage)
sudo bash collect.sh --case IR-2026-001 --investigator "J. Smith" --output /tmp/evidence

# 4. Review
ls -lh /tmp/evidence/
xdg-open /tmp/evidence/IR_Report_*.html        # open the HTML report
```

**Case metadata resolves in this order:** CLI arg > environment variable
(`DFIR_CASE`, `DFIR_INV`, `DFIR_OUTPUT`) > interactive prompt > sensible default.

---

## Recommended IR run (active investigation)

For a real incident, run as **root** with the full flag set so you capture the
volatile and preservation evidence, not just logs:

```bash
sudo bash collect.sh --case IR-2026-001 --investigator "J. Smith" \
     --output /mnt/evidence --full-memory --with-pcap --preserve --archive
```

| Flag | Adds |
|---|---|
| `--full-memory` | RAM image (catches fileless / in-memory attacks that leave no log) |
| `--with-pcap` | Live network traffic capture |
| `--preserve` | Copies flagged malicious files out with SHA256 |
| `--archive` | One hashed `.tar.gz` of all evidence for handover |

**Verify nothing was missed** (run on the target after collection):

```bash
wc -l < /mnt/evidence/RawLogs_*/varlog_inventory_*.txt   # log files captured
find /var/log -type f | wc -l                            # log files present
```

Matching numbers are your proof that the complete `/var/log` set was preserved.
Run as root for full coverage; as non-root, root-only sources (btmp, faillog,
other users' history, auditd events) are skipped with SKIP notes.

---

## Command-line options

```
sudo bash collect.sh [options]

  --case ID            Case number              (env: DFIR_CASE)
  --investigator NAME  Investigator name        (env: DFIR_INV)
  --output DIR         Evidence output directory(env: DFIR_OUTPUT)
  --collectors LIST    Run only these, e.g. 00,02,03,06
  --profile NAME       triage or full (default full)
  --full-memory        Capture a full RAM image (needs root; put AVML in Tools/)
  --with-pcap          Run a timed packet capture (blocks; needs root)
  --pcap-duration N    Packet capture seconds (default 60)
  --preserve           Copy flagged suspicious files into Artifacts/ (+SHA256)
  --archive            Bundle all evidence into a hashed .tar.gz for handover
  --encrypt-to CERT    Encrypt the archive to an X.509 certificate (implies --archive)
  --timeout N          Per-collector timeout in seconds (default 600; 0=off)
  --no-report          Skip the HTML report and the plain-language summary
  --ai                 Also ask Claude for advice (see below)
  --debug              Verbose logging
```

**Common runs**

```bash
# Full forensic collection with everything
sudo bash collect.sh --case IR-001 --investigator analyst --output /mnt/usb \
     --full-memory --with-pcap --preserve --archive

# Fast triage: memory, system, network, processes, users, persistence, logs, auditd, hooks
sudo bash collect.sh --profile triage --case IR-001 --investigator analyst

# Your own selection of collectors
sudo bash collect.sh --collectors 00,02,03,06,14 --case IR-001 --investigator analyst

# A single collector
sudo bash Scripts/02_network.sh --case IR-001 --investigator analyst --output /tmp/ev
```

### Encrypted handover

Use `--encrypt-to` when evidence travels on a USB stick or through someone else's
storage. Only the holder of the private key can open the archive; nothing on the
target can.

```bash
# Once, on your own workstation. Keep ir-key.pem there.
openssl req -x509 -newkey rsa:4096 -sha256 -days 1825 -subj "/CN=IR evidence" \
     -keyout ir-key.pem -out ir-cert.pem

# On the target: take only the certificate
sudo bash collect.sh --case IR-001 --investigator analyst --output /mnt/usb/ev \
     --encrypt-to ir-cert.pem

# Back on your workstation
openssl cms -decrypt -binary -inform DER -inkey ir-key.pem \
     -in ev_IR-001_<time>.tar.gz.cms -out ev.tar.gz
sha256sum ev.tar.gz      # compare with the ARCHIVE line in the manifest
```

The output folder itself stays unencrypted on the target until you remove it. The
certificate is checked before collection starts. CMS encryption hides the evidence but
does not prove who made it, so record the hashes, or add `--sign`.

---

## What it collects

23 collectors run in RFC 3227 order of volatility (most volatile first).

| # | Collector | Collects |
|---|---|---|
| 00 | Memory | Memory stats, writable+executable (injection) regions, /dev/shm + tmpfs, deleted-but-open files, optional full RAM image |
| 01 | System info | Kernel, distro, uptime, mounts, env, sysctl, dmesg, package inventory |
| 02 | Network | Listening ports, connections, ARP, DNS, /etc/hosts, routing, interfaces |
| 21 | Live state | Tracked connections, local sockets, shared memory, sign-in sessions, SSH agents, resolver state, disks and volumes, saved networks (never passwords), sysstat files, **file capabilities** |
| 03 | Processes | Full process tree, deleted-binary processes, /proc maps, open sockets |
| 04 | Users | passwd, shadow metadata, groups, sudoers, login history, UID-0 accounts |
| 05 | Persistence | Cron, systemd units/timers, rc.local, shell RCs, ld.so.preload, SSH keys, at jobs |
| 06 | Logs | auth.log/secure, journald, syslog family, shell history (all users), wtmp/btmp |
| 14 | Auditd | Audit status/rules, execve / account / login / denied events, aureport |
| 15 | App logs | Apache/Nginx, MySQL/Postgres, mail, lastlog, faillog, cron/boot, package + cloud-init logs |
| 16 | Log preservation | **Entire /var/log tar'd, every file hashed**, rotated/compressed included, binary login records, full journald export, tamper detection |
| 07 | Files | SUID/SGID, world-writable, recently modified binaries, orphaned files, /tmp executables |
| 08 | Kernel | Loaded modules, hidden-module detection, rootkit tripwires, /proc integrity |
| 09 | Credentials | SSH keys, AWS/GCP/Azure creds, .netrc, secrets in history, IMDS access |
| 10 | Containers | Docker/Podman inventory + **container logs**, privileged/escape indicators |
| 11 | Threat hunt | Webshells, crypto miners, rootkit artifacts, reverse-shell tools |
| 12 | AI detection | LLM processes/models, AI-assisted attacks, prompt injection |
| 18 | Browser | History, downloads, extensions and credential stores (Chromium family, Firefox) |
| 20 | Attack patterns | Joins commands from histories, sudo, audit log and processes: password theft, movement, data theft, ransomware preparation, mass encryption |
| 22 | Community log rules | 236 [Sigma](https://github.com/SigmaHQ/sigma) rules on audit log, sign-in and system logs, shell histories and running processes |
| 17 | Timeline | MACB bodyfile and timestomping checks |
| 19 | Forensic paths | Module autoload, systemd generators, network / package / login / boot hooks, polkit, D-Bus, cloud-init, Python and git hooks, SSH config, firewall and shares, **remote-control tools and tunnels**, USB history, recent and deleted files, crash dumps, io_uring use |
| 13 | Packet capture | Opt-in (`--with-pcap`) timed PCAP + live connection snapshot |

**Prepare for memory capture.** Nothing is downloaded on the target. Beforehand, download `avml` from
[Microsoft's AVML releases](https://github.com/microsoft/avml/releases) on your own computer and save it as
`Tools/avml` on your USB drive (for ARM machines `Tools/avml-aarch64`). If the drive does not allow programs to
run, the toolkit starts AVML from memory instead of copying it to the disk. The evidence records which
copy was used and its SHA-256. Without AVML or LiME only a partial kernel view is saved.

**Standalone acquisition tools** (run deliberately, not auto-invoked):

| Tool | Purpose |
|---|---|
| `Tools/disk_acquire.sh` | Forensic disk imaging (dcfldd/dc3dd/dd) with before/after SHA256 |
| `Scripts/00_memory.sh --full-memory` | Full RAM capture via AVML / LiME / /proc/kcore |
| `Tools/preserve_artifacts.sh` | Copy flagged malware into a hashed quarantine |
| `Tools/ioc_extract.sh` | Extract IPs, hashes, domains, paths, MITRE from all findings |

### Lost at power-off, or stored

| Kind | Evidence | Where it is read | Collector |
|---|---|---|---|
| Lost | Processes, open files, deleted programs, memory maps | `/proc` | 00, 03 |
| Lost | Connections, ports, ARP, routes, tracked connections, local sockets | `/proc/net`, `ss`, `ip`, `conntrack` | 02, 21 |
| Lost | Sessions, SSH agents, shared memory, resolver state | `loginctl`, `/tmp/ssh-*`, `/proc/sysvipc`, `resolvectl` | 04, 21 |
| Lost | Kernel modules, eBPF, io_uring | `/proc/modules`, `/sys/module` | 08, 19 |
| Lost | Full memory | `--full-memory` copies it, `hawk.sh memory` examines it with Volatility 3 | 00 |
| Stored | Accounts, sudo, sign-ins | `/etc/passwd`, `/etc/shadow` (state only), `/var/log/wtmp`, `btmp`, `lastlog` | 04, 06, 15 |
| Stored | Everything that starts by itself | cron, systemd, `/etc/profile.d`, shell files, PAM, udev, boot, git and Python hooks | 05, 19 |
| Stored | Logs | `/var/log`, journal, audit log; the whole folder is also saved | 06, 14, 15, 16 |
| Stored | Commands typed | history files of every user | 06, 20 |
| Stored | Files | SUID, capabilities, recent, hidden, web folders, all file times | 07, 11, 17, 21 |
| Stored | Keys and cloud logins | places and rights only, never the secret | 09 |
| Stored | Browser, trash, recent files, USB | home folders, kernel log | 18, 19 |

**Not collected:** the content of deleted files and unallocated space (take a disk image with
`Tools/disk_acquire.sh`), keyring contents and passwords (on purpose), firmware, and logs the
system was never set to write. A source that is missing or gave nothing is named in the evidence.

---

## What it detects

Findings are mapped to **MITRE ATT&CK** (45+ techniques across 12 tactics).

- **Initial access / exploitation** -- brute force, web exploitation (traversal, LFI, SQLi, XSS, Log4Shell), scanner user-agents
- **Execution** -- reverse shells, /tmp execution, suspicious execve (auditd)
- **Persistence** -- malicious cron, rogue systemd units, shell-RC backdoors, SSH `authorized_keys` backdoors, LD_PRELOAD hijacks
- **Privilege escalation** -- rogue UID-0 accounts, unknown SUID, empty-password accounts
- **Defense evasion / anti-forensics** -- cleared history, disabled/empty auditd, hidden kernel modules, immutable files, zeroed core logs
- **Credential access** -- plaintext secrets, unencrypted/loose-perm SSH keys, world-readable cloud creds, IMDS access
- **Rootkits** -- known rootkit modules, lsmod-vs-/proc mismatch, tripwire paths, Diamorphine GID
- **Impact** -- crypto miners, code-injection memory regions
- **C2 / network** -- C2 ports, ARP poisoning, DNS/hosts tampering, promiscuous interfaces
- **AI threats** -- covert LLM inference, models in staging dirs, AI-assisted brute force, prompt injection

**Detection methods:** pattern matching, two-tier Shannon entropy
(binary >= 7.2 / script >= 5.5 bits/byte), package-ownership checks to suppress
false positives, and behavioral correlation (e.g. brute-force success is only
flagged when the *same IP* failed then succeeded).

Detection signatures (ports, rootkit names, miner patterns, etc.) live in
`Tools/signatures.conf` and can be updated **without editing code**.

### Community log rules

Collector 22 runs 236 Sigma rules with nothing but `awk`, so it works on the machine itself. It reads
`audit.log`, `auth.log` or `secure`, `syslog` or `messages`, cron, shell histories with their times, and running
processes. The toolkit's own commands are left out. A match is a lead, not proof.

- Checked with gawk, mawk, busybox and original awk against the same rules in Python: same results.
- 90,000 audit records take 46 seconds with gawk. `--timeout` covers slower machines; what was not read is named.
- **There is no measurement on recorded real Linux attacks yet.** The tests use log lines we wrote.
- Most rules need `auditd`. Without it, only sign-in logs, histories and running processes are covered.

The rules are by the SigmaHQ authors under the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License).

---

## Output

```
Evidence/
  SUMMARY_<CASE>.txt / .html          # plain-language result: read this first
  <collector>_<CASE>_<TS>.json        # one evidence file per collector, each with CoC + SHA256 + MITRE
  IOC_<CASE>_<TS>.json                # extracted IPs, hashes, domains, paths
  TIMELINE_<CASE>_<TS>.json           # unified forensic timeline
  IR_Report_<CASE>_<TS>.html          # self-contained report (air-gap safe)
  COLLECTION_MANIFEST_<CASE>.txt      # per-file SHA256 + tool integrity record
  RawLogs_<CASE>/                     # complete /var/log archive + binary logs
  PCAP_<host>_<TS>/                   # packet capture (if --with-pcap)
  Artifacts_<CASE>/                   # preserved suspicious files (if --preserve)
```

**Every evidence JSON** contains a `chain_of_custody` block (case number, hostname,
UTC timestamp, clock-sync status, investigator, privilege level, distro, tool
version, SHA256 of the findings) and a `summary` (risk score, severity counts).

**The HTML report** includes: executive summary with risk gauge, per-collector
collection status (collected / failed), host information, chain of custody, MITRE
ATT&CK heatmap, suspicious findings, full per-collector detail, and a recursive
evidence inventory with SHA256 of every file.

### Explain, ask, compare

`hawk.sh` works on finished collections. It is offline and needs Python 3.6 or newer,
so you can run it on your own computer instead of the target.

```bash
./hawk.sh summary /mnt/evidence                       # what was found, how sure, what to do next
./hawk.sh ask "What starts after a restart?" /mnt/evidence
./hawk.sh compare /cases/monday /cases/friday         # new, gone and changed
./hawk.sh platform /cases -o all.html                 # one page for every machine
./hawk.sh note /cases/srv1 --by Asha --finding PERS-004 --decision expected --comment "Backup job, CHG-7"
./hawk.sh note /cases/srv1 --by Ravi --review          # a second person confirms
./hawk.sh platform /cases -o report.docx               # the same as an editable Word report
./hawk.sh logs /cases/logs -o /cases/web1             # Sigma rules on logs from any machine
./hawk.sh memory /cases/srv1.lime -o /cases/memory     # needs Volatility 3
./hawk.sh ui /cases                                   # easy web page, this computer only
./hawk.sh mcp --root /cases                           # read-only MCP server for AI assistants
```

It also reads evidence from the Windows DFIR Toolkit and reports from
[Hawk Malware Scan](https://github.com/subashjaganathan/hawk-malware-scan).

**Advice from Claude (optional).** Nothing leaves the computer unless you add `--ai`.

```bash
./hawk.sh summary /mnt/evidence --ai-preview          # shows exactly what would be sent
export ANTHROPIC_API_KEY=...                          # your own key; your account is billed
./hawk.sh summary /mnt/evidence --ai
```

Only suspicious findings are sent. User names, computer names, private addresses, emails and
secrets are replaced with labels such as `USER-1` first. Masking works by pattern, so check the
preview when a case is sensitive. The answer is marked as advice, not evidence. Do not put your
API key on a machine you think is compromised: run this step on your own computer.

---

## Standards compliance

| Standard | Role | How it is met |
|---|---|---|
| **RFC 3227** | Order of volatility | Collectors execute most-volatile-first |
| **NIST SP 800-86** | Forensic technique | SHA256 integrity, chain of custody, read-only, documented live-collection impact |
| **ISO/IEC 27037** | Evidence handling | Identify / collect / preserve / document; clock-synchronization recorded for timestamp accuracy |
| **NIST SP 800-61 Rev. 3** | Incident response | Findings link to related NIST CSF 2.0 outcomes and SP 800-53 Rev. 5 controls (our own mapping: guidance, not proof of compliance) |
| **ISO/IEC 27035** | Incident management | Evidence logging and documentation |
| **MITRE ATT&CK v20.1** | Technique mapping | Every finding tagged with technique IDs |

---

## Design principles

| Principle | Implementation |
|---|---|
| Low impact | Does not edit or delete files on the target; writes only to the output path. Running it still changes memory, access times and some logs, and the report says so |
| Zero dependency | POSIX tools only; `python3`/`python` optional (HTML report + IOC) |
| Fail-safe | Each collector runs isolated with a timeout; one failure never stops the rest |
| Forensic integrity | SHA256 of findings embedded before write; output file hashed and logged |
| Air-gap safe | No network calls unless you add `--ai`; HTML report has zero external resources |
| Privilege-aware | Runs root or non-root; root-only items clearly noted, never crashes |
| Distro-agnostic | Auto-detects package manager, init system, log paths |
| Locale-safe | Forces `LC_ALL=C` for deterministic parsing on any-language host |
| ASCII-only | All output is plain ASCII for maximum compatibility |

---

## Requirements & compatibility

- **Shell:** bash 4.0+ (`/bin/bash`)
- **Privileges:** non-root (limited) or root (full coverage)
- **Optional:** `python3`/`python` (HTML report + IOC extraction), `lsof`,
  `systemctl`, `docker`/`podman`, `tcpdump`, `auditd`, `avml`/LiME

**Tested patterns:** Ubuntu/Debian/Kali/Mint, RHEL/CentOS/Rocky/AlmaLinux,
Amazon Linux 2 & 2023, Fedora, openSUSE/SLES, Arch/Manjaro, Alpine (BusyBox).
Portable constructs are used throughout so it degrades gracefully on minimal
and older systems (netstat fallback, no GNU-only regex, busybox-safe `find`/`ps`).

> For the most complete results, run as **root** on a **systemd + auditd** host.

---

## Integrity & validation

The toolkit can prove **its own** integrity, not just the evidence:

```bash
# Verify the collection tool was not modified before running
bash Tools/verify_toolkit.sh            # checks scripts vs SHA256SUMS.toolkit

# Prove the detection logic actually works
bash Tools/selftest_detections.sh       # 21 assertions; exits non-zero on failure

# Prove hostile host data cannot corrupt the evidence JSON
bash Tools/selftest_output.sh
```

`collect.sh` also records the SHA256 of every tool script in each run's
collection manifest, so each collection self-documents the exact tool state
that produced the evidence.

---

## Scope & limitations

This is an evidence **collection and triage** tool. It deliberately does not:

- **Analyze** memory, packets, or disk images -- it *captures* them (hashed) for
  analysis in Volatility, Wireshark, and Sleuth Kit.
- **Detect novel/zero-day** malware -- no signature-based tool can; it preserves
  raw evidence so an analyst can find what automation misses.
- **Contain or remediate** -- those are response actions, out of scope.

Logs alone rarely show the whole attack. Live state, memory and disk images each add
evidence that logs do not have, and the result still needs an experienced analyst.

> **Tip:** enabling `auditd` on a host *before* an incident is the single biggest
> improvement to log-based investigation -- it provides a reliable record of what executed.

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Permission denied: Evidence/` | Output dir not writable | Use `--output /tmp/evidence` |
| `bad interpreter: ^M` | CRLF line endings | Re-download the release zip (LF-normalized) |
| Many SKIP messages | Running as non-root | Re-run with `sudo` for full coverage |
| `python3 not found` | Minimal host | HTML report + IOC skipped; JSON and a short summary still produced. Copy the folder to a computer with Python and run `./hawk.sh summary` |
| `auditd_absent` finding | auditd not installed (default on many distros) | Expected; install/enable auditd for execve records |
| Collector very slow on `/` | Large filesystem (collector 07) | Use `--collectors` to triage, or rely on `--timeout` |

---

## License & credits

**MIT License.** Developed by **Subash J** ([LinkedIn](https://www.linkedin.com/in/subash-j/)).
Windows companion: [windows-dfir-toolkit](https://github.com/subashjaganathan/windows-dfir-toolkit).

Built to: RFC 3227, NIST SP 800-61, NIST SP 800-86, ISO/IEC 27037, ISO/IEC 27035, MITRE ATT&CK.

See [CHANGELOG.md](CHANGELOG.md) for version history and [REFERENCE.txt](REFERENCE.txt)
for the complete per-collector technical reference.

---

<div align="center">

**Legal:** For authorized incident response and forensic investigation only.
Always obtain proper authorization before running on any system.
The collector does not edit or delete files on the target. Any live collection leaves small traces: see the custody section of the report.

</div>
