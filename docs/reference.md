# Linux DFIR Toolkit: reference

Collectors, detections, output layout and troubleshooting. Start with the [README](../README.md) if you are new to the toolkit. [REFERENCE.txt](../REFERENCE.txt) has the notes for each script.

- [What it collects](#what-it-collects)
- [What it detects](#what-it-detects)
- [Output](#output)
- [Guidelines](#guidelines)
- [Design principles](#design-principles)
- [Integrity & validation](#integrity--validation)
- [Encrypted handover](#encrypted-handover)
- [Troubleshooting](#troubleshooting)

## What it collects

27 collectors run from what disappears first to what stays, as NIST SP 800-86 (5.2.1.3) and RFC 3227 (2.1) advise.

| # | Collector | Collects |
|---|---|---|
| 00 | Memory | Memory stats, writable+executable (injection) regions, /dev/shm + tmpfs, deleted-but-open files, optional full RAM image |
| 01 | System info | Kernel, distro, uptime, mounts, env, sysctl, dmesg, package inventory |
| 02 | Network | Listening ports, connections, ARP, DNS, /etc/hosts, routing, interfaces |
| 21 | Live state | Tracked connections, local sockets, shared memory, sign-in sessions, SSH agents, resolver state, disks and volumes, saved networks (never passwords), sysstat files, **file capabilities** |
| 23 | Live files | Deleted programs, libraries and files that are still in use (content saved), state of every process with secrets masked, output of about 80 system commands where installed |
| 27 | Live paths | The `/proc` and `/sys` lines of your path list, read with a time limit (see `Paths/README.md`) |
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
| 22 | Community log rules | 384 rules ([Sigma](https://github.com/SigmaHQ/sigma), Splunk security content, and 76 written for this project) on audit log, sign-in and system logs, shell histories and running processes |
| 25 | Deleted files | ext2/3/4: deleted files found in the journal, content recovered while the space is free. Needs Python 3 and root |
| 24 | Original files | One archive with the files behind the findings: units, cron, settings, histories, trash, temporary and web folders, package data. Password hashes and private keys are left out and listed |
| 28 | Path list | Every path of your list by priority, one result for each, SHA-256 and all times; files with passwords only listed or encrypted |
| 29 | Suspicious files | Copies of programs and scripts that run, start by themselves or were named in a finding, without what is exactly as its package installed it. `hawk case` checks them for malware |
| 26 | Temporary folders | `/tmp`, `/var/tmp`, `/dev/shm` and other folders that exist only in memory, copied right after the running programs |
| 17 | Timeline | Times of all files as a bodyfile, which `OPEN-RESULT.html` shows in its timeline, and timestomping checks |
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
| Lost | Processes, open files, deleted programs, memory maps | `/proc` | 00, 03, 23 |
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
| Stored | Deleted files (ext2/3/4) | the disk itself, read-only | 25 |
| Stored | Original files | one archive with SHA-256 | 24 |
| Stored | Browser, trash, recent files, USB | home folders, kernel log | 18, 19 |

**Limits you can change:** `DFIR_RECOVER=0` lists deleted files without recovering them, `DFIR_RAW_FILEMB` (50) and
`DFIR_RAW_MAXMB` (4096) limit the original files, `DFIR_LIVE_FILEMB` and `DFIR_LIVE_MAXMB` the files in use, and
`DFIR_COPY_SWAP=1` also copies swap space.

**Not collected:** deleted files on XFS and Btrfs, deleted files whose space was used again or erased by the SSD,
other unallocated space (take a disk image with `Tools/disk_acquire.sh`), keyring contents and passwords (on purpose), firmware, and logs the
system was never set to write. A source that is missing or gave nothing is named in the evidence.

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

## Guidelines

What the toolkit follows. This is not a certificate.

| Standard | Role | How it is met |
|---|---|---|
| **RFC 3227** | Order of volatility | Collectors execute most-volatile-first |
| **NIST SP 800-86** | Forensic technique | SHA256 integrity, chain of custody, read-only, documented live-collection impact |
| **NIST SP 800-61 Rev. 3** | Incident response | Findings link to related NIST CSF 2.0 outcomes and SP 800-53 Rev. 5 controls (our own mapping: guidance, not proof of compliance) |
| **MITRE ATT&CK v20.1** | Technique mapping | Every finding tagged with technique IDs |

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

## Integrity & validation

The toolkit can prove **its own** integrity, not just the evidence:

```bash
# Verify the collection tool was not modified before running
bash Tools/verify_toolkit.sh            # checks scripts vs SHA256SUMS.toolkit

# Prove the detection logic actually works (tests are in the repository, not in the download)
bash test/test_detections.sh            # 21 assertions; exits non-zero on failure

# Prove hostile host data cannot corrupt the evidence JSON
bash Tools/selftest_output.sh
```

`collect.sh` also records the SHA256 of every tool script in each run's
collection manifest, so each collection self-documents the exact tool state
that produced the evidence.

## Encrypted handover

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

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Permission denied: Evidence/` | Output dir not writable | Use `--output /tmp/evidence` |
| `bad interpreter: ^M` | CRLF line endings | Re-download the release zip (LF-normalized) |
| Many SKIP messages | Running as non-root | Re-run with `sudo` for full coverage |
| `python3 not found` | Minimal host | HTML report + IOC skipped; JSON and a short summary still produced. Copy the folder to a computer with Python and run `./hawk.sh summary` |
| `auditd_absent` finding | auditd not installed (default on many distros) | Expected. The collection report says on its first page that commands were not recorded. Install `auditd` with rules for program starts before an incident |
| Collector very slow on `/` | Large filesystem (collector 07) | Use `--collectors` to triage, or rely on `--timeout` |
