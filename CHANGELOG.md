# Changelog

All notable changes to the Linux DFIR Toolkit. Developed by Subash J.

## v1.0.0

Initial public release.

**Collection (19 collectors, RFC 3227 order of volatility)**
- Volatile state: memory stats + writable-executable (injection) regions,
  `/dev/shm`/tmpfs, deleted-but-open files, optional full RAM image
  (AVML/LiME/kcore); network connections, ports, ARP, DNS, routing; full
  process tree with deleted-binary and `/proc` map analysis.
- Users & authentication, persistence (cron, systemd units/timers, rc.local,
  shell RCs, `ld.so.preload`, SSH keys, PAM, udev, per-user systemd, XDG
  autostart, `~/.ssh/rc`, `~/.forward`, git hooks).
- Complete log preservation: auth/journald/syslog family, shell history (all
  users), wtmp/btmp; auditd (status, rules, execve/account/login events,
  aureport); web/db/mail/cron/boot/package/cloud-init logs; full raw `/var/log`
  tree (all rotated/compressed logs) hashed and inventoried, plus application
  logs **outside** `/var/log` per NIST SP 800-92 (standards-based defaults +
  auto-discovery + `--extra-logs`), each with a per-source
  COLLECTED/UNREADABLE/ABSENT status table.
- Filesystem artifacts (SUID/SGID, world-writable, recent, orphaned), kernel
  modules + eBPF enumeration + rootkit tripwires, credentials, containers
  (Docker/Podman + logs), threat hunting (webshells, reverse shells, miners,
  rootkits, optional YARA), AI/LLM attack indicators, MACB filesystem timeline
  (Sleuth Kit bodyfile) with timestomping detection, and browser forensics
  (Chromium family + Firefox across all profiles).

**Forensic soundness**
- Read-only collection; SHA256 on every output file; chain of custody (case,
  investigator, host, UTC time, clock-sync status, distro, findings hash)
  embedded in every JSON.
- Tool self-integrity manifest (`verify_toolkit.sh` / `SHA256SUMS.toolkit`) and
  detection regression self-test (`selftest_detections.sh`, 21 assertions).
- Optional GPG signing of the collection manifest (`--sign`); dead-disk /
  mounted-image mode (`--root`); per-collector timeout (`--timeout`).
- Locale normalization (`LC_ALL=C`) for deterministic parsing across hosts.

**Analysis & output**
- Self-contained HTML incident report: risk score, MITRE ATT&CK heatmap,
  correlation highlights, interactive searchable/filterable forensic timeline
  with CSV export, log-collection status, and threat-intelligence enrichment.
- IOC extraction with optional VirusTotal enrichment (opt-in via
  `DFIR_VT_API_KEY`; off by default to preserve air-gapped operation).
- Standalone tools: forensic disk imaging, artifact preservation, evidence
  archiving.

**Standards:** RFC 3227, NIST SP 800-61, NIST SP 800-86, NIST SP 800-92,
ISO/IEC 27037, ISO/IEC 27035, MITRE ATT&CK.

**Compatibility:** Zero-dependency pure bash; Ubuntu/Debian, RHEL/CentOS/Rocky,
Amazon Linux, Kali, Alpine, Arch; runs air-gapped, root or non-root.
