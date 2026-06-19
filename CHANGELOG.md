# Changelog

All notable changes to the Linux DFIR Toolkit. Developed by Subash J.

## v1.6.0
- **Locale normalization**: force `LC_ALL=C` / `LANG=C` so date output, sort
  collation, awk decimal point, and grep classes are deterministic regardless
  of the target host's language/region (fixes latent parsing bugs on non-English systems).
- **Tool self-integrity** (`Tools/verify_toolkit.sh`): generate/verify a
  `SHA256SUMS.toolkit` manifest to prove the collection tool itself was not
  modified before running. `collect.sh` also records all tool-script hashes in
  each run's collection manifest.
- **Detection regression test** (`Tools/selftest_detections.sh`): unit-tests
  the detection functions against known-bad and benign fixtures (21 assertions).
- Fix found by the regression test: Python reverse-shell detection now matches
  variable-based sockets (`s=socket.socket(); s.connect(...)`), not only the
  literal `socket.connect`.
- Added `CHANGELOG.md`.

## v1.5.0
- Per-collector timeout (`--timeout N`, default 600s) so one slow/hung collector
  cannot stall the whole run; timeouts recorded in the manifest.
- Externalized detection signatures to `Tools/signatures.conf` (suspicious ports,
  mining ports, rootkit module names + kallsyms patterns, miner regex, LLM ports,
  rootkit tripwire paths, entropy thresholds) -- update IOCs without editing code;
  built-in defaults used if the file is absent.

## v1.4.2
- Report Evidence Inventory now recurses the full evidence tree (lists the
  /var/log archive, PCAP, RAM image, and preserved artifacts with SHA256).

## v1.4.1
- Added container log collection (`docker logs` / `podman logs` + json-log inventory).
- Added cloud-init / cloud-provider agent log collection.

## v1.4.0
- New collector `16_logcollect.sh`: complete raw `/var/log` preservation
  (full inventory hashed, tar of the whole tree incl. rotated/compressed logs,
  raw wtmp/btmp/lastlog/utmp, full journald export, tamper detection).
- Fixed: syslog-family logs now collected on systemd hosts (were non-systemd only).

## v1.3.2
- Eliminated false positives found in live Kali testing (system-account home
  files, LD_PRELOAD, kallsyms, /dev files, deleted-open files, hidden tmp files,
  sysctl duplication).

## v1.3.1
- Recalibrated over-aggressive detections (memory RWX, systemd units, motd,
  recent binaries, brute force, unsigned modules, SSH keys, NOPASSWD, LLM ports)
  to remove false positives on healthy hosts while keeping genuine signals.

## v1.3.0
- New collectors `14_auditd.sh` (audit framework) and `15_applogs.sh`
  (web/db/mail logs, lastlog/faillog, cron/boot, package history).

## v1.2.1
- Clock-synchronization capture and live-collection impact statement in the
  chain of custody (ISO/IEC 27037 time accuracy, NIST SP 800-86).

## v1.2.0
- Artifact preservation (`preserve_artifacts.sh`) and evidence archiving
  (`--archive`); package inventory in `01_system_info.sh`.

## v1.1.0
- Closed memory/network/disk gaps (`00_memory.sh`, `13_packet_capture.sh`,
  `disk_acquire.sh`); cross-distro hardening (BusyBox/old-RHEL portable);
  fixed a critical `json_escape` perl-fallback bug.

## v1.0.0
- Initial release: 12 collectors, master runner, IOC extraction, forensic
  timeline, self-contained HTML report, chain of custody, MITRE ATT&CK mapping.
