# Linux DFIR Toolkit

[![CI](https://github.com/subashjaganathan/linux-dfir-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/subashjaganathan/linux-dfir-toolkit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/subashjaganathan/linux-dfir-toolkit)](https://github.com/subashjaganathan/linux-dfir-toolkit/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A Bash toolkit for investigating a Linux machine that may have been compromised. It collects volatile and stored
evidence in one run, checks it for signs of an attack, and writes a report an analyst can work from.

It uses the programs already present on a normal Linux system. There is nothing to install, it can run from read-only
media, and it works without an internet connection.

> **Using version 1.3.0 or older?** On machines with `auditd`, those versions stopped after the audit step and still
> reported a complete collection. Update to 1.3.1 or later, and repeat affected collections where that is still possible.

## Contents

- [What it does](#what-it-does)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Running a collection](#running-a-collection)
- [Reading the results](#reading-the-results)
- [Working with finished cases](#working-with-finished-cases)
- [Community log rules](#community-log-rules)
- [Evidence handling](#evidence-handling)
- [Limitations](#limitations)
- [Comparison with other tools](#comparison-with-other-tools)
- [Documentation](#documentation)

## What it does

A run has three stages.

**Collect.** Twenty-eight collectors run in order of volatility, as NIST SP 800-86 and RFC 3227 advise: network state and
sessions first, then memory and processes, and after that accounts, persistence, logs, files, kernel, containers and browsers. The whole of
`/var/log` is preserved as well. Packet capture is available as an extra collector.

**Analyse.** Each collector checks what it reads. Logs, shell histories and running processes are also matched against
236 Sigma rules, and commands from different sources are joined to show patterns such as password theft or
preparation for encryption. Findings carry MITRE ATT&CK technique IDs.

**Report.** You get an HTML report, a timeline, a list of indicators and a short summary in plain language. Every
evidence file is hashed with SHA-256.

It is meant for incident responders, SOC analysts and forensic examiners who need a dependable first look at a
single machine.

## Requirements

| | |
|---|---|
| Shell | Bash 4.0 or later |
| Rights | Root for a full collection. Without root it still runs and notes what it could not read |
| Tested in CI | Ubuntu 24.04, Debian 12, Rocky Linux 9 and Alpine 3 |
| Optional | Python 3 for the HTML report and indicator list, `auditd` for a record of executed commands |

To capture memory, download [AVML](https://github.com/microsoft/avml/releases) beforehand and save it as `Tools/avml`.
The toolkit never downloads anything on the machine under investigation.

## Quick start

1. Download `linux-dfir-toolkit-v1.4.0.tar.gz` and `SHA256SUMS.txt` from the
   [releases page](https://github.com/subashjaganathan/linux-dfir-toolkit/releases), then check and extract it:

   ```bash
   sha256sum --ignore-missing -c SHA256SUMS.txt
   tar xzf linux-dfir-toolkit-v1.4.0.tar.gz
   cd linux-dfir-toolkit-v1.4.0
   ```

2. Run the collection as root. Write the evidence to an external drive if you can:

   ```bash
   sudo bash collect.sh --case IR-2026-001 --investigator "Your Name" --output /mnt/evidence
   ```

3. Open `SUMMARY_IR-2026-001.txt` in the output folder first, then the HTML report.

Most collections finish within a few minutes. Large disks and long audit logs take longer.

## Running a collection

```bash
# Fast first look: 13 collectors
sudo bash collect.sh --profile triage --case IR-001 --investigator analyst

# Everything, also large and slow places, and files with passwords in one encrypted file
sudo bash collect.sh --profile everything --seal-sensitive --case IR-001 --investigator analyst

# Full collection with memory, network traffic, copies of flagged files and one archive
sudo bash collect.sh --case IR-001 --investigator analyst --output /mnt/evidence \
     --full-memory --with-pcap --preserve --archive

# Collect again only what failed or is incomplete, into a new folder
sudo bash collect.sh --recollect /mnt/evidence

# Selected collectors only
sudo bash collect.sh --collectors 00,02,03,06 --case IR-001 --investigator analyst
```

| Option | Effect |
|---|---|
| `--full-memory` | Copies the full RAM. Needs AVML or LiME |
| `--with-pcap` | Captures network traffic for 60 seconds. Change this with `--pcap-duration` |
| `--preserve` | Copies flagged files to a separate folder with their hashes |
| `--archive` | Packs the evidence into one hashed `.tar.gz` |
| `--encrypt-to CERT` | Encrypts that archive to an X.509 certificate |
| `--recollect DIR` | Collects again what is missing in an earlier collection of this computer. Add `--with-skipped` for what was left out |
| `--disk-image DEV` | Also makes a full image of the disk at the end. Takes hours and as much space as the disk |
| `--timeout N` | Time limit per collector in seconds, 600 by default |

Exit code 0 means every collector completed, 1 that the collection could not start, and 2 that at least one collector
failed or never ran. Run `bash collect.sh --help` for all options. Encryption is explained in the
[reference](docs/reference.md#encrypted-handover).

## Reading the results

Start with the collection report. It lists every item the toolkit can collect with one of these states: collected,
partly, failed, not started, skipped, or not on this computer. For each gap it gives the reason and what to do about
it. A step that fails for no clear reason is tried a second time by itself.

| File | Purpose |
|---|---|
| `COLLECTION_REPORT_<case>.html` | What was collected, what was not, why, and what to do. Start here |
| `SUMMARY_<case>.txt` and `.html` | What was found, how certain it is and what to do next |
| `IR_Report_<case>_<time>.html` | Full report with findings, evidence and ATT&CK mapping |
| `TIMELINE_<case>_<time>.json` | Events from all collectors in order |
| `IOC_<case>_<time>.json` | Addresses, domains, hashes and paths |
| `<collector>_<case>_<time>.json` | Structured evidence, one file per collector |
| `RawLogs_<case>/` | Copy of `/var/log` with a hash for every file |
| `COLLECTION_MANIFEST_<case>.txt` | What ran, what failed and the hash of each result |

Findings also list innocent explanations where these are known. Treat the result as a lead to verify, not as a
conclusion.

## Working with finished cases

`hawk.sh` explains, questions and compares collections. It needs Python 3.6 or later. Run it on your own workstation,
not on the machine you are investigating.

```bash
./hawk.sh summary /cases/web1
./hawk.sh ask "What starts after a restart?" /cases/web1
./hawk.sh compare /cases/monday /cases/friday
./hawk.sh platform /cases -o report.docx      # one report for all machines, .html or .docx
./hawk.sh ui /cases                           # local web page
```

You can also record decisions and a second person's review with `note`, and examine a memory image with `memory`
(needs Volatility 3).

The same commands read evidence from the
[Windows DFIR Toolkit](https://github.com/subashjaganathan/windows-dfir-toolkit) and reports from
[Hawk Malware Scan](https://github.com/subashjaganathan/hawk-malware-scan), so a case with several kinds of machine
can be handled in one place.

### Online features

Nothing leaves the computer by default. The only exception is `--ai`, which sends suspicious findings to the Anthropic
API with your own key and returns advice for the analyst. User names, computer names, private addresses, emails and
secrets are masked first. Masking works by pattern, so run `./hawk.sh summary <folder> --ai-preview` to read exactly
what would be sent. Never put an API key on a machine you believe is compromised.

### Connecting an AI assistant (MCP)

The toolkits include a read-only [MCP](https://modelcontextprotocol.io/) server. An assistant can list cases, read
summaries and findings, compare collections and check logs against the rules. It cannot start a collection or change
evidence. Add this to the configuration of your MCP client:

```json
{
  "mcpServers": {
    "hawk": {
      "command": "/opt/linux-dfir-toolkit/hawk.sh",
      "args": ["mcp", "--root", "/cases"]
    }
  }
}
```

Run it on your workstation with a copy of the evidence. Results are masked before they reach the client, but the client
may pass them to an online service, so check that this is allowed for the case.

## Community log rules

Collector 22 runs 236 [Sigma](https://github.com/SigmaHQ/sigma) rules in plain `awk`. You can also run the rules on
logs copied from another machine:

```bash
./hawk.sh logs /cases/logs -o /cases/web1
```

The rules were measured in December 2026 on a virtual machine without a network, with `auditd` logging every command.
291 [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) tests covering 82 techniques were run:

| Level reported | Tests | Techniques |
|---|---|---|
| Medium or higher | 93 of 291 | 38 of 82 |
| High or higher | 31 of 291 | 16 of 82 |

Rules that also fired on ordinary administration were not counted. Most misses were simple discovery commands, changes
made inside a Python or C program, and edits to shell start-up files. The other collectors look for some of these in
other ways, which this measurement does not include.

Most rules depend on `auditd`. Without it, only sign-in logs, shell histories and running processes are covered.
Enabling `auditd` before an incident is the most useful preparation you can make on a Linux server.

## Evidence handling

- Every evidence file records the case number, investigator, host, UTC time, clock state and tool version, and is
  hashed with SHA-256.
- `bash Tools/verify_toolkit.sh` confirms that the toolkit itself has not been changed. Run it before a collection.
- The toolkit does not edit or delete files on the target. Its own commands in the audit log are separated from the
  findings.

These records support a chain of custody. They do not replace documented handling.

## Limitations

- A live collection still leaves traces, such as access times, log entries and memory use. The report describes them.
- Deleted files are recovered only from ext2, ext3 and ext4 disks, while their entry is still in the journal and their
  space has not been used again. On XFS and Btrfs only deleted files that a program still has open are saved. For
  everything else take a disk image with `Tools/disk_acquire.sh`.
- On the disk that also holds the evidence, deleted files are listed but not recovered, because writing there would
  destroy them. Write the evidence to an external drive.
- A kernel rootkit can lie to any tool on the same machine. Use a memory or disk image in that case.
- Passwords and private keys are not copied. Only their location and permissions are recorded.
- The toolkit works on one machine at a time and does not contain or clean an infection.

## Comparison with other tools

Based on the makers' public pages in December 2026. Results were not compared side by side.

| Tool | Where it is stronger | What this toolkit offers instead |
|---|---|---|
| [UAC](https://github.com/tclahr/uac) | Runs on AIX, BSD, ESXi, macOS and Solaris too | Analysis and a finished report with the collection |
| [Velociraptor](https://docs.velociraptor.app/) | Hunting across many managed machines | A readable report on the spot, without preparing a collector |
| [Magnet AXIOM Cyber](https://magnetforensics.com/products/magnet-axiom-cyber/) | Remote collection, vendor support | Free, open source, runs from a USB drive |
| EDR products | Record before the attack and can isolate a machine | Works where no EDR was installed |

## Documentation

- [Reference](docs/reference.md): collectors, detections, output layout, standards and troubleshooting
- [REFERENCE.txt](REFERENCE.txt): notes for each script
- [Changelog](CHANGELOG.md)

A USB kit with both toolkits can be made with the
[Windows DFIR Toolkit](https://github.com/subashjaganathan/windows-dfir-toolkit#usb-kit).

## Contributing

Issues and pull requests are welcome. Please open an issue before starting a larger change, and run the scripts in
`test/` before submitting.

## License

Released under the [MIT License](LICENSE). The Sigma rules belong to their authors and are used under the
[Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License).

Developed by [Subash J](https://www.linkedin.com/in/subash-j/).

Use this toolkit only on systems you are authorised to investigate.
