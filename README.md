<img src="docs/pictures/logo.png" alt="DFIR-Hawk Linux" width="420">

# DFIR-Hawk Linux

[![CI](https://github.com/subashjaganathan/linux-dfir-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/subashjaganathan/linux-dfir-toolkit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/subashjaganathan/linux-dfir-toolkit)](https://github.com/subashjaganathan/linux-dfir-toolkit/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Evidence collection and first analysis for a Linux computer that may have been compromised. One run takes the live
data and the files that matter, checks them for signs of an attack, and reports what was collected and what was not.

It uses the programs already on the system and can run from read-only media. Nothing is installed, and no internet
connection is required.

> **Using a release numbered 1.1.0 to 1.3.0?** On machines with `auditd`, those versions stopped after the audit step and still
> reported a complete collection. Update, and repeat affected collections where that is still possible.

## How it works

| Stage | What happens |
|---|---|
| 1. Collect | Evidence is taken in order of volatility, following NIST SP 800-86 and RFC 3227: connections, memory, running programs, temporary folders, then logs, accounts and files |
| 2. Analyse | Logs, shell histories and processes are checked against 384 rules, and findings are linked and mapped to MITRE ATT&CK, joined into [attack stories](docs/guide.md#one-case-from-many-machines-and-logs), and worked through by hand or with an AI assistant. You approve what counts |
| 3. Report | A collection report, an analysis report, a timeline and a list of indicators. Results are hashed with SHA-256. `./hawk.sh case` and `./hawk.sh report` turn several machines and logs into [one story](docs/guide.md#one-case-from-many-machines-and-logs), as a final report and a report for the team |

## Requirements

Bash 4.0 or later, and root for a full collection. Tested in CI on Ubuntu 24.04, Debian 12, Rocky Linux 9 and Alpine 3.
Python 3 is optional and adds the HTML analysis report and the page to look at everything.

If a very small system lacks basic programs such as `find`, the report says so. A static
[BusyBox](https://busybox.net/) saved as `Tools/busybox` fills that gap. For a memory image, save
[AVML](https://github.com/microsoft/avml/releases) as `Tools/avml`.

## Quick start

1. Download the archive and `SHA256SUMS.txt` from the
   [releases page](https://github.com/subashjaganathan/linux-dfir-toolkit/releases), then check and extract it:

   ```bash
   sha256sum --ignore-missing -c SHA256SUMS.txt
   tar xzf linux-dfir-toolkit-v1.0.tar.gz && cd linux-dfir-toolkit-v1.0
   ```

2. Run the collection, with an external drive for the evidence:

   ```bash
   sudo bash collect.sh --case IR-2026-001 --investigator "Your Name" --output /mnt/evidence
   ```

3. Read `COLLECTION_REPORT_IR-2026-001.html` first, then open `OPEN-RESULT.html` to look at everything.

![A quick collection in the terminal](docs/pictures/collection.png)

## From a USB drive

Extract the archive on the drive, add the memory tool (see [Requirements](#requirements)), and run it from there. Save
the evidence on a second drive:

```bash
sudo bash /media/usb/linux-dfir-toolkit-v1.0/collect.sh --case IR-2026-001 --investigator "Your Name" \
    --output /mnt/evidence --full-memory
```

## Collection modes

| Option | Collects |
|---|---|
| `--profile triage` | A quick first look at the most important evidence |
| none | The full collection |
| `--profile everything` | Also large and slow places |
| `--recollect <folder>` | Only what failed or is missing in an earlier collection |

Add `--full-memory` for a memory image, `--with-pcap` for network traffic, or `--disk-image <device>` for an image of
the whole disk.

## Collection report

Each item is marked collected, partly, failed, skipped or not on this computer. For every gap the report gives the
reason and what to do about it. If you supply [your own list of paths](Paths/README.md), each path gets a result too.

## Look at everything that was collected

When the collection is done, the evidence folder holds `OPEN-RESULT.html`. Double-click it. It opens in Edge, Chrome,
Firefox or Safari, without internet, installation or server, and shows the facts as they were collected:

- a timeline of everything that has a time: log lines, programs, files, logins, commands
- the programs that were running, each below the one that started it, with its connections
- one page for each topic, such as users, services, scheduled jobs, network and all files, also deleted ones
- a search over everything, and "what else happened" 1, 5 or 30 minutes around any line

You can mark lines, write comments and save them. [The analysis](docs/guide.md#one-case-from-many-machines-and-logs)
reads them in. The page and its folder `Hawk_View` belong together. They are made after the evidence was hashed and
never change it. Open them on your own computer rather than on the one under investigation. The page needs Python 3 on
the computer that makes it. Leave it out with `--no-viewer`, and make it later on your own computer with
`./hawk.sh view <folder>`.

## Analyse and report

`./hawk.sh case /cases` reads the collections and logs of a case, and `./hawk.sh ui /cases` opens a page on your own computer. There
you look through the records, and approve or reject each finding.

![Overview of a case](docs/pictures/console-overview.png)

![Findings by stage of the attack, MITRE ATT&CK](docs/pictures/console-attack.png)

Memory images and indicator lists (OpenIOC) in the case folder are read too. Every program gets a risk from 0 to 100 with the
reasons, and the page "What can be seen" says which attack techniques the tool looks for and which leave no trace.

`./hawk.sh manual /cases` makes a folder with the original files for any other program and tables that open with a double
click. `./hawk.sh guide /cases` leads through the investigation step by step.

From the approved findings come two reports, as Word files and web pages. The final report starts with one page for a
manager:

![Final report: first page for a manager, then findings with their records](docs/pictures/report-final.png)

The report for the team tells the case step by step, with a timeline, indicators, detection ideas and MITRE ATT&CK. A
second version hides computer names, accounts and private addresses.

![Report for the team: key points, summary, and evidence below each finding](docs/pictures/report-team.png)

The [guide](docs/guide.md#one-case-from-many-machines-and-logs) explains every step. The pictures show an invented practice case.

## Files with passwords

With a path list, files that hold passwords or keys are named in the report but not copied. With written permission,
`--seal-sensitive` copies them into one file encrypted with a password.

## Limitations

- A live collection changes the computer slightly. The report describes the traces.
- Deleted files are recovered only from ext2, ext3 and ext4 disks, and only while their space has not been used again.
- A kernel rootkit can hide from any live tool. Take a memory or disk image in such cases.
- Findings are leads for an analyst to verify, not conclusions.

## Tests

The scripts in [test](test) check the tool with planted evidence, damaged files and harmless look-alikes. A run:

![Result of the tests](docs/pictures/tests.png)

## Documentation

- [Guide](docs/guide.md): all options, results, analysis of finished cases, MCP, comparison with other tools
- [Reference](docs/reference.md): every collector, detections and troubleshooting
- [Changelog](CHANGELOG.md)

## The DFIR-Hawk tools

| Tool | For |
|---|---|
| [DFIR-Hawk Windows](https://github.com/subashjaganathan/windows-dfir-toolkit) | Evidence from Windows computers |
| **DFIR-Hawk Linux** (this one) | Evidence from Linux computers |
| [DFIR-Hawk Malware](https://github.com/subashjaganathan/hawk-malware-scan) | Suspicious files |
| [DFIR-Hawk Mobile](https://github.com/subashjaganathan/hawk-mobile) | Android phones and iPhone backups |

The names of the repositories and commands are older than the name DFIR-Hawk and stay as they are.

## License

[MIT](LICENSE). The Sigma rules belong to their authors and are used under the
[Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). Other rules and lists are named in
[docs/third-party.md](docs/third-party.md).

Developed by [Subash J](https://subashjaganathan.github.io/). Use this tool only on systems you are authorised to
investigate.
