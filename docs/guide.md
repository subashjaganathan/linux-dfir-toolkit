# Linux DFIR Toolkit: guide

The [README](../README.md) has the short version.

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
384 rules, and commands from different sources are joined to show patterns such as password theft or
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

1. Download `linux-dfir-toolkit-v1.0.tar.gz` and `SHA256SUMS.txt` from the
   [releases page](https://github.com/subashjaganathan/linux-dfir-toolkit/releases), then check and extract it:

   ```bash
   sha256sum --ignore-missing -c SHA256SUMS.txt
   tar xzf linux-dfir-toolkit-v1.0.tar.gz
   cd linux-dfir-toolkit-v1.0
   ```

2. Run the collection as root. Write the evidence to an external drive if you can:

   ```bash
   sudo bash collect.sh --case IR-2026-001 --investigator "Your Name" --output /mnt/evidence
   ```

3. Open `SUMMARY_IR-2026-001.txt` in the output folder first, then the HTML report.

Most collections finish within a few minutes. Large disks and long audit logs take longer.

## Running a collection

```bash
# Fast first look: 14 collectors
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
[reference](reference.md#encrypted-handover).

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

### One case from many machines and logs

Put everything that belongs to the case into one folder: the collections, and next to them logs from other systems such
as a firewall, proxy, web server or mail gateway.

```bash
./hawk.sh case /cases                            # 1. read every file once
./hawk.sh ui /cases                              # 2. review the findings on a local page
./hawk.sh result /cases -o result.docx           # 3. the case result, .html, .docx or .txt
./hawk.sh report /cases -o /reports              # 4. the final report and the report for the team
```

**1. Read.** `case` opens the collections, the files they copied (also inside `.zip` and `.tar.gz`), and the other logs.
It never changes the evidence. Everything it reads goes into the folder `Hawk_Case`: one searchable store of records,
each with its file and place. It then says how many files it read and why the others were not read. From the records it
looks for large transfers to the internet, machines that nobody collected, password guessing that worked, mass renaming
of files, and attack patterns from the community rules. When two computers recorded the same connection, it compares
their clocks. Add `--files` to list every file that was not read, `--zone fw01=+05:30` for a log without a time zone,
`--clock fw01=+120` when a clock ran ahead, and `--days 90` for file times further back than 30 days.

**2. Review.** Every finding waits until a person approves or rejects it. The page shows the source of each, takes your
own findings, and searches the records. Without the page, use
`./hawk.sh review /cases --approve C1,NET-001 --by "Your Name"`. Rejecting needs a reason.

**Look for yourself.** The findings are only a start. The page, and the commands below, also help to look through
everything by hand:

| On the page | Command | What it does |
|---|---|---|
| Search records | `./hawk.sh search /cases powershell --host PC1` | Words, computer, kind, user, time and pattern. Records of one kind in the same minute can stand in one line |
| A record, then "5 min around" | `./hawk.sh search /cases --around R12 --minutes 5` | Everything around that time, on every computer |
| Program tree | `./hawk.sh tree /cases PC1` | Each program below the one that started it, with its connections |
| Marks | `./hawk.sh mark /cases R12 --as report --note "..." --by "Your Name"` | Follow up, for the report, or normal, with a comment. "For the report" quotes the record in the case result |
| Marks, "Read marks from a collection" | `./hawk.sh mark /cases --read Hawk_marks_PC1.json --by "Your Name"` | Takes over the marks that were saved in `OPEN-RESULT.html` |
| Indicator check | `./hawk.sh indicators /cases --add list.txt` | Compares all records and the lists of all files with addresses, names, file names and hashes. Text, CSV or STIX 2 |
| Known good files | `./hawk.sh known /cases --add clean-pc.csv` | A list of SHA-256 values that searches can leave out. Nothing is deleted, and the number of hidden records is shown |

The indicator check has three answers: found, not found, and could not be checked. The third means that too little was
collected to say so, for example when no list of all files exists. `--csv FILE` writes the result of a search, of the
marks or of the check into a table.

**Which computer first, and what kind of attack.** The page "Attack story" joins single findings on the same computer or
address into one story, names the kind of attack, and says how sure that is, what is not visible and what else it could
be. `./hawk.sh score /cases` puts the computers in order. Every point of a score has a reason you can read. A story counts as
"likely" at most: it is made from the findings, so it proves nothing by itself.

**Guides.** `./hawk.sh guide /cases` proposes one of six step-by-step guides: ransomware, phishing, stolen account, web server,
data theft, malware. `./hawk.sh guide /cases ransomware` shows its questions with the findings and searches that fit. Save your
answer with `--step 2 --answer yes --note "..." --by "Your Name"`. Answers become part of both reports.

**Work with other programs.** `./hawk.sh manual /cases` makes the folder `Hawk_Manual`. Double-click `START-HERE.html` in it. It
holds the original files byte for byte, tables that open in a spreadsheet, a timeline in the layout of Timesketch, and a
list with the SHA-256 of every original and the programs that open it. It can become as large as the evidence. Files that
could be harmful stay in their archive.

**Actions.** `./hawk.sh actions /cases --what "Change the password of backupsvc" --who "Account team" --until 2027-01-31 --by "Your Name"`
keeps the list of what has to be done. It is part of both reports.

**Suspicious files.** The collection saves copies of files that deserve a check, such as unsigned programs that start by
themselves, new scripts in download folders and programs without a package. The ending `.suspect` keeps them from starting.
[Hawk Malware Scan](https://github.com/subashjaganathan/hawk-malware-scan) checks them: `hawk study FILE -o /cases`. The
result appears in the case and in both reports.

**3. Result.** Only approved findings go in, and the records you marked for the report. It answers four questions: how did they get in, are they still inside, what
left the network, and from which date is it safe to restore. Then come the story in order of time, the computers, the
clocks and what is not known. Each point has a label that is set by fixed rules, not by a person or an AI:

| Label | Meaning |
|---|---|
| Confirmed | A record of the event itself, such as a log entry or a running program |
| Likely | Several independent signs agree, or strong signs without a record of the event |
| Possible | One indirect sign |
| Not visible | The evidence that would show it is missing. No conclusion is drawn |

**4. Report.** `report` writes two reports from the approved findings, each as Word file and web page. The final report
starts with one page for a manager, then gives the technical part with the record behind every finding. The report for
the team tells the case step by step for other analysts, with a timeline, indicators, detection ideas and MITRE ATT&CK.
Both have a part about studied files and a part that shows what was found by rules, by hand and with the assistant, and who
approved it. A third pair of files is the team report with computer names, accounts and private addresses replaced by labels. Read it
once more before you pass it on: names in free text and public addresses of your own organisation are not hidden.
`Indicators.csv` holds addresses, domains, files with hashes and accounts for other tools.

The texts are made from the findings. To use your own, fill in the page "Reports", or add for example
`--summary "..." --lessons @lessons.txt --by "Your Name"`. `--approve` signs the report as it is now. When the case or a
text changes later, the report says that it is no longer approved.

`Hawk_Case` holds the content of the evidence in readable form. Protect it like the evidence. Your decisions are in
`Hawk_Notes`; keep both with the case.

### Which program to look at first

The program tree gives every program a risk from 0 to 100, and every point has a reason you can read: the place of its file,
a name that imitates a Windows program, its signature, the program that started it, its command, its connections, your
indicators, and the findings that name it. Findings that you marked as false alarm or expected no longer count, and files on
your list of known good files lose the points for place and signature. `./hawk.sh tree CASE COMPUTER --risk` prints the list.
The number is no probability, and a program without points is not proven to be good.

### Memory images in a case

When a memory image lies in the case folder, `./hawk.sh case FOLDER` analyses it once with Volatility 3. Its programs,
connections, services and hidden code then belong to the case like every other evidence: in the search, the program tree
and the attack story. The results go to `Hawk_Case`, the image stays as it is. This can take up to an hour for each image;
`--no-memory` leaves it out. Volatility needs a symbol file for the exact version of the system. `--get-symbols` lets it
download the file from Microsoft, `--symbols FOLDER` uses files that you have. When an image could not be read, the page
and the command say so. One Windows 10 image of 4 GB took under three minutes.

### Indicators in OpenIOC files

`./hawk.sh indicators CASE --add FILE.ioc` reads OpenIOC 1.0 and 1.1, next to text, CSV and STIX 2. The conditions in such
a file (this file AND that registry key) are judged for each computer as a whole, and terms that nothing in the case can
answer are named. Every set of reports holds the indicators of the case as `Indicators.ioc` too.

### Traces of AI assistants

AI assistants run commands with the rights of the person who uses them, so attackers use them too. The case reads the
protocols of Claude Code and Codex and the settings and rule files of common assistants. It shows every command, file and
extra tool, and reports dangerous commands, tools that start from odd places, and orders that were hidden from the person.
The conversation stays closed, and keys are never shown. The protocols come with a full collection.

### What can be seen, and what cannot

`./hawk.sh coverage` lists the techniques of MITRE ATT&CK and MITRE ATLAS that the tools look for. It also lists the ones that
leave no trace on a computer, with the reason. A check means that the tools look for a technique, not that every way to do it
is found. The same list is the page "What can be seen".

### Online features

Nothing leaves the computer by default. The only exception is `--ai`, which sends suspicious findings to the Anthropic
API with your own key and returns advice for the analyst. User names, computer names, private addresses, emails and
secrets are masked first. Masking works by pattern, so run `./hawk.sh summary <folder> --ai-preview` to read exactly
what would be sent. Never put an API key on a machine you believe is compromised.

### Connecting an AI assistant (MCP)

The toolkits include an [MCP](https://modelcontextprotocol.io/) server. An assistant can list cases, read summaries and
findings, compare collections and check logs against the rules. After `case` it can also search the single records, see
the program tree, your marks the result of the indicator check, the attack stories, the guides and the malware results, and hand in suggestions. Each suggestion must quote its record word for word. The server checks the quote and refuses
anything that is not in the evidence. What it accepts waits for your approval like any other finding. The assistant cannot
start a collection, change evidence or approve anything. With `--read-only` it cannot hand in suggestions either. Add
this to the configuration of your MCP client:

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

The assistant sees labels such as HOST-2 and USER-3 in place of names. A label stays the same in every conversation about the
case. `./hawk.sh names <folder>` shows the real names, and on the page under Computers you can paste an answer to read it with them. The
list is kept in `Hawk_Notes/labels.json` and is never sent.

Run it on your workstation with a copy of the evidence. Results are masked before they reach the client, but the client
may pass them to an online service, so check that this is allowed for the case.

## Community log rules

Collector 22 runs 384 [Sigma](https://github.com/SigmaHQ/sigma) and other rules in plain `awk`. 76 of them were written for this
project. You can also run the rules on logs copied from another machine:

```bash
./hawk.sh logs /cases/logs -o /cases/web1
```

### How much is found

Measured on 31 December 2026 on a virtual machine without a network, with `auditd` recording every program start and
changes of important files. 290 [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) tests from 82 techniques
were run, each judged on its own. "Before" is the first 1.0, "now" is this version, both on the same recordings.

| Found, as shown in the report | Before | Now |
|---|---|---|
| Medium or higher, all sources together | 31 of 290 | 59 of 290 |
| Low or higher, all sources together | 102 of 290 | 153 of 290 |
| Medium or higher, audit log only | 16 of 290 | 29 of 290 |
| Medium or higher, shell history only | 19 of 290 | 49 of 290 |

- Of the 82 techniques, 25 were shown as medium or higher in at least one test (before: 16).
- To see whether the new rules only fit the tests they were written with, the techniques were split in two halves. The
  misses of the second half were not looked at. There the number went from 8 to 24 of 120 tests.
- 64 jobs of ordinary administration were run as well. The audit log rules raised a medium or higher alarm in 2 of them, as
  before, and the shell history checks in 2 instead of 4.
- Rules that also fire on ordinary administration were not counted for the audit log.
- The shell history figures assume that the history holds every command. An attacker can switch it off or delete it.
- Collectors that look at running programs, accounts, open connections and the kernel were not part of this measurement.

So **about four of five single attack steps are not shown as medium or higher.** Many of them are ordinary commands such as
`ps`, `whoami` or `tar`, which would raise an alarm on every healthy server. A real attack has many steps, and
several serious rules within one hour are joined to one finding. "Nothing found" is still no proof that nothing happened.

An earlier version of this page gave 93 of 291 as "medium or higher". That was the level inside the rules. The report shows
rule matches one level lower, so the comparable number was much smaller. The table above uses the level you see.

### Prepare a server

Most rules depend on `auditd`. Without it, only sign-in logs, shell histories, files and running processes are covered, and
the collection report says so on its first page. Installing `auditd` before an incident, with rules that record program
starts and changes of important files, is the most useful preparation you can make on a Linux server.

`Tools/hawk-audit.rules` is a set of such rules. Its first lines say how to load it. It has not been measured on busy servers
yet, so try it on one machine first and watch how much it writes.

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

- [Reference](reference.md): collectors, detections, output layout, standards and troubleshooting
- [REFERENCE.txt](../REFERENCE.txt): notes for each script
- [Changelog](../CHANGELOG.md)

A USB kit with both toolkits can be made with the
[Windows DFIR Toolkit](https://github.com/subashjaganathan/windows-dfir-toolkit#usb-kit).

## Contributing

Issues and pull requests are welcome. Please open an issue before starting a larger change, and run the scripts in
`test/` before submitting.
