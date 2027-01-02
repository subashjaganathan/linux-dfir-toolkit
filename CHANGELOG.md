# Changelog

All notable changes to DFIR-Hawk Linux. Developed by Subash J.

## v1.0 - 31 December 2026

- New name **DFIR-Hawk Linux** and a new logo, on all pages and reports. The repository and the commands keep their names, and saved
  cases still open.
- **Opened folders (shellbags).** Reading a case now shows which folders a person opened in the Explorer, also on USB drives, on other
  computers and folders that are deleted since. Files opened or saved in a program, and programs started from the desktop, are shown too.
  Windows keeps the time only for the last one of each folder; for the others the tool says so.
- **Registry journals.** The newest registry changes, which Windows had not written back yet, are added from the journal files.
  Every entry is checked first, and the evidence itself is not changed.
- Pages and reports name the developer, with a link that opens only on a click.
- A .NET program is no longer reported for the memory that the .NET runtime always prepares for running code. An injected program is
  still found. Addresses in memory findings are written in hex.
- **More public rules.** 155 rules of two other free projects for domain controllers, servers and Linux, and 90 rules for web
  server logs (Apache, nginx and IIS). An attack that the web server refused is only a low hit.
- The attack story also works for cases that hold only logs. Matches of attack rules join the story near a serious finding, and
  two computers are linked when one worked on the other in the same minutes. One wiped file no longer makes it an "attack that
  destroys data".
- New checks: a forged sign-in ticket (one account number with two names), Mimikatz commands in PowerShell, an account created
  through remote PowerShell, documents collected and packed by a script, and a program started from a temporary folder with PsExec.
- Logs of a whole server (web, mail, VPN, audit) get the computer and the year from the system log beside them. Before, a copied
  log without a year could be placed in the wrong year.
- New checks: a program that runs from an upload folder of a website, a service account that becomes a person or root, data hidden
  in DNS names, and serious alarms of a Suricata sensor. An address given out by OpenVPN is shown with the account behind it.
- Commands run with sudo are also read from the audit log.
- 65 new rules for ATT&CK techniques that had no check: wiped disks, changed firmware, safe mode, cloud, container and virtual
  machine commands, forged sign-in tokens, secrets of one-time codes, and more.
- A system program that was copied to a hidden or temporary folder under another name is reported. Files that are exactly as their
  Debian package installed them are no longer checked for malware.
- New accounts and changed SSH keys are shown when they are close to a serious event.
- The attack story also uses the start time of programs and the change time of files near a serious event.
- Linux: the step that copies suspicious programs asks the package system once instead of once for each file.
- AI assistants: the protocols of Claude Code and Codex, the settings and the rule files of common assistants are read. Reported are
  dangerous commands, extra tools that start from odd places, hidden orders, and letters that no screen shows. The conversation itself
  stays closed. Findings name the technique of MITRE ATLAS.
- Risk of every program, from 0 to 100, with every reason: in the program tree, in `tree --risk`, and in the page of a collection.
- Memory images in a case folder are analysed with Volatility 3 and become part of the case. `--no-memory` leaves them out.
- OpenIOC 1.0 and 1.1: read with their conditions, and written with every set of reports.
- New page and command `coverage`: which attack techniques the tools look for, and which ones leave no trace on a computer, with the reason.
- Sign-in files of AI assistants are only listed, like other passwords. Their settings are copied with all keys blanked.
- `mkdir -p` and `find -perm` are no longer taken for a password in a history.
- Large logs are read about twice as fast.
- Reports from large cases are ready in seconds, and each rule match shows the exact event behind it.
- A draft report calls a rule match "likely", not "confirmed", until a person has approved it. Computer accounts are no longer
  listed among the passwords to change.
- Drivers on the LOLDrivers list and remote control tools are findings in a case, with the reason why they matter.
- Event logs that were exported as JSON (Winlogbeat, NXLog, evtx_dump) are read like the original logs.
- A program whose name holds a hidden character that turns the name around is a critical finding.
- The clocks of two computers are compared only where the connection is certain. Before, a port that was used again could show a
  difference that did not exist.
- The attack story also shows every critical event of another kind, such as locked files, a new administrator or stolen
  passwords. Before, they could hide behind an earlier event of the same stage.
- A Windows collection that was not analysed yet is told loudly, and the Windows toolkit does that step itself.
- Files in a folder such as `suspicious-files`, and saved mails, are checked for malware when a case is read.
- Two collections of one computer are shown with their dates.
- Saved mails (`.eml`) are read as mails: sender, recipient, time, links, and attachments with their hash. A mail whose file is
  also on a collected computer becomes a finding, so the attack story starts where the attack started.
- An AI assistant sees the same label for the same computer or person in every conversation about a case. The command `names`
  and the page under Computers turn the labels back into real names.
- Two steps of an attack are now found by rules: an account that gets full rights right after it signed in from an attacked
  computer (Linux and Windows), and a stolen password file or a packed archive that is deleted again after use.
- The guides count every search word, also in collected results. Before, some words showed 0 although records were there.
- **New: attack stories.** Findings on the same computer or address are joined into one story with a name, such as ransomware
  or data theft. It says how sure that is, what is not visible and what else it could be. A score with reasons shows which
  computer to look at first.
- **New: guides, actions and a folder for work by hand.** Six step-by-step guides are filled with what the case holds. A list
  of actions goes into both reports. `manual` makes a folder with the original files for any other program and tables that
  open with a double click.
- **Both reports** now also show the files that were studied, the questions worked through by hand, and which findings came
  from rules, from a person or from the assistant.
- **New: copies of files that deserve a malware check** (collector 29): programs and scripts that run or start by themselves
  from unusual places or belong to no package. The copies end in `.suspect` and cannot be started.
- **New: `Tools/hawk-audit.rules`**, audit rules to install on a server before an incident.
- **Better attack detection.** In a test with 290 single attack steps, 59 are now shown as medium or higher instead of 31, with
  fewer false alarms on ordinary work. The guide has the whole table and its limits.
  - 41 new rules, among them: account files, sign-in settings, cron tables and boot scripts written by a shell, emptied
    logs, history or audit log switched off, programs that run from memory or hidden folders, scripts hidden behind the
    ending of a picture, a password file that is read, and data packed with a password.
  - The audit log is now read for what happened to a file (read, changed, emptied, deleted) and by which program, not only for
    new files. In a shell history, `> file` and `>> file` count as a change of that file.
  - Start-up files of the shell are compared with the template of the system, and Python start-up files are checked.
  - Programs that borrow the name of a system program, and programs hidden by a mount over `/proc`.
- **The first page says when commands were not recorded**, because `auditd` is missing, switched off or has no rule for it.
- Fixed: suspicious service files were only looked at when they were newer than the last change of `/etc/passwd`.
- Fixed: emptying the log of one own program, and `alias sudo='sudo '`, no longer raise an alarm.
- Corrected: the guide gave the level inside the rules as the level of the report, which made the result look better.
- **New: look at everything that was collected.** After a collection the evidence folder holds `OPEN-RESULT.html`: a timeline
  of everything, the programs with their connections, a page for each topic, a search, and what happened around any
  moment. You can mark lines and write comments. It opens by double-click without internet or installation.
  `--no-viewer` leaves it out, `./hawk.sh view` makes it later.
- **New: two reports from the approved findings.** The final report starts with one page for a manager in plain words, then
  gives the technical part with the record behind every finding. The report for the team goes through the case step by
  step, with a timeline, indicators, detection ideas and MITRE ATT&CK. Both as Word file and web page, the indicators also
  as a table. A second version hides computer names, accounts and private addresses. You can add your own texts and
  approve the report. A later change of the case takes the approval away. `report`, or the page "Reports".
- Fixed: a private address at the end of a sentence was not masked for the assistant, and a computer known only by its
  address made the masking replace ordinary numbers.
- Fixed: the case result took the date of a later malware scan for the date of the collection.
- Removed: the names of ISO and SANS guidelines. The toolkit was never checked against them. It follows the order of
  NIST SP 800-86 and RFC 3227, and claims no certificate.
- Findings that only count events, such as a cleared log, now get the time and the record of the event. A finding is no
  longer "confirmed" only because another one names the same account or another computer.
- **New: tools to look through a case by hand.** The local page, the commands and the connected assistant can show what
  happened around a record on every computer, put equal records of a minute into one line, filter by user, time and
  pattern, show the program tree, mark records for the report, compare a case with a list of indicators, and leave out
  known good files. The indicator check says when something could not be checked.
- **New: one result for a whole case.** `case` reads every file once: the collections, the files they copied, and logs from
  firewalls and other systems. It lists what was not read and why, finds large transfers, password guessing that worked and
  mass renaming, and compares the clocks of the machines. `review` approves or rejects findings, also on the local page,
  where you can add your own. `result` writes one story from approved findings only, answers four questions, and marks each
  point confirmed, likely, possible or not visible by fixed rules.
- An AI assistant connected over MCP can now search the single records and suggest findings. A suggestion without an exact
  quote from the evidence is refused, and nothing counts until a person approves it.
- Account names that appear only in raw logs are masked for the assistant too.
- `ask` finds the findings that fit the question best, understands more questions and explains some terms.
- **New look for the local page.** A console with a side menu, light and dark colours, findings on a time axis, a MITRE
  ATT&CK view, filters, a panel with the source records of each finding, a search over all records, and a list of every
  evidence file. It still works without the internet.
- The log says how many steps will run and the result of each one. The USB kit shows this as a short list.
- Fixed: writing the summary left compiled Python files in the toolkit folder. On a writable USB kit the check afterwards
  then reported that the kit was changed.
- **New: collection report.** `COLLECTION_REPORT_<case>.html` lists every item, whether it was collected, partly
  collected or not, the reason, and what to do. A failed collector is tried a second time by itself. It has numbered
  sections, the case and system details, where the hashes are and a handover table, and prints on A4.
- **New: very small systems.** If basic programs such as `find` are missing, the log and the report say so for every
  step that needs them. A static BusyBox in the `Tools` folder fills the gap.
- **New: `--recollect DIR`** collects only what is missing, into a new folder. The first evidence is not touched. Works
  after an interrupted run too.
- **New: your own path list.** Put a list of places with priorities in `Paths/` and every line gets a result: collected,
  not on this computer, or why not. `--profile triage` takes priority 1, a normal run 1 and 2, `--profile everything`
  also 3. `/proc` and `/sys` are read early with a time limit (collector 27), files later (28). Program folders are
  compared with their packages, and only what differs is copied. Log folders set in rsyslog, auditd, Apache, nginx,
  MySQL, PostgreSQL and Docker are found too. See [Paths/README.md](Paths/README.md).
- Files with passwords and keys are only listed. With `--seal-sensitive` they go into one encrypted file.
- Collecting again does not copy a second time what the first collection saved and what has not changed since.
- New option `--disk-image` makes a full image of a disk at the end of the collection.
- **The order now follows NIST SP 800-86 and RFC 3227**: connections and sessions, which take seconds, are saved before
  the memory copy, which takes minutes. The new collector 26 copies `/tmp`, `/dev/shm` and other folders that exist only
  in memory right after the running programs, no longer near the end. System settings moved behind the running programs.
- The AI assistant sees a fair choice of the evidence: many repeated alerts, or many from one source, no longer push the
  other findings out. What was left out is counted and named, and answers that cite an unknown finding get a warning.
- Names, addresses and passwords are also masked inside URL and Base64 text before anything goes to an AI assistant.
- Collector 23: saves programs, libraries and files that were deleted but are still in use, the state of every
  process (secrets masked) and the output of the system commands that show the live state.
- Collector 24: keeps the original files behind the findings in one archive. Password hashes and private keys are left
  out, and the list of what was left out is kept.
- Collector 25: finds deleted files in the journal of ext2, ext3 and ext4 disks and recovers those whose space is free.
- Temporary files go to the evidence drive, not to `/tmp` of the examined machine.
- The timeline now runs early, so that the collection does not change the access times it records.

- **Fixed: `--root` for a mounted disk image also collected from the computer it was run on**, mixed into the same
  folder. Now only the steps that read the image run, links that lead out of the image are not followed, and the
  evidence carries the name of the computer in the image.
- The tests are no longer part of the download. They hold samples of attack commands, and Microsoft Defender removed one
  of them, after which the toolkit reported itself as changed. They stay in the repository.
- Fixed: `/etc/os-release` was run as shell code to read the name of the system. It is now read as text.

## Old numbering

The numbering started again at 1.0 on 30 December 2026 and stays there until the toolkit is complete. The entries below
use the old numbers. Those releases are no longer offered.

## v1.3.1

Found by running 291 Atomic Red Team tests in a sealed lab machine, then the whole collection.

- **Fixed: on machines with auditd, the collection stopped after the audit step and still said "complete".**
  `ausearch` reads standard input and swallowed the list of collectors still to run, so up to 13 collectors were
  skipped. If you used v1.3.0 or older on a machine with auditd, run the collection again if you still can.
- **Fixed: the audit step itself read no events**, for the same reason.
- The run now counts its collectors. If one never started, it says so and ends with code 2.
- Fixed: collector 12 failed when `HOME` was not set (services, schedulers, remote-response agents).
- Fewer false alarms on clean machines: unchanged `.bashrc` and `.profile` files are no longer called
  "timestamp manipulation", and a normal virtualization symbol is no longer called a rootkit.
- The toolkit's own commands in the audit log are no longer counted as an attack.

## v1.3.0

- Collector 22: 236 community (Sigma) rules on the audit log, sign-in and system logs, histories and
  processes. Plain `awk`, nothing to install.
- `hawk.sh logs PATH`: the same for logs copied from any Linux or Windows machine (needs Python on your computer).
- The comparison with other tools now says what they do better.

## v1.2.0

- Collector 20: joins commands from histories, sudo, the audit log and processes into attack patterns.
- **Fixed: a case number with a slash (`2026/014`) made every collector fail, and the run still ended with
  "success".** Unusual characters now become `_`, and `collect.sh` ends with code 2 when a collector fails.
- Memory capture uses AVML from the toolkit's own `Tools` folder, also from a USB drive that does not
  allow programs to run. When AVML fails, the next method is tried.
- Collector 21: tracked connections, local sockets, sessions, SSH agents, shared memory, resolver
  state, disks, saved networks without passwords, and programs with root powers through file capabilities.
- Findings carry the time of the event, and say what kind of time it is.
- `hawk.sh note` for scope, decisions and a review by a second person; Word report; `hawk.sh memory`
  for Volatility 3; machines are linked by name, internal address and account.
- **Fixed: some persistence and process findings were hidden.** The package check answered "from a
  package" for every file, and findings from systemd units were lost. Both now work and are tested.
- "Success after failed sign-ins" now needs the success to come after the failures.
- The report opens with what was found, other explanations, what to do and when, and what is not known.
- Fewer false alarms: normal mounts of Windows Subsystem for Linux and containers, a private DNS
  server and a recent start are no longer called suspicious. Files in memory-only folders are
  flagged only when they are programs or scripts.
- "Disconnect the machine" is advised for critical results. For weaker ones: ask the owner first.
- The report no longer claims more than a program can know. The custody section says what the hashes
  show, what running a collection changes on the machine, and has signature lines for the people
  who handled the evidence.

## v1.1.1

- Windows cases show the date of the collection, not the date of a later analysis.
- A ransom note found by Hawk Malware Scan is now explained as one.
- Fixed: the MCP server rejected the first message from Windows programs that put a byte order
  mark in front of it.

## v1.1.0

**New in this release**
- Collector 19: autostart hooks, remote-control tools, tunnels, USB history and user traces
  that no other collector read. Package files changed after installation are flagged.
- A plain-language summary after every collection, and `hawk.sh` to ask questions, compare
  two collections, combine machines in one page, open a local web page or serve an AI
  assistant over MCP (read-only).
- `--ai`: optional written advice from an online service. Sends a masked summary only, with a preview.
- Findings link to NIST CSF 2.0 and SP 800-53 Rev. 5. Retired ATT&CK IDs replaced (v20.1).
- Release archives with `SHA256SUMS.txt`.

**Security**
- A Python module or program planted in the current folder, or in a `PATH` folder that everyone
  can write to, can no longer run with the collector's rights.
- Evidence is readable by the collecting user only.

**Less noise**
- Unreadable log files are reported as a limit, no longer as a suspicious finding.

**Fixed: evidence that was silently lost or unreadable**
- Evidence files were invalid JSON whenever a count was zero (`grep -c ... || echo 0`
  prints `0` twice). Credentials and logs evidence broke on ordinary hosts.
- The persistence, files, threat-hunt and AI collectors crashed as soon as they found
  a high-entropy file (an obfuscated shell RC, packed binary or web shell) and wrote
  no evidence at all.
- A `docker` CLI without a reachable daemon no longer produces broken container
  evidence.
- JSON escaping is now complete on hosts without python (perl and awk fallbacks).
- Windows clones: `*.conf` and `SHA256SUMS.toolkit` keep LF endings, so integrity
  verification no longer reports every file as missing and miner signatures load.

**Added**
- Every collector re-parses its own output and reports FAIL if it is not valid JSON.
- `COLLECTION_MANIFEST_<case>.log` keeps each collector's messages and errors. They
  were discarded before.
- `--profile triage`: a preset for the evidence that disappears first.
- `--encrypt-to CERT.pem`: encrypts the archive to your certificate, so evidence can
  travel without the target or the carrier being able to read it.
- `Tools/selftest_output.sh`, and CI that runs a real collection on several distros.

**Changed**
- Escaping plain text no longer starts a python process per value.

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
