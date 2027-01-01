"""Count for which techniques of MITRE ATT&CK the three tools hold a check, and write it into hawk_knowledge.json.

    python Tools/build_coverage.py WINDOWS-TOOLKIT HAWK-MALWARE-SCAN

A technique counts when a log rule, a collector, a finding of the analyst or a check of the malware scanner names it.
That says that the tool looks for it. It does not say that it finds every way to do it.
"""
import glob
import gzip
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUTSIDE = "It happens before the attack, outside your computers."
CLOUD = "It happens in a cloud account. Its logs have to be read there."
BLIND = {
    "T1104": "Two servers instead of one look like any other connection. The connections themselves are checked.", "T1199": "The sign-in of a partner looks correct. Ask who may use the account.",
    "T1480": "A program that decides not to run leaves no trace of it. The malware scanner can show it in the program.", "T1534": "The mail comes from a real colleague. Only its text or its attachment tells.",
    "T1535": CLOUD, "T1538": CLOUD, "T1583": OUTSIDE, "T1585": OUTSIDE, "T1586": OUTSIDE, "T1591": OUTSIDE, "T1594": "It looks like a normal visit of the website.", "T1596": OUTSIDE, "T1597": OUTSIDE, "T1598": "The questions come by mail or telephone. Look at the mails.",
    "T1600": "It happens on network devices. Their settings are not collected.", "T1621": "The requests are in the log of the sign-in service (Entra ID, Okta, Duo), not on the computer.", "T1647": "macOS only. macOS is not supported.", "T1650": OUTSIDE,
    "T1657": "The money moves in a banking program. Ask the finance department.", "T1659": "It happens in the network between server and computer.", "T1665": "It happens on the computers of the attacker.", "T1667": "The flood is in the log of the mail server or in the mailbox.",
    "T1671": CLOUD, "T1674": "Typed keys of a fake keyboard look like typed keys. The new USB device is in the list of devices.", "T1679": "The tool shows files that were locked, not files that were left out.", "T1681": OUTSIDE, "T1682": OUTSIDE, "T1683": OUTSIDE,
    "T1684": "It happens between people. Ask the person.", "T1696": "It happens on the website of the attacker.", "T1697": "It happens in the settings of a web service.",
}
ATLAS = {
    "AML.T0010.005": ["AI Supply Chain Compromise: AI Agent Tool", "yes", "Extra tools of assistants that start at a bare internet address"],
    "AML.T0011.000": ["User Execution: Unsafe AI Artifacts", "yes", "Model files with program code inside, by the malware scanner"],
    "AML.T0011.002": ["User Execution: Poisoned AI Agent Tool", "yes", "Extra tools and automatic commands in the settings of assistants"],
    "AML.T0040": ["AI Model Inference API Access", "yes", "AI services used by hidden commands and by malware, model servers open to the network"],
    "AML.T0051.000": ["LLM Prompt Injection: Direct", "partly", "Assistants started with the order to look for secrets"],
    "AML.T0051.001": ["LLM Prompt Injection: Indirect", "yes", "Hidden orders in rule files and in texts that an assistant was given"],
    "AML.T0053": ["AI Agent Tool Invocation", "yes", "Every command, file and tool in the protocols of Claude Code and Codex"],
    "AML.T0055": ["Unsecured Credentials", "yes", "Keys written into settings of assistants"],
    "AML.T0068": ["LLM Prompt Obfuscation", "yes", "Letters that no screen shows, characters without width, turned writing"],
    "AML.T0072": ["Reverse Shell", "yes", "Commands of assistants and log rules"],
    "AML.T0080": ["AI Agent Context Poisoning", "partly", "Rule and memory files of assistants"],
    "AML.T0081": ["Modify AI Agent Configuration", "yes", "Settings of Claude, Codex, Cursor, Gemini and Windsurf"],
    "AML.T0083": ["Credentials from AI Agent Configuration", "partly", "Shows which keys lie open. Who read them is visible only with an audit log"],
    "AML.T0086": ["Exfiltration via AI Agent Tool Invocation", "yes", "Assistants that read keys and send them away"],
    "AML.T0018": ["Manipulate AI Model", "no", "Needs the original model for comparison"],
    "AML.T0035": ["AI Artifact Collection", "partly", "Only as a general copy of many files"],
    "AML.T0084": ["Discover AI Agent Configuration", "no", "Reading a settings file leaves no trace without an audit log"],
    "AML.T0085": ["Data from AI Services", "no", "It is in the log of the AI service"],
    "AML.T0092": ["Manipulate User LLM Chat History", "no", "It is in the account of the AI service"],
}


def main(windows, scanner):
    path = os.path.join(HERE, "hawk_knowledge.json")
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    know = json.loads(text)
    main_ones = {t for t in know["techniques"] if "." not in t}

    def named(text):
        out = set()
        for x in re.findall(r"(?i)\bt1\d{3}(?:\.\d{3})?", text):
            x = x.upper()
            out.add(know["revoked"].get(x, x)[:5])
        return out & main_ones

    def read(*patterns):
        text = []
        for g in patterns:
            for p in glob.glob(g, recursive=True):
                if os.path.isfile(p):
                    with open(p, encoding="utf-8", errors="replace") as fh:
                        text.append(fh.read())
        return named("\n".join(text))
    with gzip.open(os.path.join(HERE, "hawk_rules.json.gz"), "rt", encoding="utf-8") as fh:
        rules = json.load(fh)["rules"]
    found = {"w": set(), "l": set()}
    for r in rules:
        where, ids = " ".join(w[0] for w in r["w"]).lower(), named(" ".join(r["k"]))
        for k in "l" if "linux:" in where else "wl" if "webserver" in where else "w":
            found[k] |= ids
    both = read(*[os.path.join(HERE, f) for f in ("hawk_records.py", "hawk_skills.py", "hawk_ai.py")])
    found["w"] |= both | read(os.path.join(windows, "Scripts", "**", "*.ps1"))
    found["l"] |= both | read(os.path.join(HERE, "..", "Scripts", "*.sh"))
    pkg = os.path.join(scanner, "hawk_malware_scan")
    found["m"] = read(*[os.path.join(pkg, *p) for p in (("analyzers", "*.py"), ("rules", "*.yar"), ("study", "*.py"), ("core", "*.py"))])
    know["coverage"] = {t: "".join(k for k in "wlm" if t in found[k]) for t in sorted(main_ones) if any(t in s for s in found.values())}
    know["blind"] = {t: BLIND.get(t, "No check yet.") for t in sorted(main_ones - set(know["coverage"]))}
    know["atlas"] = ATLAS
    note = " The names of MITRE ATLAS techniques are from ATLAS 2026.07, Copyright 2021-2026 MITRE, Apache License 2.0."
    know["about"] = know["about"].replace(note, "") + note
    body, old, _ = text.partition(',\n "coverage": {')                     # the three parts stand at the end
    text = body if old else body.rstrip()[:-1].rstrip()
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        about = json.dumps(know["about"])
        text = re.sub(r'(?m)^ "about": ".*",$', lambda m: ' "about": %s,' % about, text, count=1)
        for k in ("coverage", "blind", "atlas"):
            text += ',\n "%s": {\n%s\n }' % (k, ",\n".join("  %s: %s" % (json.dumps(a), json.dumps(b)) for a, b in know[k].items()))
        fh.write(text + "\n}\n")
    json.loads(text + "\n}")
    print("%d techniques, %d with a check (Windows %d, Linux %d, scanner %d). Without a reason: %s" % (
        len(main_ones), len(know["coverage"]), len(found["w"]), len(found["l"]), len(found["m"]), [t for t, x in know["blind"].items() if x == "No check yet."]))


if __name__ == "__main__":
    main(*sys.argv[1:3])
