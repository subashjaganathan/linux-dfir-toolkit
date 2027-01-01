#!/usr/bin/env python3
"""Turn Sigma rules (YAML) into the compact file the Hawk tools read. For maintainers; needs PyYAML.

  python build_rules.py path/to/sigma [-o hawk_rules.json.gz] [--awk hawk_rules_linux.tsv]

Every rule keeps its ID, title and author, as the Detection Rule License 1.1 asks.
A rule that cannot be translated exactly is left out and counted, never approximated.
"""
import argparse, base64, gzip, json, os, re, subprocess, sys

FOLDERS = ("rules/windows", "rules/linux", "rules/web/webserver_generic", "rules-emerging-threats")
SYSMON = "Microsoft-Windows-Sysmon/Operational"
SYSMON_IDS = {
    "process_creation": [1], "file_change": [2], "network_connection": [3], "sysmon_status": [4, 16], "driver_load": [6],
    "image_load": [7], "create_remote_thread": [8], "raw_access_thread": [9], "process_access": [10], "file_event": [11],
    "registry_add": [12], "registry_delete": [12], "registry_set": [13], "registry_rename": [14], "registry_event": [12, 13, 14],
    "create_stream_hash": [15], "pipe_created": [17, 18], "wmi_event": [19, 20, 21], "dns_query": [22], "file_delete": [23, 26],
    "process_tampering": [25], "file_executable_detected": [29], "sysmon_error": [255]}
PS = "Microsoft-Windows-PowerShell/Operational"
OTHER = {   # category: [channel, event IDs]
    "process_creation": [["Security", [4688]]], "ps_script": [[PS, [4104]], ["PowerShellCore/Operational", [4104]]],
    "ps_module": [[PS, [4103]], ["PowerShellCore/Operational", [4103]]], "ps_classic_start": [["Windows PowerShell", [400]]],
    "ps_classic_provider_start": [["Windows PowerShell", [600]]], "registry_set": [["Security", [4657]]],
    "registry_event": [["Security", [4657]]], "network_connection": [["Security", [5156]]]}
SERVICES = {
    "security": ["Security"], "system": ["System"], "application": ["Application"], "sysmon": [SYSMON],
    "windefend": ["Microsoft-Windows-Windows Defender/Operational"], "powershell": [PS, "PowerShellCore/Operational"],
    "powershell-classic": ["Windows PowerShell"], "taskscheduler": ["Microsoft-Windows-TaskScheduler/Operational"],
    "bits-client": ["Microsoft-Windows-Bits-Client/Operational"], "ntlm": ["Microsoft-Windows-NTLM/Operational"],
    "firewall-as": ["Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"], "wmi": ["Microsoft-Windows-WMI-Activity/Operational"],
    "codeintegrity-operational": ["Microsoft-Windows-CodeIntegrity/Operational"], "dns-server": ["DNS Server"],
    "applocker": ["Microsoft-Windows-AppLocker/MSI and Script", "Microsoft-Windows-AppLocker/EXE and DLL",
                  "Microsoft-Windows-AppLocker/Packaged app-Deployment", "Microsoft-Windows-AppLocker/Packaged app-Execution"],
    "dns-client": ["Microsoft-Windows-DNS Client Events/Operational", "Microsoft-Windows-DNS-Client/Operational"],
    "dns-server-analytic": ["Microsoft-Windows-DNS-Server/Analytical"], "msexchange-management": ["MSExchange Management"],
    "appxdeployment-server": ["Microsoft-Windows-AppXDeploymentServer/Operational"], "ldap": ["Microsoft-Windows-LDAP-Client/Debug"],
    "appxpackaging-om": ["Microsoft-Windows-AppxPackaging/Operational"], "capi2": ["Microsoft-Windows-CAPI2/Operational"],
    "appmodel-runtime": ["Microsoft-Windows-AppModel-Runtime/Admin"], "openssh": ["OpenSSH/Operational"],
    "lsa-server": ["Microsoft-Windows-LSA/Operational"], "shell-core": ["Microsoft-Windows-Shell-Core/Operational"],
    "certificateservicesclient-lifecycle-system": ["Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational"],
    "diagnosis-scripted": ["Microsoft-Windows-Diagnosis-Scripted/Operational"], "iis-configuration": ["Microsoft-IIS-Configuration/Operational"],
    "rdp": ["Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational", "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
            "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational"],
    "bits": ["Microsoft-Windows-Bits-Client/Operational"], "printservice": ["Microsoft-Windows-PrintService/Operational", "Microsoft-Windows-PrintService/Admin"],
    "driver-framework": ["Microsoft-Windows-DriverFrameworks-UserMode/Operational"],
    "microsoft-servicebus-client": ["Microsoft-ServiceBus-Client"], "smbclient-security": ["Microsoft-Windows-SmbClient/Security"],
    "smbclient-connectivity": ["Microsoft-Windows-SmbClient/Connectivity"], "smbserver-connectivity": ["Microsoft-Windows-SMBServer/Connectivity"],
    "security-mitigations": ["Microsoft-Windows-Security-Mitigations/Kernel Mode", "Microsoft-Windows-Security-Mitigations/User Mode"],
    "terminalservices-localsessionmanager": ["Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"],
    "printservice-admin": ["Microsoft-Windows-PrintService/Admin"], "printservice-operational": ["Microsoft-Windows-PrintService/Operational"]}


class Skip(Exception):
    pass


def targets(src):
    """Where a rule applies: [channel, [event IDs]] or, on Linux, [kind, []]."""
    cat, svc = src.get("category"), src.get("service")
    if isinstance(cat, list) or isinstance(svc, list):
        out = []
        for one in cat if isinstance(cat, list) else svc:
            try:
                out += [w for w in targets(dict(src, **{"category" if isinstance(cat, list) else "service": one})) if w not in out]
            except Skip:
                pass
        if not out:
            raise Skip("log source list")
        return out
    if cat == "webserver":
        return [["webserver", []]]
    if src.get("product") == "linux":
        if cat in ("process_creation", "file_event", "file_access", "network_connection"):
            return [["linux:" + cat, []]]
        return [["linux:" + (svc or "any"), []]]
    if cat:
        if cat == "antivirus" or cat not in SYSMON_IDS and cat not in OTHER:
            raise Skip("log source " + cat)
        return ([[SYSMON, SYSMON_IDS[cat]]] if cat in SYSMON_IDS else []) + OTHER.get(cat, [])
    if str(svc).startswith("hawk:"):         # the name of a channel, in rules of this project
        return [[svc[5:], []]]
    if svc not in SERVICES:
        raise Skip("log source %s" % svc)
    return [[c, []] for c in SERVICES[svc]]


def parts(text):
    """A Sigma value as a list of literal strings, '*' and '?'."""
    out, buf, i = [], "", 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text) and text[i + 1] in "*?\\":
            buf += text[i + 1]
            i += 1
        elif c in "*?":
            out += [("t", buf)] if buf else []
            out.append((c, ""))
            buf = ""
        else:
            buf += c
        i += 1
    return out + ([("t", buf)] if buf else [])


def literal(text, wrap=""):
    """One value -> (operator, text). q equals, c contains, s starts, e ends, r pattern."""
    p = parts(text)                                  # wildcards are added after reading: 'C:\\' must not swallow one
    if wrap in ("contains", "endswith") and p[:1] != [("*", "")]:
        p.insert(0, ("*", ""))
    if wrap in ("contains", "startswith") and p[-1:] != [("*", "")]:
        p.append(("*", ""))
    kinds = "".join(k for k, _ in p)
    body = "".join(t for _, t in p)
    simple = {"t": "q", "": "q", "*t": "e", "t*": "s", "*t*": "c", "*": "a"}
    if kinds in simple:
        return simple[kinds], body
    return "r", "^" + "".join({"*": ".*", "?": "."}.get(k) or re.escape(t).replace("\\ ", " ").replace("/", "/") for k, t in p) + "$"


def windash(v):
    out = [v]
    for m in re.finditer(r"(?<!\S)[-/](?=\w)", v):
        out += [v[:m.start()] + d + v[m.end():] for d in "-/\u2013\u2014\u2015"]
    return list(dict.fromkeys(out))


def leaf(field, mods, value):
    values = value if isinstance(value, list) else [value]
    every = "all" in mods
    mods = [m for m in mods if m != "all"]
    if value is None:
        return ["n", field, []]
    if mods == ["exists"]:
        return ["x" if value else "n", field, []]
    if mods[:1] == ["re"]:
        if set(mods[1:]) - {"i", "s", "m"}:
            raise Skip("modifier " + "|".join(mods))
        flags = "".join(m for m in mods[1:])
        for v in values:
            try:
                re.compile(str(v))
            except re.error:
                raise Skip("pattern")
        return ["R" if every else "r", field, [["r" if "i" in flags else "p", str(v)] for v in values]]
    if mods == ["cidr"]:
        return ["|", field, [["d", str(v)] for v in values]]
    if len(mods) == 1 and mods[0] in ("gt", "gte", "lt", "lte"):
        return ["|", field, [[{"gt": ">", "gte": "]", "lt": "<", "lte": "["}[mods[0]], str(values[0])]]]
    if mods == ["fieldref"]:
        return ["|", field, [["f", str(v)] for v in values]]
    wrap, tests, cased = "", [], False
    for m in mods:
        if m in ("contains", "startswith", "endswith"):
            wrap = m
        elif m == "windash":
            values = [w for v in values for w in windash(str(v))]
        elif m == "cased":
            cased = True
        elif m in ("wide", "utf16le"):
            values = [str(v).encode("utf-16-le") for v in values]
        elif m == "base64":
            values = [base64.b64encode(v if isinstance(v, bytes) else str(v).encode()).decode() for v in values]
        elif m == "base64offset":
            new = []
            for v in values:
                b = v if isinstance(v, bytes) else str(v).encode()
                for i in range(3):
                    s = base64.b64encode(b" " * i + b).decode()
                    new.append(s[(0, 2, 3)[i]:(None, -3, -2)[(len(b) + i) % 3]])
            values = new
        else:
            raise Skip("modifier " + m)
    for v in values:
        if v is None:
            if len(values) > 1:
                tests.append(["n", ""])
                continue
            return ["n", field, []]
        v = {True: "true", False: "false"}[v] if isinstance(v, bool) else str(v)
        op, text = literal(v, wrap or ("contains" if field == "" else ""))    # a keyword may be anywhere
        tests.append([op.upper() if cased and op in "qcse" else ("p" if cased and op == "r" else op), text])
    if every and len(tests) > 1:
        return ["&", field, tests]
    return ["|", field, tests]


def selection(value, out):
    """Append the tests of one selection to `out` in postfix order."""
    if isinstance(value, dict):
        for i, (k, v) in enumerate(value.items()):
            name, *mods = k.split("|")
            if isinstance(v, dict):
                raise Skip("nested map")
            l = leaf(name, mods, v)
            out.append(l)
            if i:
                out.append("&")
        if not value:
            raise Skip("empty selection")
    elif isinstance(value, list):
        if all(not isinstance(v, (dict, list)) for v in value):
            out.append(leaf("", [], value))
            return
        for i, v in enumerate(value):
            selection(v if isinstance(v, (dict, list)) else [v], out)
            if i:
                out.append("|")
    else:
        selection([value], out)


def condition(text, names, detection):
    tok = re.findall(r"\(|\)|[^\s()]+", text)
    pos = [0]

    def peek():
        return tok[pos[0]].lower() if pos[0] < len(tok) else ""

    def take():
        pos[0] += 1
        return tok[pos[0] - 1]

    def either():
        out = both()
        while peek() == "or":
            take()
            out += both() + ["|"]
        return out

    def both():
        out = unary()
        while peek() == "and":
            take()
            out += unary() + ["&"]
        return out

    def unary():
        if peek() == "not":
            take()
            return unary() + ["!"]
        if peek() == "(":
            take()
            out = either()
            if take() != ")":
                raise Skip("condition")
            return out
        if peek() in ("1", "any", "all") and pos[0] + 1 < len(tok) and tok[pos[0] + 1].lower() == "of":
            how = take().lower()
            take()
            what = take()
            group = [n for n in names if (not n.startswith("_") if what == "them" else re.fullmatch(re.escape(what).replace(r"\*", ".*"), n))]
            if not group:
                raise Skip("condition")
            out = []
            for i, n in enumerate(group):
                selection(detection[n], out)
                out += ["&" if how == "all" else "|"] if i else []
            return out
        name = take()
        if name not in names:
            raise Skip("condition")
        out = []
        selection(detection[name], out)
        return out

    out = either()
    if pos[0] != len(tok):
        raise Skip("condition")
    return out


def convert(doc):
    det = doc["detection"]
    names = [k for k in det if k not in ("condition", "timeframe")]
    cond = det["condition"]
    if isinstance(cond, list) or "|" in str(cond):
        raise Skip("counting")
    where = targets(doc["logsource"])
    code = condition(str(cond), names, det)
    tech = [t[7:].upper() for t in doc.get("tags") or [] if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]
    fp = [str(f) for f in doc.get("falsepositives") or [] if str(f).lower() not in ("unknown", "unlikely", "none")]
    return {"id": doc["id"], "t": doc["title"], "l": doc["level"], "a": str(doc.get("author", "")), "k": tech,
            "f": "; ".join(fp)[:200], "w": where, "c": code}


# ---- the same rules for awk (Linux collector) ----------------------------

def pieces(text):
    """A pattern that is only plain text with gaps (^.*wget .*http.*$) as its pieces, or None. An empty first or last piece: open end."""
    if not (text.startswith("^") and text.endswith("$")) or text.endswith("\\$"):
        return None
    out = []
    for part in re.split(r"(?<!\\)\.\*", text[1:-1]):
        plain = re.sub(r"\\([^\w\s])", "\x04\\1", part)
        if re.search(r"(?<!\x04)[.*+?()\[\]{}|^$\\]", plain):
            return None
        out.append(plain.replace("\x04", ""))
    return "\x03".join(out) if len(out) > 1 else None


def ere(text):
    """A pattern awk can use, or None. Only simple patterns translate exactly."""
    if re.search(r"\(\?|\\[bBAZzdDwWsS]|\*\?|\+\?|\{", text):
        t = text.replace(r"\s", "[ \t]").replace(r"\d", "[0-9]").replace(r"\w", "[A-Za-z0-9_]").replace(r"\S", "[^ \t]")
        if "[[" in t or re.search(r"\(\?|\\[bBAZzDW]|\*\?|\+\?|\{", t):
            return None
        return t
    return text


def for_awk(rules):
    lines, left = [], 0
    for r in rules:
        kinds = [w[0][6:] for w in r["w"] if w[0].startswith("linux:")]
        if not kinds:
            continue
        code, ok = [], True
        for c in r["c"]:
            if isinstance(c, str):
                code.append(c)
                continue
            tests = []
            for op, text in c[2]:
                glob = pieces(text) if op == "r" else None
                if glob is not None:
                    op, text = "g", glob
                elif op in "rp":
                    text = ere(text)
                if text is None or op in "df<>[]" or re.search("[\t\n\x01\x02\x04]" if op == "g" else "[\t\n\x01-\x04]", text):
                    ok = False
                    break
                tests.append(op + (text.lower() if op in "qcserg" else text))
            code.append("\x02".join([c[0], c[1] or "*"] + tests))
        if not ok:
            left += 1
            continue
        for k in kinds:
            lines.append("\t".join([k, r["l"], r["id"], ",".join(r["k"]), r["t"], r["f"].replace("\t", " ").replace("\n", " "),
                                    r["a"].replace("\n", " "), "\x01".join(code)]))
    return lines, left


def main():
    import yaml
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("sigma", nargs="?", default="")
    here = os.path.dirname(os.path.abspath(__file__))
    p.add_argument("--own", action="store_true", help="build only hawk_own_rules.yml again, without a copy of Sigma")
    p.add_argument("--more", action="append", default=[], metavar="KIND=ARCHIVE", help="a further source, for example mdecrevoisier=mdec.tgz or splunk=security_content.tar; only the rules named in more_rules.txt are taken")
    p.add_argument("-o", "--output", default=os.path.join(here, "hawk_rules.json.gz"))
    p.add_argument("--awk", default=os.path.join(here, "hawk_rules_linux.tsv"))
    a = p.parse_args()
    if a.own:                       # only the rules of this project: the others stay as they were built
        with gzip.open(a.output, "rb") as fh:
            before = json.loads(fh.read().decode("utf-8"))
        rules, left = [r for r in before["rules"] if r["a"] != "Hawk project"], before["left_out"]
    else:
        rules, left = [], {}
    for folder in () if a.own else FOLDERS:
        for root, dirs, files in os.walk(os.path.join(a.sigma, folder)):
            dirs.sort()
            for name in sorted(files):
                if not name.endswith(".yml"):
                    continue
                with open(os.path.join(root, name), encoding="utf-8") as fh:
                    docs = list(yaml.safe_load_all(fh))
                src = docs[0].get("logsource") or {}
                if src.get("product") not in ("windows", "linux") and src.get("category") != "webserver":
                    continue
                try:
                    if len(docs) > 1 or docs[0].get("status") in ("deprecated", "unsupported"):
                        raise Skip("status")
                    rules.append(convert(docs[0]))
                except Skip as exc:
                    left[str(exc)] = left.get(str(exc), 0) + 1
    if a.more:
        import build_more_rules
        with open(os.path.join(here, "more_rules.txt"), encoding="utf-8") as fh:
            named = {l.split("\t")[0]: l.split("\t")[2] for l in fh if "\t" in l}
        for one in a.more:
            kind, path = one.split("=", 1)
            for title, d in build_more_rules.read(path, {"mdecrevoisier": "mdec"}.get(kind, kind)):
                if isinstance(d, dict) and d["id"] in named:
                    rules.append(convert(dict(d, level=named.pop(d["id"]))))
        if named:
            raise SystemExit("named in more_rules.txt but not found: %s" % ", ".join(sorted(named)))
    with open(os.path.join(here, "hawk_own_rules.yml"), encoding="utf-8") as fh:
        rules += [convert(d) for d in yaml.safe_load_all(fh)]
    rules.sort(key=lambda r: r["id"])
    commit = [before["commit"], before["date"]] if a.own else subprocess.run(["git", "-C", a.sigma, "log", "-1", "--format=%H %cs"], stdout=subprocess.PIPE, universal_newlines=True).stdout.split()
    doc = {"source": "SigmaHQ (https://github.com/SigmaHQ/sigma), mdecrevoisier/SIGMA-detection-rules, Splunk security content and the Hawk project",
           "license": "Detection Rule License (DRL) 1.1, CC0 1.0 (mdecrevoisier) and Apache License 2.0 (Splunk)", "commit": commit[0],
           "date": commit[1], "left_out": left, "rules": rules}
    data = json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    with open(a.output, "wb") as fh, gzip.GzipFile(fileobj=fh, mode="wb", mtime=0, filename="") as gz:
        gz.write(data)
    lines, awk_left = for_awk(rules)
    with open(a.awk, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("# Detection rules for Linux. %s. %s. Version %s (%s). Made by build_rules.py.\n" % (doc["source"], doc["license"], commit[1], commit[0][:12]))
        fh.write("\n".join(lines) + "\n")
    print("%d rules, left out %s; Linux file %d lines, left out %d; %d KB" % (len(rules), left, len(lines), awk_left, os.path.getsize(a.output) // 1024))


if __name__ == "__main__":
    main()
