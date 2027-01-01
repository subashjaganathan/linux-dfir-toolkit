#!/usr/bin/env python3
"""Turns the free rules of other projects into Sigma form, for build_rules.py. Needs PyYAML, only for building.

Used: mdecrevoisier/SIGMA-detection-rules (CC0) and the Linux detections of splunk/security_content (Apache License 2.0).
Only rules named in more_rules.txt get into the tool: each was tried on recorded attacks and on ordinary computers first.
"""
import html
import re
import tarfile
import uuid

FIELDS = {"process": "CommandLine", "process_name": "Image", "process_path": "Image", "process_exec": "Image", "parent_process": "ParentCommandLine",
          "parent_process_name": "ParentImage", "parent_process_path": "ParentImage", "user": "User", "file_path": "TargetFilename", "file_name": "TargetFilename",
          "action": "Action", "os": "OSName", "vendor_product": "OSName", "original_file_name": "OriginalFileName", "dest": "Computer", "parent_process_exec": "ParentImage"}
AUDIT = {"proctitle": "CommandLine", "execve_command": "CommandLine", "process_exec": "Image", "process_name": "Image", "exe": "Image", "comm": "Image"}
LEVEL = {"TTP": "high", "Anomaly": "medium", "Hunting": "low"}


class No(Exception):
    pass


def _terms(text, audit):
    """A search condition as (condition text, selections)."""
    tok = re.findall(r'"(?:[^"\\]|\\.)*"|[()]|!=|=|,|`[^`]*`|[^\s()=!,"]+', text)
    pos, sel = [0], {}

    def peek(n=0):
        return tok[pos[0] + n] if pos[0] + n < len(tok) else ""

    def take():
        pos[0] += 1
        return tok[pos[0] - 1]

    def word():
        v = take()
        if v[:1] == '"':
            v = re.sub(r"\\(.)", r"\1", v[1:-1])
        return v

    def add(field, values):
        name = field.split(".")[-1]
        field = (AUDIT if audit else FIELDS).get(name, None if not audit else name)
        if not field:
            raise No("field " + name)
        if name in ("process_name", "parent_process_name", "file_name", "comm"):
            values = ["*/" + v.lstrip("*") if v[:1] != "*" else v for v in values] + [v for v in values if name != "file_name" and v[:1] != "*"]
        if field == "CommandLine" and name == "execve_command" or field != "Action":
            values = list(dict.fromkeys(values))
        key = "s%d" % len(sel)
        sel[key] = {field: values}
        return key

    def either():
        out = both()
        while peek().upper() == "OR":
            take()
            out = "(%s or %s)" % (out, both())
        return out

    def both():
        out = unary()
        while peek() and peek() != ")" and peek().upper() != "OR":
            if peek().upper() == "AND":
                take()
            out = "(%s and %s)" % (out, unary())
        return out

    def unary():
        if peek().upper() == "NOT":
            take()
            return "not " + unary()
        if peek() == "(":
            take()
            out = either()
            if take() != ")":
                raise No("brackets")
            return out
        if peek()[:1] == "`":
            raise No("macro")
        field = take()
        op = take() if peek() else ""
        if op.upper() == "IN":
            take()
            values = []
            while peek() != ")":
                if not peek():
                    raise No("brackets")
                v = word()
                if v != ",":
                    values.append(v)
            take()
            return add(field, values)
        if op in ("=", "!="):
            key = add(field, [word()])
            return "not " + key if op == "!=" else key
        raise No("form")

    out = either()
    if pos[0] != len(tok):
        raise No("rest")
    return out, sel


def splunk(tar):
    """(name, Sigma document or reason)"""
    import yaml
    for m in tar:
        if "/detections/" not in m.name:
            continue
        d = yaml.safe_load(tar.extractfile(m).read())
        s = html.unescape(re.sub(r"\s+", " ", str(d.get("search"))))
        tags = d.get("tags") or {}
        try:
            if d.get("status") != "production":
                raise No("status")
            p = re.match(r"\| ?tstats `security_content_summariesonly` .*? FROM datamodel ?= ?Endpoint\.(Processes|Filesystem) WHERE (.*?) BY ", s, re.I)
            a = re.match(r"`linux_auditd` (.*?) ?\|", s)
            if p and not re.search(r"\| (where|join|search|eval .*where) ", s):
                cond, sel = _terms(p.group(2), False)
                src = {"product": "linux", "category": "process_creation" if p.group(1) == "Processes" else "file_event"}
                for v in sel.values():
                    if "Action" in v:
                        src["category"] = "file_access"
                        v["Action"] = {"deleted": ["delete"], "created": ["create"], "modified": ["write"]}.get(v["Action"][0]) or [v["Action"][0]]
            elif a and not re.search(r"\| (where|join|search|transaction) ", s):
                cond, sel = _terms(a.group(1), True)
                named = {k for v in sel.values() for k in v}
                src = {"product": "linux", "category": "process_creation"} if named <= {"CommandLine", "Image"} else {"product": "linux", "service": "auditd"}
                if "service" in src and named & {"CommandLine", "Image"}:
                    raise No("two kinds of records")
            else:
                raise No("form")
        except No as exc:
            yield d.get("name"), str(exc)
            continue
        tech = d.get("mitre_attack_id") or tags.get("mitre_attack_id") or []
        false = d.get("known_false_positives") or ""
        yield d["name"], {"id": d["id"], "title": d["name"], "author": "%s (Splunk security content)" % d.get("author", ""), "level": LEVEL.get(d.get("type"), "low"),
                          "tags": ["attack." + t.lower() for t in tech], "logsource": src, "detection": dict(sel, condition=cond),
                          "falsepositives": [] if re.match(r"(?i)no false", str(false)) else []}


def mdec(tar):
    import yaml
    for m in tar:
        if not m.name.lower().endswith((".yml", ".yaml")):
            continue
        try:
            docs = [d for d in yaml.safe_load_all(tar.extractfile(m).read()) if isinstance(d, dict) and "detection" in d]
        except (yaml.YAMLError, ValueError, TypeError):
            yield m.name, "unreadable"
            continue
        for d in docs:
            title = d.get("title") or re.sub(r"\.ya?ml$", "", m.name.rsplit("/", 1)[-1])
            d = dict(d, title=str(title), author="%s (SIGMA-detection-rules)" % (d.get("author") or "mdecrevoisier"), level=str(d.get("level") or "medium").lower(), tags=d.get("tags") or [])
            d["id"] = str(d.get("id") or uuid.uuid5(uuid.NAMESPACE_URL, "mdecrevoisier/SIGMA-detection-rules/" + title))
            fp = d.get("falsepositives")
            d["falsepositives"] = fp if isinstance(fp, list) else [fp] if fp else []
            src = d.get("logsource") or {}
            services = src.get("service")
            if src.get("product") != "windows":
                yield title, "product"
                continue
            names = {"ps_script": "powershell", "ps_module": "powershell", "ps_classic_script": "powershell-classic"}
            if isinstance(services, list):
                d["logsource"] = {"product": "windows", "service": list(dict.fromkeys(names.get(s, s) for s in services))}
            yield title, d


def read(path, kind):
    with tarfile.open(path) as tar:
        for x in {"mdec": mdec, "splunk": splunk}[kind](tar):
            yield x
