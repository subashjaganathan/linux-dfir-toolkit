#!/usr/bin/env python3
"""Builds hawk_lists.json.gz from the files drivers.json (https://www.loldrivers.io/api/drivers.json) and rmm.json
(https://lolrmm.io/api/rmm_tools.json), both Apache License 2.0. Use: build_lists.py FOLDER"""
import gzip
import json
import os
import re
import sys

# names that say nothing about the tool, and tools that do not control another computer or are found by rules of their own
NOT = {"psexec", "mstsc", "winscp", "putty", "7zip", "zabbix", "xshell", "yandexdisk", "cloudflared", "ngrok", "teams", "code", "remote", "agent", "client", "service", "support", "connect",
       "ninite", "duplicati", "megasync", "kitty", "smartty", "syncthing", "dragondisk", "ocsinventory", "rapid7", "insync", "securecrt", "sentinel", "cloudflare", "extraputty", "solarputty",
       "superputty", "puttytray", "idrive", "desktop", "server", "viewer", "launcher", "setup", "update", "chrome", "microsoft", "windows", "system", "access", "monitor"}

MORE = {"client32.exe": "NetSupport Manager", "remcmdstub.exe": "NetSupport Manager", "meshagent.exe": "MeshCentral", "tvnserver.exe": "TightVNC", "winvnc.exe": "VNC", "winvnc4.exe": "TigerVNC", "aa_v3.exe": "Ammyy Admin",
        "srserver.exe": "Splashtop", "strwinclt.exe": "Splashtop", "dwagsvc.exe": "DWService", "remoting_host.exe": "Chrome Remote Desktop", "rutserv.exe": "Remote Utilities", "rfusclient.exe": "Remote Utilities",
        "za_connect.exe": "Zoho Assist", "bomgar-scc.exe": "BeyondTrust (Bomgar)"}


def main():
    folder, here = sys.argv[1], os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(folder, "drivers.json"), encoding="utf-8") as fh:
        drivers = json.load(fh)
    hashes = {}
    for d in drivers:
        bad = d.get("Category") == "malicious"
        for s in d.get("KnownVulnerableSamples") or []:
            name = str(s.get("Filename") or s.get("OriginalFilename") or (d.get("Tags") or [""])[0] or "")[:40]
            for h in (s.get("SHA256"), s.get("SHA1"), s.get("MD5")):
                h = str(h or "").strip().lower()
                if re.match(r"([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$", h):
                    hashes[h[:20]] = [name, int(bad)]
    with open(os.path.join(folder, "rmm.json"), encoding="utf-8") as fh:
        tools = json.load(fh)
    remote = dict(MORE)
    for x in tools:
        plain = re.sub(r"[^a-z0-9]", "", x["Name"].split("(")[0].lower())
        d = x.get("Details") or {}
        pe = d.get("PEMetadata") or {}
        names = list(d.get("InstallationPaths") or []) + [q.get(k) or "" for q in (pe if isinstance(pe, list) else [pe]) if isinstance(q, dict) for k in ("Filename", "OriginalFileName")]
        names += [str(a.get("File") or "") for a in (x.get("Artifacts") or {}).get("Disk") or [] if isinstance(a, dict)]
        for n in names:
            n = re.split(r"[\\/]", str(n))[-1].strip().lower()
            short = re.sub(r"[^a-z0-9]", "", re.sub(r"\.exe$", "", n))
            same = os.path.commonprefix([short, plain])
            if re.match(r"[a-z0-9 ._\-]+\.exe$", n) and len(same) >= 5 and not any(plain == w or same == w or len(w) > 5 and plain.startswith(w) for w in NOT) and not re.match(r"(system|remote|windows|microsoft|desktop|server|support)", same + " "):
                remote[n] = x["Name"][:40]
    doc = {"drivers_source": "LOLDrivers (https://www.loldrivers.io), Apache License 2.0", "remote_source": "LOLRMM (https://lolrmm.io), Apache License 2.0", "drivers": hashes, "remote": remote}
    data = json.dumps(doc, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    with open(os.path.join(here, "hawk_lists.json.gz"), "wb") as fh, gzip.GzipFile(fileobj=fh, mode="wb", mtime=0, filename="") as gz:
        gz.write(data)
    print("%d driver hashes, %d names of remote control tools" % (len(hashes), len(remote)))


if __name__ == "__main__":
    main()
