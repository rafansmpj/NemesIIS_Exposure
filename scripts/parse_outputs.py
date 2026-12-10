#!/usr/bin/env python3
"""Parse saved Tenable `workbenches_get_vulnerability_outputs` text into inventory rows.

Usage:
  python3 parse_outputs.py dotnet <file> [<file> ...]  > dotnet.json   # plugin 51351 outputs
  python3 parse_outputs.py iis    <file> [<file> ...]  > iis.json      # plugin 139615 outputs
  python3 parse_outputs.py merge  dotnet.json iis.json [t1_assets.json] > inventory.json

Each <file> is the raw text the MCP tool returned, saved as-is (several calls with
different `age` values can be saved to several files; hosts are merged by Asset ID).
Standard library only.
"""
import json
import re
import sys

HOST_RE = re.compile(
    r"Host:\s*(?:Hostname:\s*(?P<host>[^,]*),\s*)?Asset ID:\s*(?P<aid>[0-9a-fA-F-]{36})"
    r"(?:,\s*IPv4:\s*(?P<ip>[^,]*))?(?:,\s*First Seen:\s*(?P<fs>[^,]*))?(?:,\s*Last Seen:\s*(?P<ls>[^\s,]*))?"
)


def split_blocks(text):
    """Yield (header_match, body) for each 'Output N:' block."""
    parts = re.split(r"\n\s*Output \d+:\s*\n", "\n" + text)
    for p in parts:
        m = HOST_RE.search(p)
        if m:
            yield m, p[m.end():]


def parse_dotnet(texts):
    hosts = {}
    for text in texts:
        for m, body in split_blocks(text):
            aid = m.group("aid").lower()
            h = hosts.setdefault(aid, {
                "asset_id": aid, "asset": (m.group("host") or "").strip(),
                "ip": (m.group("ip") or "").strip(),
                "last_seen": (m.group("ls") or "")[:10], "dotnet": []})
            for inst in re.split(r"\n\s*\n", body):
                v = re.search(r"^\s*Version\s*:\s*(\S+)", inst, re.M)
                fv = re.search(r"Full Version\s*:\s*(\S+)", inst)
                if not (v or fv):
                    continue
                path = re.search(r"Path\s*:\s*(.+)", inst)
                row = {"version": v.group(1) if v else "",
                       "full_version": fv.group(1) if fv else "",
                       "path": path.group(1).strip() if path else ""}
                if row not in h["dotnet"]:
                    h["dotnet"].append(row)
    return list(hosts.values())


def parse_iis(texts):
    hosts = {}
    for text in texts:
        for m, body in split_blocks(text):
            aid = m.group("aid").lower()
            ver = re.search(r"Version\s*:\s*(\S+)", body)
            hosts[aid] = {"asset_id": aid, "asset": (m.group("host") or "").strip(),
                          "ip": (m.group("ip") or "").strip(),
                          "last_seen": (m.group("ls") or "")[:10],
                          "iis": True, "iis_version": ver.group(1) if ver else ""}
    return list(hosts.values())


def merge(dotnet, iis, extra=None):
    out = {}
    for r in dotnet:
        out[r["asset_id"]] = dict(r, iis=None, iis_version="")
    for r in iis:
        cur = out.setdefault(r["asset_id"], {"asset_id": r["asset_id"], "asset": r["asset"],
                                             "ip": r["ip"], "last_seen": r["last_seen"], "dotnet": []})
        cur["iis"] = True
        cur["iis_version"] = r.get("iis_version", "")
        cur["asset"] = cur.get("asset") or r["asset"]
        cur["last_seen"] = max(cur.get("last_seen") or "", r.get("last_seen") or "")
    # extra: list of {asset_id, asset, ip, last_seen, iis(bool), dotnet_detected(bool)} from Tenable One
    for r in extra or []:
        aid = r["asset_id"].lower()
        cur = out.setdefault(aid, {"asset_id": aid, "asset": r.get("asset", ""), "ip": r.get("ip", ""),
                                   "last_seen": r.get("last_seen", ""), "dotnet": [], "iis": None, "iis_version": ""})
        if r.get("iis") is True:
            cur["iis"] = True
        elif r.get("iis") is False and cur.get("iis") is None:
            cur["iis"] = False  # IIS finding FIXED = IIS removed
        for k in ("asset", "ip", "last_seen"):
            if not cur.get(k) and r.get(k):
                cur[k] = r[k]
        if r.get("dotnet_detected"):
            cur["dotnet_detected"] = True
    return list(out.values())


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(2)
    mode, files = sys.argv[1], sys.argv[2:]
    if mode in ("dotnet", "iis"):
        texts = [open(f, encoding="utf-8").read() for f in files]
        rows = parse_dotnet(texts) if mode == "dotnet" else parse_iis(texts)
    elif mode == "merge":
        load = lambda p: json.load(open(p, encoding="utf-8"))
        rows = merge(load(files[0]), load(files[1]), load(files[2]) if len(files) > 2 else None)
    else:
        print(__doc__)
        sys.exit(2)
    json.dump(rows, sys.stdout, indent=1)
    print(f"parsed={len(rows)}", file=sys.stderr)


if __name__ == "__main__":
    main()
