#!/usr/bin/env python3
"""NemesIIS (CVE-2026-142748) Tenable tracker renderer.

Turns a dataset.json collected from the Tenable MCP into a standalone HTML
dashboard (EN/PT toggle), CSVs, a rolling history ledger and latest.json.

  python3 render.py <run-folder>/dataset.json <run-folder> [--sla-days N] [--lang en|pt]
                    [--history <reports>/history.json] [--import <history*.json|report*.html|folder> ...]
  python3 render.py --find-latest <folder-or-file> ...

Standard library only.
"""
import argparse
import csv
import datetime as dt
import glob
import html
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL_DIR = os.path.dirname(HERE)
VERSION = open(os.path.join(SKILL_DIR, "VERSION")).read().strip()
CVE = "CVE-2026-142748"
PATCH_DATE_DEFAULT = "2026-12-08"
DEFAULT_SLA = 7
OPEN_STATES = {"NEW", "ACTIVE", "RESURFACED", "OPEN", "REOPENED"}

# Fixed builds per .NET Framework branch, taken from Tenable plugins 115901 / 396343
# (solution text). Step 3 of SKILL.md re-reads them each run; override with dataset["fixed_builds"].
FIXED_BUILDS = {
    "3.5": "2.0.50727.8990",
    "4.6.2-4.7.2": "4.7.4152",
    "4.8": "4.8.4813",
    "4.8.1": "4.8.9366",
}
EXPOSED = ("confirmed", "likely_iis", "likely")
ORDER = ["confirmed", "likely_iis", "likely", "verify", "remediated", "patched"]
TIER_WEIGHT = {"confirmed": 100, "likely_iis": 80, "likely": 40, "verify": 30, "remediated": 0, "patched": 0}


def vtuple(s):
    nums = re.findall(r"\d+", s or "")
    return tuple(int(n) for n in nums)


def branch_of(version, full):
    v = vtuple(version) or vtuple(full)
    if not v:
        return None
    if v[0] in (2, 3):
        return "3.5"
    if v[0] == 4:
        minor = v[1] if len(v) > 1 else 0
        patch = v[2] if len(v) > 2 and len(vtuple(version)) > 2 else 0
        if minor == 8:
            # "4.8.1" in Version, or full build >= 9000 on the 4.8 line
            if version.strip().startswith("4.8.1") or (len(vtuple(full)) > 2 and vtuple(full)[2] >= 9000):
                return "4.8.1"
            return "4.8"
        if minor == 7 or (minor == 6 and (patch >= 2 or (len(vtuple(full)) > 2 and vtuple(full)[2] >= 1500))):
            return "4.6.2-4.7.2"
        return "unsupported"
    if v[0] == 1:
        return "unsupported"
    return None


def judge_install(inst, fixed):
    full = inst.get("full_version") or ""
    ver = inst.get("version") or ""
    br = branch_of(ver, full)
    if br is None:
        return {"branch": "", "verdict": "unknown", "target": ""}
    if br == "unsupported":
        return {"branch": "unsupported", "verdict": "unsupported", "target": "4.8.1 (supported)"}
    target = fixed[br]
    have = vtuple(full) if len(vtuple(full)) >= 3 else None
    if have is None:
        return {"branch": br, "verdict": "unknown", "target": target}
    verdict = "vulnerable" if have < vtuple(target) else "patched"
    if br == "3.5" and verdict == "patched" and have < (2, 0, 50727, 9192):
        verdict = "verify35"  # fixed build depends on the Windows release
    return {"branch": br, "verdict": verdict, "target": target}


def d(s):
    try:
        return dt.date.fromisoformat((s or "")[:10])
    except ValueError:
        return None


def classify(ds, sla_days, today):
    patch_date = d(ds.get("patch_published")) or d(PATCH_DATE_DEFAULT)
    fixed = dict(FIXED_BUILDS, **(ds.get("fixed_builds") or {}))
    plugins = {int(p["plugin_id"]): p for p in ds.get("plugins", []) if str(p.get("plugin_id", "")).isdigit()}
    scores = {k.lower(): v for k, v in (ds.get("scores") or {}).items()}
    assets = {}

    def base(aid, row):
        a = assets.setdefault(aid, {"asset_id": aid, "asset": "", "ip": "", "fqdn": "", "last_seen": "",
                                    "iis": None, "iis_version": "", "dotnet": [], "findings": [], "os": ""})
        for k in ("asset", "ip", "fqdn", "os"):
            if not a.get(k) and row.get(k):
                a[k] = row[k]
        if row.get("last_seen") and (row["last_seen"][:10] > (a["last_seen"] or "")):
            a["last_seen"] = row["last_seen"][:10]
        return a

    for inv in ds.get("inventory", []):
        aid = inv["asset_id"].lower()
        a = base(aid, inv)
        if inv.get("iis") is True:
            a["iis"] = True
            a["iis_version"] = inv.get("iis_version") or a["iis_version"]
        elif inv.get("iis") is False and a["iis"] is None:
            a["iis"] = False
        for inst in inv.get("dotnet") or []:
            j = judge_install(inst, fixed)
            row = dict(inst, **j)
            if row not in a["dotnet"]:
                a["dotnet"].append(row)
        if inv.get("dotnet_detected"):
            a["dotnet_detected"] = True

    findings = []
    for f in ds.get("findings", []):
        aid = (f.get("asset_id") or f.get("asset") or "").lower()
        if not aid:
            continue
        a = base(aid, f)
        pid = int(f["plugin_id"]) if str(f.get("plugin_id", "")).isdigit() else None
        p = plugins.get(pid, {})
        state = (f.get("state") or "").upper()
        is_open = state in OPEN_STATES
        start = max([x for x in (d(f.get("first_seen")), patch_date) if x]) if (d(f.get("first_seen")) or patch_date) else None
        due = start + dt.timedelta(days=sla_days) if start else None
        fx = d(f.get("fixed_date"))
        if is_open:
            outcome = "open_past" if due and today > due else "open_within"
        else:
            outcome = "fixed_nodate" if not fx or not due else ("fixed_met" if fx <= due else "fixed_missed")
        days_open = ((fx or today) - d(f["first_seen"])).days if d(f.get("first_seen")) else None
        row = {"asset_id": aid, "asset": a["asset"] or f.get("asset", ""), "ip": f.get("ip", "") or a["ip"],
               "plugin_id": pid, "plugin_name": f.get("plugin_name") or p.get("name", ""),
               "product": p.get("product", f.get("source", "")), "state": state, "open": is_open,
               "first_seen": (f.get("first_seen") or "")[:10], "fixed_date": (f.get("fixed_date") or "")[:10],
               "last_seen": (f.get("last_seen") or "")[:10], "due": due.isoformat() if due else "",
               "outcome": outcome, "days_open": days_open, "vpr": f.get("vpr") or p.get("vpr"),
               "port": f.get("port", "")}
        a["findings"].append(row)
        findings.append(row)

    out = []
    for aid, a in assets.items():
        sc = scores.get(aid, {})
        a["acr"] = sc.get("acr")
        a["aes"] = sc.get("aes")
        a["exposure"] = sc.get("exposure") or sc.get("internet_exposed") or ""
        opens = [f for f in a["findings"] if f["open"]]
        fixeds = [f for f in a["findings"] if not f["open"]]
        verdicts = {i["verdict"] for i in a["dotnet"]}
        ls = d(a["last_seen"])
        has_dotnet = bool(a["dotnet"]) or bool(a.get("dotnet_detected"))
        build_unknown = (not a["dotnet"]) or verdicts <= {"unknown", "verify35"}
        basis = ""
        if opens:
            status, basis = "confirmed", "plugin"
        elif fixeds:
            status, basis = "remediated", "plugin"
        elif "vulnerable" in verdicts:
            status, basis = ("likely_iis" if a["iis"] else "likely"), "version"
        elif has_dotnet and build_unknown and ls and ls < patch_date:
            # .NET seen, build unknown, last scanned before the fix existed: it was unpatched at scan time
            status, basis = ("likely_iis" if a["iis"] else "likely"), "prepatch"
        elif verdicts & {"unknown", "unsupported", "verify35"} or (not a["dotnet"]):
            status = "verify"
        else:
            status, basis = "patched", "version"
        a["status"] = status
        a["basis"] = basis
        # stale only when Tenable gave a last-seen date older than the patch; no date = unknown, not stale
        a["stale"] = bool(status not in ("confirmed", "remediated") and ls and ls < patch_date)
        targets = sorted({i["target"] for i in a["dotnet"] if i.get("target")})
        a["target"] = ", ".join(targets) or ("Dec 8, 2026 update (branch unknown)" if basis == "prepatch" else "")
        a["dotnet_versions"] = ", ".join(sorted({(i.get("full_version") or i.get("version") or "") for i in a["dotnet"]} - {""}))
        if status in ("likely_iis", "likely"):
            due = patch_date + dt.timedelta(days=sla_days)
            a["due"] = due.isoformat()
            a["past_sla"] = today > due
        elif opens:
            dues = [d(f["due"]) for f in opens if f["due"]]
            a["due"] = min(dues).isoformat() if dues else ""
            a["past_sla"] = any(f["outcome"] == "open_past" for f in opens)
        else:
            a["due"], a["past_sla"] = "", False
        a["max_vpr"] = max([f["vpr"] for f in a["findings"] if isinstance(f["vpr"], (int, float))] or
                           ([max([p.get("vpr") or 0 for p in plugins.values()] or [0])] if status in EXPOSED else [0])) or None
        acr = a["acr"] if isinstance(a["acr"], (int, float)) else 0
        aes = a["aes"] if isinstance(a["aes"], (int, float)) else 0
        damp = 0.1 if status in ("remediated", "patched") else 1.0  # nothing left to do: keep them at the bottom
        a["priority"] = round(TIER_WEIGHT[status] + damp * (acr * 5 + aes / 50 + (15 if a["iis"] else 0))
                              + (10 if a["past_sla"] else 0) + (5 if a["stale"] else 0), 1)
        out.append(a)
    out.sort(key=lambda x: (-x["priority"], x["asset"]))
    return out, findings, plugins, patch_date


def kpis(assets, findings, sla_days):
    c = {k: sum(1 for a in assets if a["status"] == k) for k in ORDER}
    fixed = [f for f in findings if not f["open"]]
    opens = [f for f in findings if f["open"]]
    ttr = [(d(f["fixed_date"]) - d(f["first_seen"])).days for f in fixed if d(f["fixed_date"]) and d(f["first_seen"])]
    k = {
        "assets_in_scope": len(assets),
        "iis_hosts": sum(1 for a in assets if a["iis"]),
        "exposed": sum(c[s] for s in EXPOSED),
        "confirmed": c["confirmed"], "likely_iis": c["likely_iis"], "likely": c["likely"],
        "verify": c["verify"], "remediated": c["remediated"], "patched": c["patched"],
        "not_assessed": sum(1 for a in assets if a["stale"]),
        "prepatch_inferred": sum(1 for a in assets if a.get("basis") == "prepatch"),
        "open_findings": len(opens), "fixed_findings": len(fixed),
        "past_sla": sum(1 for a in assets if a["past_sla"]),
        "remediation_rate": round(100 * len(fixed) / (len(fixed) + len(opens)), 1) if (fixed or opens) else None,
        "mttr_days": round(sum(ttr) / len(ttr), 1) if ttr else None,
        "high_value_exposed": sum(1 for a in assets if a["status"] in EXPOSED and
                                  ((isinstance(a["acr"], (int, float)) and a["acr"] >= 8) or
                                   (isinstance(a["aes"], (int, float)) and a["aes"] >= 650))),
        "sla_days": sla_days,
    }
    return k


def posture(k):
    if k["confirmed"] and (k["past_sla"] or k["high_value_exposed"]) or k["likely_iis"] and k["high_value_exposed"]:
        return "CRITICAL"
    if k["confirmed"] or k["likely_iis"]:
        return "HIGH"
    if k["likely"] or k["verify"] or k["not_assessed"]:
        return "GUARDED"
    return "CONTROLLED"


# ---------------- history ----------------
EMBED_RE = re.compile(r'<script id="nemesiis-history" type="application/json">(.*?)</script>', re.S)


def load_history_file(path):
    try:
        if path.endswith(".html"):
            m = EMBED_RE.search(open(path, encoding="utf-8").read())
            return json.loads(html.unescape(m.group(1))) if m else []
        data = json.load(open(path, encoding="utf-8"))
        return data.get("runs", data) if isinstance(data, dict) else data
    except Exception as e:  # noqa
        print(f"warn=could not read {path}: {e}", file=sys.stderr)
        return []


def candidates(paths):
    files = []
    for p in paths:
        if os.path.isdir(p):
            for pat in ("history*.json", "report*.html"):
                files += glob.glob(os.path.join(p, "**", pat), recursive=True)
        elif os.path.exists(p):
            files.append(p)
    ranked = []
    for f in set(files):
        runs = [r for r in load_history_file(f) if isinstance(r, dict) and r.get("run_id")]
        if runs:
            newest = max(r.get("executed_at", "") for r in runs)
            ranked.append({"file": f, "runs": len(runs), "newest": newest})
    ranked.sort(key=lambda x: (x["newest"], x["runs"], os.path.basename(x["file"])), reverse=True)
    return ranked


def merge_runs(*lists):
    by = {}
    for lst in lists:
        for r in lst or []:
            if isinstance(r, dict) and r.get("run_id"):
                by[r["run_id"]] = r
    return sorted(by.values(), key=lambda r: r.get("executed_at", ""))


def compare(cur_assets, prev):
    if not prev:
        return None
    pa = prev.get("assets") or {}
    ca = {a["asset_id"]: a for a in cur_assets}
    sc = {"new": [], "resolved": [], "regressed": [], "still": [], "gone": [], "changed": []}
    for aid, a in ca.items():
        before = (pa.get(aid) or {}).get("s")
        now = a["status"]
        rec = {"asset_id": aid, "asset": a["asset"], "before": before or "", "now": now}
        if now in EXPOSED:
            if before in EXPOSED:
                sc["still"].append(rec)
            elif before in ("patched", "remediated"):
                sc["regressed"].append(rec)
            else:
                sc["new"].append(rec)
        elif before in EXPOSED and now in ("patched", "remediated"):
            sc["resolved"].append(rec)
        if before and before != now:
            sc["changed"].append(rec)
    for aid, b in pa.items():
        if aid not in ca and b.get("s") in EXPOSED:
            sc["gone"].append({"asset_id": aid, "asset": b.get("n", ""), "before": b.get("s"), "now": ""})
    return {"baseline": prev["run_id"], "baseline_at": prev.get("executed_at", ""),
            "baseline_version": prev.get("skill_version", ""), "baseline_sla": prev.get("sla_days"),
            "scenarios": sc, "baseline_kpis": prev.get("kpis") or {}}


# ---------------- output ----------------
def write_csv(path, rows, cols):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        for r in rows:
            w.writerow(["; ".join(map(str, r.get(c))) if isinstance(r.get(c), list) else ("" if r.get(c) is None else r.get(c)) for c in cols])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset", nargs="?")
    ap.add_argument("outdir", nargs="?")
    ap.add_argument("--sla-days", type=int, default=None)
    ap.add_argument("--sla-ref", default="")
    ap.add_argument("--lang", default="en", choices=["en", "pt"])
    ap.add_argument("--history", default=None)
    ap.add_argument("--import", dest="imports", nargs="*", default=[])
    ap.add_argument("--find-latest", nargs="*", default=None)
    ap.add_argument("--banner", default="", help="demo/test label only")
    ap.add_argument("--today", default=None, help="demo/test only")
    ap.add_argument("--executed-at", default=None, help="demo/test only")
    a = ap.parse_args()

    if a.find_latest is not None:
        c = candidates(a.find_latest)
        print(json.dumps({"latest": c[0] if c else None, "candidates": c}, indent=1))
        return

    ds = json.load(open(a.dataset, encoding="utf-8"))
    sla = a.sla_days or DEFAULT_SLA
    now = dt.datetime.fromisoformat(a.executed_at) if a.executed_at else dt.datetime.now(dt.timezone.utc)
    today = d(a.today) if a.today else now.date()
    stamp = now.strftime("%Y-%m-%d_%H%M%SZ")
    a.outdir = os.path.abspath(a.outdir)
    run_id = os.path.basename(a.outdir)
    reports_root = os.path.dirname(a.outdir)
    demo = bool(a.banner)
    hist_path = a.history or os.path.join(reports_root, "history.demo.json" if demo else "history.json")

    assets, findings, plugins, patch_date = classify(ds, sla, today)
    k = kpis(assets, findings, sla)
    pos = posture(k)

    imported = []
    for p in a.imports:
        if os.path.isdir(p):
            c = candidates([p])
            if c:
                imported += load_history_file(c[0]["file"])
                print(f"import={c[0]['file']}")
        else:
            imported += load_history_file(p)
    existing = load_history_file(hist_path) if os.path.exists(hist_path) else []
    runs = [r for r in merge_runs(existing, imported) if r["run_id"] != run_id]
    prev = runs[-1] if runs else None
    cmp_ = compare(assets, prev)

    entry = {"run_id": run_id, "executed_at": now.isoformat(), "stamp": stamp, "skill_version": VERSION,
             "sla_days": sla, "posture": pos, "kpis": k, "demo": demo,
             "assets": {x["asset_id"]: {"s": x["status"], "n": x["asset"]} for x in assets}}
    runs.append(entry)
    for r in runs[:-60]:
        r.pop("assets", None)  # keep detail for the latest 60 runs

    os.makedirs(a.outdir, exist_ok=True)
    tag = ".demo" if demo else ""
    names = {"html": f"report_{stamp}.html", "history": f"history{tag}_{stamp}.json",
             "run": f"run_{stamp}.json", "assets_csv": f"assets_{stamp}.csv",
             "findings_csv": f"findings_{stamp}.csv", "plugins_csv": f"plugins_{stamp}.csv",
             "changes_csv": f"changes_{stamp}.csv"}

    payload = {
        "cve": CVE, "name": "NemesIIS", "version": VERSION, "run_id": run_id, "executed_at": now.isoformat(),
        "stamp": stamp, "today": today.isoformat(), "patch_published": patch_date.isoformat(),
        "vuln_published": ds.get("vuln_published", "2026-12-07"), "sla_days": sla, "sla_ref": a.sla_ref,
        "sla_custom": a.sla_days is not None, "lang": a.lang, "banner": a.banner, "posture": pos, "kpis": k,
        "assets": assets, "findings": findings,
        "plugins": [dict(p, open=sum(1 for f in findings if f["plugin_id"] == pid and f["open"]),
                         fixed=sum(1 for f in findings if f["plugin_id"] == pid and not f["open"]),
                         assets=len({f["asset_id"] for f in findings if f["plugin_id"] == pid}))
                    for pid, p in sorted(plugins.items())],
        "fixed_builds": dict(FIXED_BUILDS, **(ds.get("fixed_builds") or {})),
        "mitigation": ds.get("mitigation", ""), "kbs": ds.get("kbs", []),
        "notes": ds.get("notes", []), "compare": cmp_, "history": runs,
        "first_run": prev is None, "imported": bool(imported),
        "files": names,
    }
    tpl = open(os.path.join(SKILL_DIR, "assets", "template.html"), encoding="utf-8").read()
    data_json = json.dumps(payload, default=str).replace("</", "<\\/")
    hist_json = html.escape(json.dumps(runs, default=str), quote=False)
    page = tpl.replace("__DATA__", data_json).replace("__HISTORY__", hist_json)
    open(os.path.join(a.outdir, names["html"]), "w", encoding="utf-8").write(page)

    json.dump(runs, open(os.path.join(a.outdir, names["history"]), "w"), indent=1, default=str)
    json.dump(runs, open(hist_path, "w"), indent=1, default=str)
    json.dump(entry, open(os.path.join(a.outdir, names["run"]), "w"), indent=1, default=str)
    write_csv(os.path.join(a.outdir, names["assets_csv"]), assets,
              ["asset", "asset_id", "ip", "status", "basis", "iis", "iis_version", "dotnet_versions", "target", "acr", "aes",
               "max_vpr", "last_seen", "stale", "due", "past_sla", "priority"])
    write_csv(os.path.join(a.outdir, names["findings_csv"]), findings,
              ["asset", "asset_id", "ip", "plugin_id", "plugin_name", "product", "state", "first_seen",
               "fixed_date", "due", "outcome", "days_open", "vpr", "last_seen"])
    write_csv(os.path.join(a.outdir, names["plugins_csv"]), payload["plugins"],
              ["plugin_id", "name", "product", "family", "scan_type", "vpr", "cvss3", "open", "fixed", "assets"])
    ch = []
    if cmp_:
        for s, rows in cmp_["scenarios"].items():
            ch += [dict(r, scenario=s) for r in rows]
    write_csv(os.path.join(a.outdir, names["changes_csv"]), ch, ["scenario", "asset", "asset_id", "before", "now"])

    latest_path = os.path.join(reports_root, f"latest{tag}.json")
    latest = json.load(open(latest_path)) if os.path.exists(latest_path) else {"runs": []}
    rel = {k2: os.path.join(run_id, v) for k2, v in names.items()}
    latest["runs"] = [r for r in latest.get("runs", []) if r.get("run_id") != run_id]
    latest["runs"].insert(0, dict(rel, run_id=run_id, stamp=stamp))
    latest["runs"].sort(key=lambda r: r.get("stamp", ""), reverse=True)
    latest["latest"] = latest["runs"][0]
    json.dump(latest, open(latest_path, "w"), indent=1)

    print(f"assets={len(assets)} findings={len(findings)} plugins={len(plugins)}")
    print(f"posture={pos} " + " ".join(f"{s}={k[s]}" for s in ORDER) + f" not_assessed={k['not_assessed']} prepatch_inferred={k['prepatch_inferred']} past_sla={k['past_sla']}")
    sc = ["acr" if any(x["acr"] is not None for x in assets) else "", "aes" if any(x["aes"] is not None for x in assets) else "",
          "vpr" if any(p.get("vpr") for p in plugins.values()) else ""]
    print("scores=" + (",".join(s for s in sc if s) or "none"))
    if cmp_:
        print("delta_vs=" + cmp_["baseline"] + " " + " ".join(f"{s}={len(v)}" for s, v in cmp_["scenarios"].items()))
        if cmp_["baseline_version"] and cmp_["baseline_version"] != VERSION:
            print(f"version_change={cmp_['baseline_version']}->{VERSION}")
    else:
        print("delta_vs=none (first run in history)")
    print("files=" + " ".join(os.path.join(a.outdir, v) for v in names.values()))
    print(f"latest={latest_path}")


if __name__ == "__main__":
    main()
