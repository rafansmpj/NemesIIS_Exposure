#!/usr/bin/env python3
"""Assertions for tests/run_demo.sh. Usage: check_demo.py <out-dir>"""
import json, pathlib, sys

out = pathlib.Path(sys.argv[1])
r1, r2 = (out / "run1.txt").read_text(), (out / "run2.txt").read_text()
ledger = json.loads((out / "r" / "history.demo.json").read_text())
fails = []

def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        fails.append(msg)

check("posture=CRITICAL confirmed=1 likely_iis=3 likely=2 verify=2 remediated=0 patched=1" in r1,
      "run 1: one asset per expected status (confirmed / likely-IIS / likely / verify / patched)")
check("not_assessed=2" in r1, "run 1: assets last seen before 2026-12-08 are flagged not assessed")
check("prepatch_inferred=1" in r1, "run 1: IIS host with unknown build scanned pre-patch is inferred likely")
check("delta_vs=none" in r1, "run 1: baseline has no comparison")
check("confirmed=2" in r2 and "remediated=1" in r2 and "patched=3" in r2 and "prepatch_inferred=0" in r2, "run 2: statuses move as the demo data changes")
check("delta_vs=2026-12-10-0900 new=0 resolved=3 regressed=0 still=2 gone=1" in r2, "run 2: comparison scenarios vs run 1")
check(len(ledger) == 2 and ledger[-1]["skill_version"], "ledger holds both runs with the skill version")
a1 = {a: v["s"] for a, v in ledger[0]["assets"].items()}
check(a1["00000000-0000-4000-8000-000000000004"] == "likely", ".NET 4.6.01586 < 4.7.4152 is vulnerable")
check(a1["00000000-0000-4000-8000-000000000005"] == "likely_iis", ".NET 3.5 build 4016 on IIS is likely-IIS")
check(a1["00000000-0000-4000-8000-000000000006"] == "patched", ".NET 4.8.09366 meets the 4.8.1 fixed build")
check(a1["00000000-0000-4000-8000-000000000007"] == "verify", "unsupported .NET 4.5.2 goes to verify")
check(a1["00000000-0000-4000-8000-000000000008"] == "verify", "IIS host, unknown build, scanned after the patch stays verify")
check(a1["00000000-0000-4000-8000-000000000009"] == "likely_iis", "IIS host, unknown build, scanned before the patch is likely-IIS")
html = next((out / "r" / "2026-12-17-0900").glob("report_*.html")).read_text()
check('id="nemesiis-history"' in html and "__DATA__" not in html, "report embeds data and history")
sys.exit(1 if fails else 0)
