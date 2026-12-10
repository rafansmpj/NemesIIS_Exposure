---
name: nemesiis-tenable-tracker
metadata:
  version: "1.1.0"
description: "NemesIIS (CVE-2026-142748) exposure, risk and remediation follow-up dashboard built only from the Tenable MCP. Answers 'are we vulnerable?' per asset — confirmed by the CVE plugins (396343 direct check, 396258 .NET Dec 2026, 395725 Win2016 cumulative, 115901 WAS), or likely vulnerable from the .NET Framework build (plugin 51351) vs the fixed builds, weighted by IIS presence (139615), ACR, AES and VPR — then shows the risk, the fix (target build, KBs, restart) and the interim mitigation (UseLegacyPathHandling=false). Standalone HTML dashboard (dark, EN/PT toggle) plus CSVs and a history ledger so each run is compared with the last. ALWAYS use when the user mentions NemesIIS, CVE-2026-142748, the ASP.NET/IIS code-injection RCE, the December 2026 .NET Framework RCE, or asks if they are exposed, for a follow-up, re-run, status or remediation progress on it, or uploads a previous NemesIIS report or history file. PT: estamos vulneraveis ao NemesIIS, acompanhamento CVE-2026-142748. Read-only."
---

# NemesIIS (CVE-2026-142748) Tenable Tracker

Version: see `VERSION` (changes in `CHANGELOG.md`).

Builds a follow-up dashboard that tells a security team, from live Tenable data only, **whether the environment is vulnerable to CVE-2026-142748, how much risk that is, and what to do about it** — and, from the second run on, what changed since the last run.

**About the flaw** (from Tenable plugins 396343 / 115901, re-read every run): NemesIIS is a code-injection flaw in how the ASP.NET runtime generates page source. An unauthenticated attacker sends a crafted request path that injects VB.NET code and executes it on the server; a default IIS installation is vulnerable even with no custom application. CVSS 9.8, VPR 9.2, exploit available. Disclosed 2026-12-07; Microsoft's fix shipped 2026-12-08 (the SLA clock start).

**Data rule.** Every asset, version, date and finding in the report must come from a Tenable MCP call made during this run, because teams patch and escalate from it. Do not use WebSearch/WebFetch or memory for environment data or for the fixed builds — the user asked for a Tenable-only view; Tenable's plugin text is the source for fixed builds, KBs and mitigation. The skill is **read-only**: never launch scans, create tags or change anything in Tenable.

## Why the dashboard is built this way

The CVE plugins were published on 2026-12-08/09. Any asset scanned before that cannot have a CVE finding yet, so "no findings" usually means "not assessed", not "safe". To answer the question on day one, the skill combines two signals:

1. **Confirmed** — an open finding from any plugin Tenable maps to the CVE.
2. **Likely (by version)** — the .NET Framework build reported by plugin 51351 (Microsoft .NET Framework Detection) is below the fixed build for its branch. IIS presence (plugin 139615) splits this into *likely — IIS* (the exact attack surface NemesIIS needs) and *likely — no IIS seen* (vulnerable code, lower reachability).
3. **Likely (pre-patch scan)** — .NET is present but its build was not returned (plugin output is capped at 10 hosts), and Tenable last saw the asset before the fix existed (2026-12-08). It was unpatched at that scan, so it counts as likely vulnerable. Each asset shows its *basis* (CVE plugin, .NET build or pre-patch scan) in the table and drawer.

Each asset lands in exactly one status, first match wins: **Confirmed → Likely–IIS → Likely → Unknown–verify → Remediated → Patched**. Separately, every asset last seen before 2026-12-08 is flagged **not assessed since patch**, because a version check older than the fix can't prove anything.

Priority (used for ranking): status weight + ACR×5 + AES/50 + 15 if IIS + 10 if past SLA + 5 if stale, so a patch owner works the IIS server with ACR 9 / AES 800 before a workstation.

## Bundled files

| File | Purpose |
|---|---|
| `scripts/render.py` | `dataset.json` → `report_<stamp>.html` (EN/PT toggle), `assets/findings/plugins/changes_<stamp>.csv`, `history_<stamp>.json`, `run_<stamp>.json`; updates `history.json` and `latest.json`; `--find-latest` locates the newest comparable history. Holds `FIXED_BUILDS` (status logic). Standard library only. |
| `scripts/parse_outputs.py` | Parses saved text of `workbenches_get_vulnerability_outputs` for plugin 51351 (.NET installs) and 139615 (IIS) into JSON, and merges them into the inventory. |
| `assets/template.html` | Dashboard template (Rafael's design system: #44494B, accent #E7FF00, Blue/Green/Purple/Orange/Red). |
| `references/status-model.md` | How each asset's status, priority and posture are decided; fixed builds per .NET branch. Read before changing `render.py` or explaining a verdict. |
| `references/mcp-collection.md` | Verified Tenable MCP behaviour (caps, filters, what each call returns) and the full call list. Read before step 4 on a new tenant. |
| `references/dataset-schema.md` | `dataset.json`, history ledger and output-file contracts. |
| `scripts/bump_version.py` | Bumps `VERSION`, this frontmatter, `listing.yaml` and opens a `CHANGELOG.md` entry. |
| `tests/run_demo.sh`, `tests/check_demo.py` | Renders the two demo runs and asserts statuses, posture and run comparison. Run after any change. |
| `assets/demo/sample_run1.json`, `sample_run2.json` | Fictional datasets for testing the renderer — always render them with `--banner`; never use them on a real run. |

`<skill-dir>` below means this skill's folder.

## Output layout

```
nemesiis-reports/
├── history.json            rolling ledger (input to the next run)
├── latest.json             newest run's files + index of every run
└── <YYYY-MM-DD-HHMM>/      one folder per run (folder name = run ID)
    ├── dataset.json        everything collected in steps 3–4
    ├── raw/                saved MCP text outputs (51351, 139615, CVE plugin outputs)
    ├── report_<stamp>.html embeds the full history up to this run
    ├── history_<stamp>.json, run_<stamp>.json
    └── assets_/findings_/plugins_/changes_<stamp>.csv
```
`<stamp>` = execution time UTC `YYYY-MM-DD_HHMMSSZ`. Nothing from an earlier run is overwritten. Demo runs use `history.demo.json` / `latest.demo.json`.

## Steps

Set up a task list with these steps.

0. **Intake — one AskUserQuestion call, before any Tenable call.** Skip what the request already answers and say in one line what you took from it.
   1. **First run?** *Yes, first run* / *No, I have a previous report*. If *No*, ask for `report_<stamp>.html` or `history_<stamp>.json` (either embeds the full ledger). First look in the workspace and any connected folder for `nemesiis-reports/`; if found, say which file and use it. If the user can't provide it, warn in one sentence that this run becomes a new baseline and can't show progress, and get an OK.
   2. **Default language** — *Portuguese-BR* / *English* (the user's language first, marked Recommended). The page always carries both with an EN/PT toggle; this picks which one opens.
   3. **SLA** — *Standard — 7 days (Recommended)* / *Other (number of days)*. Never invent it; if unattended and unstated, do the read-only collection and stop before rendering to ask. If it differs from the previous run's `sla_days`, say past-SLA counts won't be like-for-like.
   *Done when the three are settled.*

1. **Preflight.** Find the Tenable MCP tools by suffix (prefix may be `mcp__remote-devices__tenable__`, `mcp__tenable__`, …): `plugins_search_plugins`, `plugins_get_plugin_details`, `tenable_one_search_findings`, `tenable_one_search_assets`, `workbenches_get_vulnerability_outputs`, `workbenches_get_asset_info`. Load deferred ones with one ToolSearch call. If none exist: tell the user the Tenable Hexa AI MCP must be connected (and, in the desktop app, the computer running it linked to this chat), then stop.

2. **Restore history.** Look in this order: `./nemesiis-reports/` in the workspace; a connected folder's `nemesiis-reports/` (stage `history.json`, `latest.json` and the newest run folder); attached `report_*.html` / `history_*.json`. With several candidates run `python3 <skill-dir>/scripts/render.py --find-latest <paths...>` and use `latest.file`. Tell the user in one line which file the comparison continues from.

3. **Catalog and facts (Tenable plugins).**
   - `plugins_search_plugins(cve="CVE-2026-142748")`, every page until short. Today it returns 115901 (WAS), 395725, 396258, 396343 — but Tenable adds plugins for weeks (e.g. other Windows cumulative KBs), so always take whatever it returns; never hard-code the list. Sensor `tenable_was` → product `WAS`, `nessus*` → `VM`, else `Cloud`.
   - `plugins_get_plugin_details` for each: keep `name, family, scan_type, vpr, cvss3, exploit_available, synopsis, solution, see_also`, patch/vuln published dates.
   - From the **solution text** of 115901/396343 take the fixed builds per branch and the interim mitigation; from 396258 take the KB list. Compare with `FIXED_BUILDS` in `render.py` (3.5 → 2.0.50727.8990/.9077/.9192 by Windows release; 4.6.2–4.7.2 → 4.7.4152; 4.8 → 4.8.4813; 4.8.1 → 4.8.9366, 4.8.10011 on Win11 26H2). If Tenable's text now differs, put the new values in `dataset.fixed_builds` and tell the user — every version verdict depends on them.
   - Tell the user how many plugins the CVE returned before pulling findings.

4. **Collect environment data.** Read each tool's schema first; back off on HTTP 429; save every raw MCP text output to `raw/` with Write and process in Python rather than in the conversation.
   - **CVE findings (Tenable One):** for each catalog plugin, `tenable_one_search_findings(filters=[{"property":"finding_detection_id","operator":"contains","value":["<id>"]}])`, and again adding `{"property":"state","operator":"=","value":["FIXED"]}`. `contains` also matches longer IDs and odd names (e.g. 139615 matches a finding named "CVE-2026-139615"), so **keep only findings whose name matches the plugin name**. Page with `offset` while `total` exceeds what you have. Then cross-check with `[{"property":"finding_cves","operator":"=","value":["CVE-2026-142748"]}]` (all states and FIXED) and keep anything new. Record a count per plugin, zeros included.
   - **First/last seen for open CVE findings:** `workbenches_get_asset_vulnerability_details(asset_id, plugin_id)` returns First Seen / Last Seen for one asset + plugin — call it per open finding (script the loop when there are many). Tenable One returns no dates; a fixed date comes only from a Workbenches export — try `workbenches_export_workbenches` once and, if it fails (406/500 is common), leave `fixed_date` blank and say so. Never estimate dates.
   - **.NET inventory (plugin 51351):** `tenable_one_search_findings(query_text="Microsoft .NET Framework Detection", limit=200)` (page with `offset`) gives every asset with .NET and its state. Versions come only from `workbenches_get_vulnerability_outputs(51351)`, which returns **at most 10 hosts** — and the `age` parameter does not page past them (tested: same 10 hosts). Save that output to `raw/dotnet.txt` and run `python3 <skill-dir>/scripts/parse_outputs.py dotnet raw/dotnet.txt > raw/dotnet.json`. Every other .NET asset goes in as `dotnet_detected: true` and renders as *Unknown — verify*; say in `notes` how many assets have a known build, so nobody reads "verify" as safe.
   - **Last seen for IIS hosts without a build (required):** after the IIS step below, list every IIS host (`iis: true`) that has no parsed .NET build. Hosts in the 139615 output already carry a last-seen date; for each of the rest call `workbenches_get_asset_vulnerability_details(asset_id, 51351)` and take its Last Seen (`YYYY-MM-DD`). If that returns "No vulnerability information", try plugin 139615 for the same asset; if both fail, leave the date blank (the asset stays *Unknown — verify*) and name it in `notes`. Add the dates as `last_seen` on those assets' `t1_assets.json` rows before the merge. Script or batch the calls — about one per IIS host. Tenable One asset search has no last-seen field, so this is the only route.
     *Why:* the fix shipped 2026-12-08. A host with .NET whose last scan is older than that was unpatched when Tenable saw it, so `render.py` classifies it **Likely — IIS, basis: pre-patch scan** instead of *Unknown — verify*. Hosts scanned on or after 2026-12-08 stay *verify* (they may have been patched).
   - **IIS (plugin 139615):** same pattern — `tenable_one_search_findings(query_text="Microsoft Internet Information Services (IIS) Installed")` (ACTIVE/RESURFACED = IIS present → `iis: true`; FIXED = IIS removed → `iis: false`), plus `workbenches_get_vulnerability_outputs(139615)` for IIS versions of up to 10 hosts → `parse_outputs.py iis raw/iis.txt > raw/iis.json`.
   - Write the Tenable One rows as `raw/t1_assets.json`: `[{asset_id, asset, ip, last_seen, iis: true|false|null, dotnet_detected: true}]`, then `parse_outputs.py merge raw/dotnet.json raw/iis.json raw/t1_assets.json > raw/inventory.json`.
   - **Hostnames/IPs** missing from Tenable One rows: `workbenches_get_asset_info(asset_id)`.
   - **ACR / AES:** `tenable_one_search_assets(filters='[{"property":"asset_id","operator":"=","value":[...]}]', limit=200)` in batches of distinct asset IDs (confirm property names with `tenable_one_list_inventory_properties` on a 400). `N/A` → leave blank, never estimate.
   *Done when every catalog plugin has an open and a fixed count (zeros included), and every asset seen by 51351, 139615 or a CVE plugin is in the inventory or findings.*

5. **Write `dataset.json`** in the run folder (`./nemesiis-reports/<YYYY-MM-DD-HHMM>/`):
   ```json
   {"cve":"CVE-2026-142748","patch_published":"2026-12-08","vuln_published":"2026-12-07",
    "plugins":[{"plugin_id":396343,"name":"…","product":"VM","family":"…","scan_type":"remote","vpr":9.2,"cvss3":9.8,"exploit_available":true}],
    "findings":[{"asset_id":"…","asset":"host","ip":"…","plugin_id":396258,"state":"ACTIVE","first_seen":"YYYY-MM-DD","fixed_date":"","last_seen":"YYYY-MM-DD"}],
    "inventory": <raw/inventory.json>,
    "scores":{"<asset_id>":{"acr":9,"aes":812}},
    "fixed_builds":{}, "mitigation":"<Tenable mitigation sentence>", "kbs":["KB5134786","…"],
    "notes":["anything the reader must know: export failed, unmatched findings, …"]}
   ```
   Key assets by Tenable asset ID (lower-case) on every run — the comparison matches on it.

6. **Render.**
   ```bash
   python3 <skill-dir>/scripts/render.py ./nemesiis-reports/<run>/dataset.json ./nemesiis-reports/<run> \
     --lang <pt|en> [--sla-days N] [--sla-ref "<policy>"] [--import <history_*.json|report_*.html|folder>]
   ```
   Omit `--sla-days` for the 7-day standard. `--banner/--today/--executed-at` are for demos and tests only.
   *Done when it prints `posture=`, `scores=`, `delta_vs=` and `files=` lines and the counts match what you collected.*

7. **Check.** Screenshot the HTML with Playwright (full page), confirm no console errors, click a status tile (panel lists as many rows as the tile says), click an asset row (drawer shows .NET installs, verdict, target build, findings), toggle EN/PT. On a follow-up run click a scenario card. Fix and re-render if anything is off.

8. **Deliver.** SendUserFile the `report_<stamp>.html` (display: render), then `history_<stamp>.json` and the CSVs. If a folder on the user's computer is connected, also write the run folder, `history.json` and `latest.json` into its `nemesiis-reports/` (never delete earlier runs) so the next run finds them.

9. **Summarize** briefly: posture and the one-line answer to "are we vulnerable?"; counts per status (and how many likely assets rest on a pre-patch scan); IIS hosts exposed and high-value exposed; assets not assessed since the patch (a coverage gap, not safety); the top 5 assets by priority with ACR/AES and next action; changes since the last run (or "baseline"); the fix (target builds/KBs + restart) and the interim mitigation; data gaps (dates, missing versions, missing scores); how to keep the history for next time.

## How the comparison works
Per asset (by asset ID) against the latest earlier run: **New exposure** (exposed now, not before), **Resolved since** (exposed → patched/remediated), **Regressed** (patched/remediated → exposed), **Still exposed**, **No longer reported** (exposed before, absent now — not proof of a fix), and **Any status change**. Exposed = confirmed, likely-IIS or likely. The ledger keeps asset detail for the latest 60 runs.

## Known limitations
- `workbenches_get_vulnerability_outputs` returns at most 10 hosts per plugin, so on larger tenants most .NET assets without IIS show *Unknown — verify*; IIS hosts get a last-seen lookup, which moves those scanned before 2026-12-08 to *Likely — IIS (pre-patch scan)*. The rest stay *verify* until a credentialed scan after 2026-12-08 produces CVE plugin findings (396258/395725), which then take over as the status source.
- Version-based status is an estimate: plugin 51351's "Full Version" may not reflect every servicing update — confirm with credentialed plugin 396258 once scans run after 2026-12-08.
- For .NET 3.5 the fixed build depends on the Windows release (8990/9077/9192); builds between 8990 and 9191 are shown as *Unknown — verify*.
- .NET 4.0–4.6.1 and 1.x are out of support and shown as *Unknown — verify* with target "4.8.1 (supported)".
- IIS detection (139615) needs credentials; uncredentialed hosts may run IIS without it showing.
- 395725 is a Windows cumulative update covering ~580 CVEs; a finding there means the bundled .NET fix is missing, not only this CVE.

## Maintaining
Every change: run `bash tests/run_demo.sh`, then `python3 scripts/bump_version.py <major|minor|patch> "summary"` (updates `VERSION`, this frontmatter, `listing.yaml` and `CHANGELOG.md`). The report warns when compared runs used different versions. MAJOR = earlier histories can no longer be compared.
