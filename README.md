# NemesIIS Exposure (CVE-2026-142748) - Claude Skill for Claude Desktop and Claude Code

A Claude skill for Claude Desktop / claude.ai and Claude Code that works with the Tenable Hexa AI MCP to answer one question for a security team — **are we vulnerable to NemesIIS, how much risk is it, and how do we fix it?** — and to follow the answer run after run until the exposure is gone.

**Version 1.1.0** · see [CHANGELOG](CHANGELOG.md)

## What it does

NemesIIS (CVE-2026-142748) is a code-injection flaw in how the ASP.NET runtime on IIS generates page source. An unauthenticated attacker sends a crafted request path that injects VB.NET code and runs it on the server. A default IIS installation is vulnerable even with no custom application. Tenable rates it CVSS 9.8 / VPR 9.2 with an exploit available. Microsoft shipped the fix on 2026-12-08.

The skill builds an interactive dashboard from Tenable data only:

- **Confirmed or likely, per asset.** An asset is *Confirmed* when any Tenable plugin for the CVE reports an open finding (396343 remote direct check, 396258 .NET December 2026, 395725 Windows Server 2016 cumulative update, 115901 WAS). Before scans pick up those plugins, it is *Likely vulnerable* when the .NET Framework build from plugin 51351 is below the fixed build for its branch. IIS presence (plugin 139615) splits that into *Likely — IIS*, the attack surface NemesIIS needs, and *Likely — no IIS seen*.
- **Pre-patch inference for IIS hosts.** Tenable returns .NET build text for only 10 hosts per plugin. For every other IIS host the skill looks up when Tenable last scanned it: a host last seen before 2026-12-08 was unpatched at that scan, so it is shown as *Likely — IIS (basis: pre-patch scan)* instead of unknown. Each asset shows the basis of its status: CVE plugin, .NET build or pre-patch scan.
- **Not assessed since patch.** Assets whose last scan predates 2026-12-08 are flagged, because no check for this CVE existed then. A missing finding there means "not assessed", not "safe".
- **Risk and priority.** Each asset is ranked by status, ACR, AES, IIS presence and SLA, so the IIS server with ACR 9 / AES 800 comes before a workstation. The posture is CRITICAL, HIGH, GUARDED or CONTROLLED.
- **Fix and mitigation.** Target build per .NET branch (3.5, 4.6.2–4.7.2, 4.8, 4.8.1), Tenable's KB list, restart, the interim mitigation (`Switch.System.IO.UseLegacyPathHandling=false`) and how to validate with a re-scan.
- **Follow-up.** Every report embeds a history ledger. The next run compares asset by asset: new exposure, resolved since, regressed, still exposed, no longer reported.
- **Plugins found by CVE.** The plugin list comes from a CVE search on every run, never a fixed list, so plugins Tenable adds later are picked up automatically.
- **Read-only.** The skill never launches scans, creates tags or changes anything in Tenable.

![Dashboard overview (fictional demo data)](docs/dashboard_overview.png)

![Follow-up view (fictional demo data)](docs/dashboard_followup.png)

Audience: CISO, Security Managers, Vulnerability Management, Infrastructure / Windows teams, MSSP partners and Channel SEs.

## Quick Start (5 minutes)

### 1. Prerequisites

- Claude Desktop (or Claude Code, or another Claude environment with skills support).
- A Tenable MCP server (Tenable Hexa AI MCP) connected and authenticated, with read access to Tenable One findings and assets and to Tenable VM workbenches (plugin outputs, asset details).
- Python 3 in the environment where Claude runs the scripts (standard library only). Playwright is optional, for the visual check.

### 2. Installation

Pick one:

- **Claude Desktop:** download [`nemesiis-tenable-tracker.skill`](nemesiis-tenable-tracker.skill), then upload it in Claude Desktop's Skills settings.
- **Claude Code:** clone this repository into your skills directory. The skill is available in every project:

```
git clone https://github.com/rafansmpj/NemesIIS_Exposure.git ~/.claude/skills/nemesiis-tenable-tracker
```

  For a single project, clone it into `.claude/skills/nemesiis-tenable-tracker` inside that project instead. Invoke it with `/nemesiis-tenable-tracker` or by asking about NemesIIS / CVE-2026-142748.

The repository root is the skill: `SKILL.md`, `references/` (status model, MCP collection, data contracts), `scripts/` (renderer, output parser, version bump), `assets/` (dashboard template, demo data) and `tests/`.

### 3. Configure

- Make sure the Tenable MCP connector is active in the same Claude environment.
- Optional: your remediation SLA in days (the default is 7, for a pre-auth RCE with a public exploit) and the policy it comes from.
- Optional: the language the dashboard opens in. It always carries both English and Portuguese with a toggle.

### 4. Where files go

| | Claude Desktop / claude.ai | Claude Code |
|---|---|---|
| Previous report or history (for a follow-up) | upload `report_<stamp>.html` or `history_<stamp>.json` in the chat | keep the `nemesiis-reports/` folder in the working folder |
| Dashboard, CSVs, history | delivered as downloads (and written to a connected folder when one is linked) | written to `nemesiis-reports/<run>/` |

## Usage

Every run starts with three questions, asked once: first run or follow-up (and the previous report if it is a follow-up), the language the dashboard opens in, and the SLA. After that it runs to the end.

```
"Are we vulnerable to NemesIIS?"
"Build the CVE-2026-142748 exposure dashboard from Tenable"
"Here is last week's NemesIIS report — what changed?"
"Which IIS servers still need the December .NET update?"
"Estamos vulneráveis ao NemesIIS? Faça o acompanhamento."
```

**The follow-up cycle**

1. **Baseline run:** the dashboard shows the current exposure and starts the history.
2. **Patch and re-scan:** install the December 8, 2026 .NET update, restart, and run a credentialed scan so plugins 396258 / 395725 fire, plus the 396343 direct check against IIS.
3. **Follow-up runs:** give the skill the previous `report_<stamp>.html` or `history_<stamp>.json` (or keep `nemesiis-reports/`). It shows what was resolved, what regressed and what is still exposed, with the trend.

## Outputs

Per run, in `nemesiis-reports/<YYYY-MM-DD-HHMM>/`:

- `report_<stamp>.html` — standalone interactive dashboard (dark theme, EN/PT toggle, Export menu: HTML, JSON, CSV, print-to-PDF). It embeds the full history.
- `history_<stamp>.json` — history ledger after this run; keep it for the next run.
- `assets_<stamp>.csv`, `findings_<stamp>.csv`, `plugins_<stamp>.csv`, `changes_<stamp>.csv`.
- `dataset.json` and `raw/` — everything collected from Tenable in that run.

`nemesiis-reports/history.json` and `latest.json` index every run. Earlier runs are never overwritten.

## Data flows

All data is read through the Tenable MCP connected to your Claude environment. The skill makes no other network calls and uses no web sources for environment data, fixed builds or mitigations: those come from Tenable's plugin text. No API keys are stored in the skill or requested in chat.

## Known limitations

- **10-host cap on plugin output.** `workbenches_get_vulnerability_outputs` returns at most 10 hosts per plugin, so on most tenants the .NET build is known only for a sample. IIS hosts get a last-seen lookup (about one Tenable call per IIS host) and those scanned before the patch become *Likely — IIS*. The other .NET assets show **Unknown — verify** until a credentialed scan after 2026-12-08 produces CVE plugin findings, which then take over automatically. The dashboard states how many builds were known.
- **Version-based status is an estimate.** Confirm it with credentialed plugin 396258. For .NET 3.5 the fixed build depends on the Windows release, so builds between .8990 and .9191 show *Unknown — verify*.
- **IIS detection needs credentials.** Plugin 139615 is a local check; uncredentialed hosts may run IIS without it showing.
- **Fixed dates.** Tenable One returns no dates. A fixed date needs the Workbenches export, which fails on some tenants; the tracker then shows "Fixed — no date".
- **Cumulative updates.** Plugin 395725 covers ~580 CVEs; a finding there means the bundled .NET fix is missing too.
- **Asset key.** Runs are matched by Tenable asset ID. An asset that is re-created gets a new ID and shows as new.

## Testing

```
bash tests/run_demo.sh
```

This renders two runs of fictional demo data and checks every status, the posture and the run-to-run comparison.

## Repository layout

```
NemesIIS_Exposure/
├── README.md                       this file
├── LICENSE                         MIT
├── SKILL.md                        skill instructions
├── CHANGELOG.md
├── VERSION
├── listing.yaml
├── references/                     status model, MCP collection, data contracts
├── scripts/                        render.py, parse_outputs.py, bump_version.py
├── assets/                         template.html, demo/ (fictional sample runs)
├── tests/                          run_demo.sh, check_demo.py
├── docs/                           screenshots (demo data)
└── nemesiis-tenable-tracker.skill  packaged skill for Claude Desktop
```

## License

MIT — see [LICENSE](LICENSE).
