# NemesIIS Exposure — Changelog & Release Tracker

All notable changes to the `nemesiis-tenable-tracker` skill. Format: [Keep a Changelog](https://keepachangelog.com),
versioning: [SemVer](https://semver.org).

- **MAJOR** — earlier history ledgers can no longer be compared (status keys, asset key or ledger fields change)
- **MINOR** — new views, statuses, data sources or collection logic; old histories still load
- **PATCH** — wording, layout/CSS fixes, bug fixes, description tuning

The version is tracked in `VERSION`, `SKILL.md` frontmatter `metadata.version` and `listing.yaml` `version`, and stamped on every report and history entry; the report warns when two compared runs came from different versions.

Use `python3 scripts/bump_version.py <major|minor|patch> "summary"` to bump all three files and open a new entry.

## Release history

| Version | Date | Status | Summary |
|---------|------|--------|---------|
| 1.1.0 | 2026-12-10 | Released | Pre-patch inference: last-seen lookup for IIS hosts with unknown .NET build |
| 1.0.0 | 2026-12-10 | Released | Initial release: NemesIIS exposure, risk and remediation follow-up from the Tenable MCP |

---

## [Unreleased]

### Added
### Changed
### Fixed

---

## [1.1.0] — 2026-12-10

### Added
- Last-seen lookup for every IIS host without a .NET build (`workbenches_get_asset_vulnerability_details`, plugin 51351 then 139615).
- Pre-patch inference: .NET present, build unknown, last seen before 2026-12-08 → *Likely — IIS / Likely*, basis `prepatch`.
- `basis` per asset (CVE plugin / .NET build / pre-patch scan) in the table, drawer and `assets_<stamp>.csv`; KPI *Likely from pre-patch scan*.
- Demo host `demo-iis-09` and three new test assertions.
### Changed
- Verdict sentence states how many likely assets rest on a pre-patch scan.
- Trend chart padding so run labels are not clipped.


## [1.0.0] — 2026-12-10

### Added
- Status per asset: Confirmed (open CVE plugin finding), Likely — IIS and Likely — no IIS seen (.NET build from plugin 51351 below the fixed build, IIS from plugin 139615), Unknown — verify, Remediated, Patched; plus a "not assessed since patch" flag for assets last seen before 2026-12-08.
- Posture (CRITICAL / HIGH / GUARDED / CONTROLLED), KPI strip with drill-down panels, risk panel, top-10 priority (status, ACR, AES, IIS, SLA), fix and mitigation section with fixed builds per branch and Tenable's KB list, assets table with drawer, plugin coverage and findings tables.
- History ledger embedded in every report; run-over-run comparison (new, resolved, regressed, still exposed, no longer reported) and trend chart.
- EN/PT toggle, Export menu (HTML, JSON history, CSV, print-to-PDF), CSV outputs.
- `scripts/parse_outputs.py` for plugin 51351 / 139615 output text; `tests/run_demo.sh` regression test on fictional demo data.
- Collection steps written against verified MCP behaviour: 10-host cap on plugin outputs, per-asset details for dates, no last-seen in asset search.
