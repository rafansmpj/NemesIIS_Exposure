# Status model — how a verdict is reached

Everything here is implemented in `scripts/render.py` (`classify`, `kpis`, `posture`). Change both together.

## Inputs per asset
- **CVE findings**: Tenable One findings from any plugin that `plugins_search_plugins(cve="CVE-2026-142748")` returns. Open = `NEW`, `ACTIVE`, `RESURFACED`, `OPEN`, `REOPENED`; closed = `FIXED`.
- **.NET installs**: `Version` and `Full Version` from plugin 51351 (Microsoft .NET Framework Detection) output.
- **IIS**: plugin 139615 (Microsoft Internet Information Services (IIS) Installed). Open finding = `iis: true`, FIXED = `iis: false`, absent = unknown.
- **ACR / AES**: Tenable One asset search.
- **Last seen**: from plugin outputs / per-asset details. A missing date is *unknown*, never treated as stale.

## Status (first match wins; each asset counted once)

| Status | Rule | Colour |
|---|---|---|
| `confirmed` | at least one open CVE finding | Red #FF4B4B |
| `remediated` | CVE findings exist and all are FIXED | Green #71FFC6 |
| `likely_iis` | a .NET install's build is below the fixed build for its branch **and** IIS is present | Orange #FF8837 |
| `likely` | same, IIS not detected | Yellow #E7FF00 |
| `likely_iis` / `likely` (basis `prepatch`) | .NET present (`dotnet` or `dotnet_detected`), no build to compare (none parsed, or only `unknown` / `verify35` verdicts), and last seen **before** the patch release | as above |
| `verify` | no parsed build, unsupported branch, or a 3.5 build whose fix depends on the Windows release | Purple #BB8FF2 |
| `patched` | every parsed build is at or above the fixed build | Blue #4EA5FF |

Every asset also carries `basis`: `plugin` (confirmed/remediated), `version` (build compared) or `prepatch` (inferred from a scan older than the fix). The dashboard shows it under the status and explains it in the drawer; `assets_<stamp>.csv` has a `basis` column; the KPI *Likely from pre-patch scan* counts `prepatch`.

Why `prepatch` is safe to call likely: the fix did not exist before 2026-12-08, so any .NET install Tenable observed before then was unpatched at that moment. It can have been patched since, which is why the action says to rescan with credentials. Unsupported branches (4.0–4.6.1) are not inferred this way: they are only reached if a build was parsed, and then they stay `verify`.

`confirmed` and `remediated` are checked before version logic: a plugin verdict always beats a version estimate.

**Not assessed since patch** (`stale`) is a separate flag: status is not confirmed/remediated and Tenable's last-seen date is before the patch release (2026-12-08). Such an asset was scanned before any check for this CVE existed.

## Fixed builds (Tenable plugins 115901 / 396343 solution text)

| Branch | Detected as | Fixed build |
|---|---|---|
| 3.5 | Version 2.x / 3.x (`2.0.50727.x`) | 2.0.50727.8990 (lowest); .9077 or .9192 depending on the Windows release → builds 8990–9191 = `verify` |
| 4.6.2–4.7.2 | 4.7.x, or 4.6.x with patch ≥ 2 | 4.7.4152 |
| 4.8 | 4.8 with Full Version build < 9000 | 4.8.4813 |
| 4.8.1 | Version starting `4.8.1`, or 4.8 build ≥ 9000 | 4.8.9366 (4.8.10011 on Windows 11 26H2) |
| unsupported | 4.0–4.6.1, 1.x | target "4.8.1 (supported)", status `verify` |

Comparison is numeric on the Full Version tuple, e.g. `4.8.04161` → (4, 8, 4161) < (4, 8, 4813) → vulnerable. Override per run with `dataset.fixed_builds` when Tenable's text changes.

## SLA
- Clock start = later of the finding's first seen and the patch release date.
- `likely*` assets: due = patch release + SLA days (they have no finding yet).
- Outcomes: `open_within`, `open_past`, `fixed_met`, `fixed_missed`, `fixed_nodate`.
- Default SLA 7 days (pre-auth RCE with public exploit); the requester can set another.

## Priority (ranking only — never changes status)
`weight(status) + damp × (ACR×5 + AES/50 + 15 if IIS) + 10 if past SLA + 5 if stale`
Weights: confirmed 100, likely_iis 80, likely 40, verify 30, remediated/patched 0. `damp` = 0.1 for remediated/patched so finished assets sink to the bottom.

## Posture
- **CRITICAL** — confirmed and (past SLA or high-value exposed), or likely_iis on a high-value asset. High value = ACR ≥ 8 or AES ≥ 650.
- **HIGH** — any confirmed or likely_iis.
- **GUARDED** — only likely, verify or not-assessed assets remain.
- **CONTROLLED** — nothing exposed, nothing unknown, everything assessed.
