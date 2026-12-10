# Tenable MCP collection — verified behaviour

Verified against a live Tenable One / VM tenant on 2026-12-10 with the Tenable Hexa AI MCP. Tool names are matched by suffix; the prefix varies by client (`mcp__remote-devices__tenable__`, `mcp__tenable__`, …).

## Call list (in order)

| Purpose | Call | Notes |
|---|---|---|
| Plugin catalog | `plugins_search_plugins(cve="CVE-2026-142748")` | Pass the CVE as `cve`, never `query`. 50 per page. On 2026-12-10: 115901 (WAS), 395725, 396258, 396343. |
| Plugin facts | `plugins_get_plugin_details(plugin_id)` | VPR, CVSS, exploit flag, solution (fixed builds, KBs, mitigation). |
| CVE findings | `tenable_one_search_findings(filters=[{"property":"finding_detection_id","operator":"contains","value":["<id>"]}])` + same with `state = FIXED` | `contains` over-matches (139615 matched a finding named "CVE-2026-139615") — keep rows whose name matches the plugin. |
| CVE cross-check | `tenable_one_search_findings(filters=[{"property":"finding_cves","operator":"=","value":["CVE-2026-142748"]}])` | Never put CVE IDs in `query_text`. |
| .NET asset list | `tenable_one_search_findings(query_text="Microsoft .NET Framework Detection", limit=200)` | Returns finding ID, asset ID and state only — no hostname, no dates. Page with `offset`. |
| .NET builds | `workbenches_get_vulnerability_outputs(51351)` | **Max 10 hosts.** `age` does not page past them (same 10 hosts with age 3 and default). Text parsed by `scripts/parse_outputs.py dotnet`. |
| IIS asset list | `tenable_one_search_findings(query_text="Microsoft Internet Information Services (IIS) Installed")` | ACTIVE/RESURFACED = present, FIXED = removed. |
| IIS version | `workbenches_get_vulnerability_outputs(139615)` | Max 10 hosts; parsed by `parse_outputs.py iis`. |
| Dates per asset | `workbenches_get_asset_vulnerability_details(asset_id, plugin_id)` | First Seen / Last Seen and port; **no plugin output text**. One call per asset. Used for every IIS host without a .NET build (plugin 51351, fallback 139615). On the test tenant 2 of 18 hosts (OT-style assets) had no VM workbench record for either plugin. |
| Names, ACR, AES | `tenable_one_search_assets(filters=[{"property":"asset_id","operator":"=","value":[...]}], limit=200)` | Name, class, AES, ACR. **No last-seen field.** `N/A` → leave blank. |
| Hostname / IP fallback | `workbenches_get_asset_info(asset_id)` | |
| Fixed dates | `workbenches_export_workbenches` → `check_export_status` → `download_export` | Often fails with 406/500 on some tenants; then leave `fixed_date` blank and say so. |

## What this means for the report
- Until a credentialed scan runs after 2026-12-08, there are no CVE findings; status comes from .NET builds.
- Because outputs stop at 10 hosts, most .NET assets on a real tenant render as **Unknown — verify** on the first run. The notes must say how many builds were known (e.g. "10 of 152").
- Hosts with IIS and an unknown build get a Last Seen lookup (`workbenches_get_asset_vulnerability_details(asset_id, 51351)`, then 139615). On the test tenant this moved 4 of 28 such hosts to *Likely — IIS (pre-patch scan)*; 22 had been scanned after 2026-12-08 and stay *verify*; 2 had no record.
- Once 396258 / 395725 / 396343 return findings, they replace the version estimate automatically on the next run.

## Read-only
The skill never calls `scan_*`, `tagging_*`, `policy_*`, `agent_*`, `dashboard_*`, `routines_*`, `reporting_*` write actions or anything that changes Tenable.
