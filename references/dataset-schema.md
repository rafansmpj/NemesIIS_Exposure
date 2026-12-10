# Data contracts

## `dataset.json` (input to `render.py`, one per run folder)

```json
{
  "cve": "CVE-2026-142748",
  "patch_published": "2026-12-08",
  "vuln_published": "2026-12-07",
  "plugins": [{"plugin_id": 396343, "name": "…", "product": "VM|WAS|Cloud", "family": "…",
               "scan_type": "remote|local|check_based", "vpr": 9.2, "cvss3": 9.8, "exploit_available": true}],
  "findings": [{"asset_id": "<uuid>", "asset": "host", "ip": "…", "plugin_id": 396258,
                "state": "ACTIVE|NEW|RESURFACED|FIXED", "first_seen": "YYYY-MM-DD",
                "fixed_date": "", "last_seen": "YYYY-MM-DD", "vpr": null}],
  "inventory": [{"asset_id": "<uuid>", "asset": "host", "ip": "…", "last_seen": "YYYY-MM-DD",
                 "iis": true, "iis_version": "10.0.17763.1", "dotnet_detected": true,
                 "dotnet": [{"version": "4.8", "full_version": "4.8.04161", "path": "…"}]}],
  "scores": {"<uuid>": {"acr": 7, "aes": 836}},
  "fixed_builds": {"4.8": "4.8.4813"},
  "mitigation": "<Tenable mitigation sentence>",
  "kbs": ["KB5134786", "…"],
  "notes": ["shown in bold under Method, limitations and sources"]
}
```

- `asset_id` is the comparison key across runs: always the Tenable asset UUID, lower-case.
- `inventory` is the output of `parse_outputs.py merge dotnet.json iis.json t1_assets.json`.
- `fixed_builds` overrides only the branches it names.
- Unknown values stay empty or `null`; never estimated.

## History ledger (`history.json`, `history_<stamp>.json`, embedded in every `report_<stamp>.html`)

A JSON list of runs, oldest first:

```json
{"run_id": "2026-12-10-0330", "executed_at": "ISO-8601", "stamp": "2026-12-10_032737Z",
 "skill_version": "1.0.0", "sla_days": 7, "posture": "CRITICAL", "demo": false,
 "kpis": {"assets_in_scope": 152, "exposed": 10, "confirmed": 0, "…": "…"},
 "assets": {"<uuid>": {"s": "likely_iis", "n": "svr-exchange"}}}
```

`assets` is kept for the latest 60 runs; older runs keep KPIs only. The HTML embeds the ledger in `<script id="nemesiis-history" type="application/json">`, so a report file alone is enough to continue the history.

## Output files (per run folder)

| File | Content |
|---|---|
| `report_<stamp>.html` | dashboard, EN/PT toggle, Export menu (HTML, JSON, CSV, print-to-PDF) |
| `history_<stamp>.json` | ledger snapshot after this run (keep it for the next run) |
| `run_<stamp>.json` | this run's ledger entry |
| `assets_<stamp>.csv` | one row per asset: status, IIS, .NET build, target, ACR, AES, VPR, due, priority |
| `findings_<stamp>.csv` | one row per CVE finding with SLA outcome |
| `plugins_<stamp>.csv` | plugin catalog with open/fixed counts |
| `changes_<stamp>.csv` | comparison scenarios vs the previous run |

`latest.json` in the reports root lists every run, newest first. Demo runs (`--banner`) use `history.demo.json` / `latest.demo.json`.
