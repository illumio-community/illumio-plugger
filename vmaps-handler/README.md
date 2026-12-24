# vmaps-handler

[![Plugin](https://img.shields.io/badge/plugger-vmaps--handler-blue)](https://illumio-community.github.io/illumio-plugger/)
[![Version](https://img.shields.io/badge/version-0.3.3-green)]()
[![Mode](https://img.shields.io/badge/mode-daemon-orange)]()

Import vulnerability scan data into Illumio PCE vulnerability maps (vmaps). Supports Nessus, Qualys, and Tenable file imports and live API pulls, plus Rapid7 InsightVM / Nexpose through its Qualys-compatible export.

## What Are Vmaps?

Illumio PCE supports **vulnerability maps** (vmaps) that overlay vulnerability data onto the Illumination map. This lets security teams see not just how workloads communicate, but which workloads have known vulnerabilities on which ports. Vmaps turn the PCE from a segmentation tool into a risk-prioritization platform: you can write policy that factors in vulnerability exposure, not just connectivity.

The PCE vulnerability API is undocumented in the public SDK. This plugin was built by reverse-engineering the API endpoints used by the PCE UI and the `illumio-cli` tool (see the [illumio-cli-reverse-engineer](https://github.com/alexgoller/illumio-cli-reverse-engineer) project for details on the methodology).

## Install

```bash
plugger install vmaps-handler
```

## How It Works

The import pipeline has three stages:

```
Parse / Pull          Match to Workloads       Upload to PCE
+-----------+        +------------------+      +-------------+
| Scanner   | -----> | IP-to-workload   | ---> | POST vulns  |
| data      |        | mapping          |      | PUT report  |
+-----------+        +------------------+      +-------------+
```

1. **Parse**: Read vulnerability data from a scan file or pull from a scanner API. Each scanner produces a list of vulnerability definitions and a list of detections (IP + vulnerability + port).
2. **Upload definitions**: POST the vulnerability definitions to the PCE in batches of 1,000.
3. **Match and report**: Fetch all workloads from the PCE and build an IP-to-workload mapping. Match each detection to a workload (managed or unmanaged) by IPv4 interface address or public IP. Detections that cannot be matched are dropped (the workload is not in the PCE). Then PUT a vulnerability report with the matched detections. The report appears in the PCE UI under vulnerability maps.

## Supported Scanners

### File-Based Import

Upload a scan export file through the dashboard or mount it into the container.

| Scanner Type | Format | Set `SCANNER_TYPE` to |
|---|---|---|
| Nessus Pro | `.nessus` XML | `nessus-file` |
| Qualys | XML export | `qualys-file` |
| Rapid7 InsightVM / Nexpose | "QualysGuard Compatible XML Export" report (see [below](#rapid7-insightvm--nexpose-file)) | `qualys-file` |
| Tenable.sc | CSV export | `tenable-sc-csv` |
| Tenable.io | CSV export | `tenable-io-csv` |

### API-Based Import

Connect directly to a scanner API for automated recurring imports.

| Scanner Type | API | Set `SCANNER_TYPE` to |
|---|---|---|
| Qualys | Qualys API | `qualys-api` |
| Tenable.sc | Tenable.sc REST API | `tenable-sc-api` |
| Tenable.io | Tenable.io / cloud.tenable.com | `tenable-io-api` |

## Configuration

| Variable | Required | Default | Description |
|---|---|---|---|
| `SCANNER_TYPE` | No | _(empty)_ | Scanner type (see tables above). If empty, waits for manual trigger or file upload. |
| `IMPORT_FILE` | No | _(empty)_ | Path to scan file inside the container. If empty with file scanner, checks `/data/imports/`. |
| `REPORT_NAME` | No | `plugger-vmaps` | Name for the vulnerability report in the PCE. |
| `AUTHORITATIVE` | No | `true` | If `true`, the report is authoritative and replaces previous data for the same IPs. |
| `POLL_INTERVAL` | No | `3600` | Seconds between automatic import runs. |
| `SCANNER_HOST` | No | _(empty)_ | Hostname/URL for API-based scanners. |
| `SCANNER_USER` | No | _(empty)_ | Username for Qualys API or Tenable.sc API. |
| `SCANNER_PASSWORD` | No | _(empty)_ | Password for Qualys API or Tenable.sc API. |
| `SCANNER_ACCESS_KEY` | No | _(empty)_ | Access key for Tenable.io or Tenable.sc API. |
| `SCANNER_SECRET_KEY` | No | _(empty)_ | Secret key for Tenable.io or Tenable.sc API. |
| `PCE_TLS_SKIP_VERIFY` | No | `true` | Skip TLS certificate verification for the PCE. |
| `DEBUG` | No | `false` | Start with debug mode on (it can also be toggled in the dashboard). |

PCE connection variables (`PCE_HOST`, `PCE_PORT`, `PCE_ORG_ID`, `PCE_API_KEY`, `PCE_API_SECRET`) are injected automatically by Plugger.

## Usage Examples

### Nessus File Import

Export a `.nessus` file from Nessus Pro, then either upload through the dashboard or configure for automatic import:

```bash
# Option 1: Upload via dashboard UI
plugger install vmaps-handler
plugger run
# Open the plugin from the Plugger dashboard (Open UI), select "Nessus XML", pick file, click "Upload & Import"

# Option 2: Mount file and run automatically
plugger config vmaps-handler SCANNER_TYPE=nessus-file
plugger config vmaps-handler IMPORT_FILE=/data/imports/scan.nessus
plugger run
```

If plugger is already running, add `--restart` to the last `plugger config` call instead of `plugger run`; `--restart` restarts a running plugin so the change applies at once. The same goes for the examples below.

### Rapid7 InsightVM / Nexpose (File)

There is no native Rapid7 parser yet. The supported path is the same one Illumio's
own `ilo upload_vulnerability_report` CLI documents: export from InsightVM in
Qualys-compatible XML and load it as Qualys.

1. In the InsightVM console open **Reports → Create a report → Export**, pick the
   **QualysGuard™ Compatible XML Export** template, scope it to the sites, asset
   groups or scan you want, and generate it. Over the API this is
   `POST /api/3/reports` with `"format": "qualys-xml"`, then `/generate` and
   download the latest output.
2. Upload the file through the dashboard with **Qualys XML** selected, or drop
   it into `/data/imports/` and set the scanner type:

```bash
plugger config vmaps-handler SCANNER_TYPE=qualys-file
plugger config vmaps-handler IMPORT_FILE=/data/imports/insightvm-export.xml
plugger run
```

Notes:

- The import is labelled **qualys** in the PCE (report type `qualys`;
  vulnerability references are `qualys-<id>` for the scan-report layout and
  `qid_<QID>` for the asset-data-report layout) because the file is parsed by
  the Qualys importer.
- In the asset-data-report layout the definitions use the `id` attribute of
  `VULN_DETAILS` as written in the file, while detections reference
  `qid_<QID>`. If that attribute holds the bare QID, set
  `ILO_QUALYS_QID_PREFIX=1` so the definitions get the `qid_` prefix too and
  the two match.
- The Qualys parser expects Qualys severities **1–5**. Rapid7 rates 1–10; if an
  export carries a severity outside 1–5 (or none at all), parsing stops at the
  first such entry: detections before it are still imported, the rest are
  lost (**zero detections** if it is the first entry). The import result then
  carries a `warning` ("Parsing stopped early: Unknown severity level found
  ..."), the same line appears in the dashboard's Import Log, and the
  container log shows "XML parsing encountered errors (recovered): Unknown
  severity level found". If you hit that, please attach a sanitized export to an issue so the
  parser can be taught Rapid7's scale.
- Rapid7's native **XML Export 2.0** and the **Basic Vulnerability Check Results
  CSV** are not supported yet; XML Export 2.0 is the planned native format.

### Qualys API (Automated)

```bash
plugger config vmaps-handler SCANNER_TYPE=qualys-api
plugger config vmaps-handler SCANNER_HOST=qualysapi.qualys.com
plugger config vmaps-handler SCANNER_USER=<user>
plugger config vmaps-handler SCANNER_PASSWORD=<password>
plugger config vmaps-handler POLL_INTERVAL=86400   # daily
plugger run
```

### Tenable.io API (Automated)

```bash
plugger config vmaps-handler SCANNER_TYPE=tenable-io-api
plugger config vmaps-handler SCANNER_ACCESS_KEY=<access-key>
plugger config vmaps-handler SCANNER_SECRET_KEY=<secret-key>
plugger config vmaps-handler POLL_INTERVAL=43200   # every 12h
plugger run
```

### Tenable.sc CSV (File)

```bash
plugger config vmaps-handler SCANNER_TYPE=tenable-sc-csv
# Place CSV exports in the /data/imports/ volume mount
# The plugin picks up the most recent file automatically
plugger run
```

## Dashboard

<!-- TODO: Add screenshot -->

The dashboard provides:

- **Stats bar**: Vulns defined, total detections, matched, dropped, IPs scanned.
- **Last Import**: Scanner type, status, timestamp, duration, and any errors.
- **Upload panel**: Select scanner type, pick a file, and click "Upload & Import" for one-click file imports.
- **Import Log**: The log lines of the last import, including parser warnings. A scan file the parser cannot use fails that import with an error; the plugin keeps running.
- **Import History**: Rolling list of the last 20 imports with status, match rate, and timing.

## API Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/state` | Current plugin state (last import, history, stats). |
| `POST` | `/api/import` | Trigger an import. Body: `{"scanner_type": "...", "import_file": "..."}`. |
| `POST` | `/api/upload?filename=X` | Upload a scan file. Raw binary body. Returns `{"status", "path", "size", "detected_scanner_type"}`. |
| `POST` | `/api/debug` | Toggle debug mode (verbose logs and debug details in the import result). |
| `GET` | `/api/vulns/summary` | Report + definition counts currently in the PCE. |
| `POST` | `/api/vulns/delete` | Delete vulnerability data. Body: `{"scope": "...", "confirm": true}`. |
| `GET` | `/healthz` | Health check. |

## Deleting / resetting vulnerability data

Sometimes you need to clear vulnerability data from the PCE — a bad import, a
decommissioned scanner, or a clean-slate reset. The dashboard has a **Delete
vulnerability data** panel (and the `POST /api/vulns/delete` endpoint), which
requires `confirm: true` and takes a `scope`:

| Scope | Deletes |
|---|---|
| `report` (default) | Only this plugin's report (`REPORT_NAME`, default `plugger-vmaps`) — clears its detections from workloads. |
| `all_reports` | Every vulnerability report in the org. |
| `definitions` | Every vulnerability definition (the catalog). |
| `everything` | All reports **and** all definitions. |

```bash
curl -X POST .../api/vulns/delete -H 'Content-Type: application/json' \
     -d '{"scope": "report", "confirm": true}'
```

Deleting a **report** removes it and its detections; deleting **definitions**
removes catalog entries. This uses the PCE's `DELETE
/orgs/{id}/vulnerability_reports/{ref_id}` and `DELETE
/orgs/{id}/vulnerabilities/{ref_id}`. Destructive and not reversible — the
dashboard confirms before deleting.

> Note: normal imports are **authoritative** by default, so a re-import already
> clears vulnerabilities not present in the new scan for its scanned IPs. Use
> delete for a full reset or to remove reports/definitions entirely.

## Pipeline Internals

The parser modules live in `illumio_vuln_import/`:

| Module | Handles |
|---|---|
| `nessus.py` | Nessus Pro XML (`.nessus` files) |
| `qualys.py` | Qualys XML exports and Qualys API |
| `tenable.py` | Tenable.sc CSV, Tenable.io CSV, Tenable.sc API, Tenable.io API |
| `base.py` | Base class for report processors |
| `pce_client.py` | PCE vulnerability API helpers |

Each processor produces two outputs:
- `vulnerabilities`: dict of `{vuln_id: {score, name, cve_ids}}` — the vulnerability definitions.
- `detected_vulnerabilities`: list of `{ip_address, port, proto, vulnerability: {href}, workload: {href}, state}` — where each vulnerability was found (`port`, `proto` and `state` only when known).

## Reverse-Engineering Backstory

The Illumio PCE vulnerability API is not covered by the public Python SDK (`illumio`). The endpoints (`POST /api/v2/orgs/:id/vulnerabilities`, `PUT /api/v2/orgs/:id/vulnerability_reports/:ref`) were reverse-engineered by intercepting the traffic between the `illumio-cli` tool and the PCE. The methodology and findings are documented in the [illumio-cli-reverse-engineer](https://github.com/alexgoller/illumio-cli-reverse-engineer) repository.

This plugin uses raw `requests` calls rather than the `illumio` SDK for vulnerability operations, wrapped in the `VulnPCEClient` class.

## Reports

When an import succeeds with matched detections — scheduled, from the dashboard or through `POST /api/import` — the plugin publishes a report to the Plugger output bus:

```
Vulnerability import: 142 findings uploaded
Scanner: nessus-file
- Vulnerabilities defined: 87
- Detections matched: 142/310
- IPs scanned: 45
- Duration: 12.3s
```

## Resources

- Memory limit: 512 MB
- CPU limit: 0.5 cores
