# VEN Fleet Manager

> **Status: Untested**

Fleet-level VEN management dashboard with enforcement progression tracking, version distribution analysis, compatibility checking, agent health monitoring, and batch enforcement operations. Provides a single pane of glass for managing the transition from idle to full enforcement across your entire workload fleet.

## Install

```bash
plugger install ven-fleet-manager
```

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `SCAN_INTERVAL` | `3600` | Seconds between fleet scans (minimum 300) |
| `OFFLINE_THRESHOLD_HOURS` | `24` | Not used by the plugin at present — offline status is the workload's `online` flag from the PCE |
| `STALE_HEARTBEAT_HOURS` | `48` | Hours since last heartbeat before flagging as stale |
| `TARGET_VEN_VERSION` | _(auto-detect)_ | Target VEN version for upgrade readiness; empty picks the highest version string in the fleet (string comparison, not numeric — set it explicitly if your versions do not sort that way) |
| `PCE_TLS_SKIP_VERIFY` | `true` | Skip TLS certificate verification |

## Features

- **Fleet health score** -- Weighted 0-100 composite score based on online percentage (30%), enforcement coverage (25%), version compliance (20%), heartbeat freshness (15%), and compatibility pass rate (10%)
- **Enforcement pipeline funnel** -- Visual funnel showing workload counts at each stage: Idle (with compatibility sub-states), Visibility Only (with policy readiness), Selective, and Full
- **Batch enforcement progression** -- One-click buttons to progress groups of workloads: idle (compat pass) to visibility, visibility (ready) to selective or full. Idle to visibility has a preview (dry run); the visibility buttons ask for confirmation and then apply. A batch is limited to 50 workloads by default and 200 at most; `dry_run` is available on every `/api/progress` call
- **Individual workload progression** -- Per-workload action buttons in the progression table to advance individual workloads through enforcement stages
- **Compatibility checking** -- Analyzes agent health data to determine which idle workloads pass compatibility checks and are safe to progress
- **VEN version distribution** -- Pie chart and detailed table showing version counts, percentage of fleet, OS breakdown per version, and upgrade readiness against a target version
- **Agent health monitoring** -- Tracks online/offline split, stale heartbeats, agent errors, and agent warnings with per-workload detail
- **Enforcement coverage by label** -- Stacked bar charts showing enforcement mode distribution broken down by application label and environment label
- **Progression table** -- Filterable, searchable, sortable table of all workloads with mode, compatibility status, time in current mode, labels, online status, version, and action buttons
- **Data export** -- Full fleet snapshot export as JSON for offline analysis
- **Print-friendly** -- CSS print styles strip dark theme for clean printout

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/` | Interactive dashboard |
| GET | `/healthz` | Health check |
| GET | `/api/state` | Full state: fleet data, scan status, error info |
| GET | `/api/fleet` | Fleet summary and enforcement distribution |
| GET | `/api/progression` | Progression pipeline data (idle/visibility sub-states) |
| GET | `/api/health` | Agent health: online/offline, stale heartbeats, errors |
| GET | `/api/versions` | Version distribution, target version, upgrade readiness |
| GET | `/api/export/json` | Download full fleet snapshot as JSON file |
| POST | `/api/scan` | Request a fleet scan; it runs at the next scan cycle (up to `SCAN_INTERVAL` seconds later), not immediately. The same applies to **Scan Now** in the dashboard and to the re-scan after a batch progression |
| POST | `/api/progress` | Batch progression operation (see below) |

### Batch Progression API

`plugger status ven-fleet-manager` prints the address; the host port is assigned by Docker and can change when the container is recreated.

```bash
# Dry run -- see what would happen
curl -X POST http://<plugger-host>:<host-port>/api/progress \
  -H "Content-Type: application/json" \
  -d '{"filter": "idle_compat_pass", "to_mode": "visibility_only", "dry_run": true}'

# Execute progression
curl -X POST http://<plugger-host>:<host-port>/api/progress \
  -H "Content-Type: application/json" \
  -d '{"filter": "idle_compat_pass", "to_mode": "visibility_only", "max_batch": 50}'
```

Available filters: `idle_compat_pass`, `idle_compat_fail`, `idle_compat_unknown` (idle workloads with compat pass **or** unknown, i.e. no known failures), `idle_all`, `visibility_ready`, `visibility_all`.

Valid progression paths: idle to visibility/selective/full, visibility to selective/full, selective to full.

## Dashboard Tabs

- **Overview** -- Health score gauge, key stats, enforcement pipeline funnel, enforcement distribution doughnut chart, and quick action buttons for batch progression
- **Enforcement Progression** -- Filterable workload table with per-row action buttons, search, and sorting by time in mode
- **Agent Health** -- Online/offline doughnut, version bar chart, offline workload table, stale heartbeat table, and agent error/warning table
- **Versions** -- Version distribution pie chart, upgrade readiness summary, and version detail table with OS breakdown
- **Coverage** -- Enforcement mode by application and environment stacked bar charts, plus unlabeled workload count
