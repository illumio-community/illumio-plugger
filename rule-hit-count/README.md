# Rule Hit Count

> **Status: Preview** — built against PCE 25.2, needs validation on more environments. Read-only with respect to policy: it creates (and by default deletes) PCE *reports*, never rules or settings.

Which rules actually do work? The PCE counts rule hits on the VENs, but only
shows them through the **Rule Hit Count Report** — a file you generate by hand
and that forgets everything older than 90 days. This plugin drives that report
over the API every day and turns it into a live view:

- **Never hit / idle / active** per rule, joined onto the active policy so rules
  the report does not mention still show up as unused
- **Per-day history** in SQLite under `/data`, so trends keep going past the
  PCE's 90-day window
- **Rule sets by hits**, allow / deny / enforcement-boundary breakdown,
  who-talks-to-whom summary per rule, link into the PCE console
- **Digest to plugger outputs** (Slack, Teams, email, webhook, Splunk):
  "N rules never hit in 90 days", with the worst rule sets, every `REPORT_INTERVAL_DAYS`
- **CSV export** of the current table

## Install

```
plugger install rule-hit-count
```

## Enable rule hit counting on the PCE (once)

Rule hit counting is **off by default** and, per Illumio's docs, enabled over
the REST API only. Needs **PCE 23.5.10+** (SaaS 24.2+) and **VEN 23.2.30+**.
The dashboard shows a banner with these exact steps while it is off.

```bash
PCE=https://pce.example.com:8443/api/v2/orgs/1

# 1. VENs count hits — [[]] = all workloads; use label scopes to narrow it down
curl -u "$PCE_API_KEY:$PCE_API_SECRET" -X PUT "$PCE/sec_policy/draft/firewall_settings" \
  -H 'Content-Type: application/json' -d '{"rule_hit_count_enabled_scopes":[[]]}'

# 2. provision the firewall settings
curl -u "$PCE_API_KEY:$PCE_API_SECRET" -X POST "$PCE/sec_policy" -H 'Content-Type: application/json' \
  -d '{"update_description":"Enable rule hit count","change_subset":{"firewall_settings":[{"href":"/orgs/1/sec_policy/draft/firewall_settings"}]}}'

# 3. enable the report on the PCE
curl -u "$PCE_API_KEY:$PCE_API_SECRET" -X PUT "$PCE/report_templates/rule_hit_count_report" \
  -H 'Content-Type: application/json' -d '{"enabled":true}'
```

Narrow scope example: `{"rule_hit_count_enabled_scopes":[[{"label":{"href":"/orgs/1/labels/7"}},{"label":{"href":"/orgs/1/labels/12"}}]]}`.
Disable again with `{"rule_hit_count_enabled_scopes":[]}` and provision.

## How a collection run works

1. `GET report_templates/rule_hit_count_report` and `GET sec_policy/active/firewall_settings` — is counting on? If not, record it and stop.
2. For every UTC day since the last collected one (at most `BACKFILL_DAYS` per run): `POST /reports` with that day's `start_date`/`end_date`, poll until `done`, download the CSV, store per-rule hits for that day.
3. One more report for the rolling `LOOKBACK_DAYS` window → hit totals and "days since last hit" per rule.
4. `GET sec_policy/active/rule_sets` (+ enforcement boundaries, label groups, IP lists, services) → the rule catalogue with rule numbers and a readable `consumers → providers : services` summary; join the report onto it.
5. Publish the digest if one is due.

Each report is deleted from the PCE after download (`DELETE_PCE_REPORTS=false` keeps them in the PCE's Reports list).

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `POLL_INTERVAL` | `86400` | Seconds between runs. The PCE aggregates per day, so daily is the useful minimum |
| `LOOKBACK_DAYS` | `90` | Rolling window for totals / unused view (max 90 — PCE retention) |
| `UNUSED_DAYS` | `30` | No hit for this many days ⇒ **idle**. Never hit at all ⇒ **never hit** |
| `BACKFILL_DAYS` | `7` | Missing history days fetched per run, one PCE report each (0–60; `0` = no per-day history) |
| `REPORT_TIMEOUT` | `900` | Seconds to wait for the PCE to generate one report (minimum 30) |
| `REPORT_INTERVAL_DAYS` | `7` | Digest cadence to plugger outputs (`0` = never) |
| `DELETE_PCE_REPORTS` | `true` | Remove generated reports from the PCE after download |
| `PCE_TLS_SKIP_VERIFY` | `true` | Skip TLS verification |

## API

| Endpoint | Purpose |
|---|---|
| `GET /api/status` | Enablement status, last runs, history coverage, effective config |
| `GET /api/rules` | Every rule with hits, last hit, class, summary, console URL + totals |
| `GET /api/trend?days=90[&rule=HREF]` | Hits per day, overall or for one rule |
| `GET /api/export.csv` | Current table as CSV |
| `POST /api/refresh` | Start a collection now |

## Caveats (from Illumio's documentation)

- Only **active** rules are counted; disabled rules and Essential rules are not.
- Overlapping rules each count the same flow; a VEN reports at most 100 rule IDs per flow entry.
- Counts cover server and endpoint VENs, not cloud flows. Limits: 75k rules, 25k VENs.
- Rule hit counts are retained by the PCE for 90 days; last-hit timestamps for the life of the PCE. This plugin's own per-day history is only as old as its first run.
- The API key needs permission to generate reports (any role that can use the Reports page).
