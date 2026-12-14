# Dashboard: access badges, metrics actions, collapsible config

Findings
- The access badge (d235bdb) was only ever added to the PORTAL; the plugger dashboard
  templates never rendered it. Also plugins.json manifests carry no `access` at all —
  `bin/plugger` (and the running daemon) date from Nov 4, before the field existed, so
  installs never persisted it. Fix needs: dashboard rendering + a registry fallback for
  installs that predate the field (and a fresh daemon binary).
- Metrics page rebuilds every card each 5s (charts flicker, clicks can be swallowed) and
  gives stopped plugins the same sparkline card as running ones.

## Access badge
- [x] registry.Plugin: add `Access` (json access) so the cached registry can answer it
- [x] registry.Manager.LoadCached(): cached registries only, no network
- [x] dashboard: resolveAccess(plugins) -> map name->readonly|readwrite
      (manifest value > cached registry > readonly default)
- [x] badge on plugin cards (index), detail header, config section summaries
- [x] test: manifest wins, registry fallback, default

## Metrics page
- [x] running plugins first with sparklines; "Not running" group below, compact, no charts
- [x] Start / Stop / Restart buttons per card (POST existing endpoints), refresh on completion
- [x] update in place when the plugin set/states are unchanged (no chart destroy/rebuild),
      hold refresh while an action is in flight
- [x] metrics API: expose `enabled`/`mode` if needed for cron (cron plugins "stopped" = idle)

## Config page
- [x] each plugin section becomes <details>, collapsed by default; summary shows name,
      state, access, field count + modified count
- [x] Expand all / Collapse all; remember open sections in localStorage
- [x] inputs inside closed <details> still submit (verify)

## Verify
- [x] go test ./internal/... ; go vet
- [x] make build, restart daemon on the new binary, curl pages: badge present, config
      details markup, metrics JSON, action POST from metrics
- [x] portal changelog (Unreleased/next), commit, push

## Review (done 2026-11-13)
- Verified live on :8800 after rebuild+restart: 6 read-only / 2 read-write badges on /,
  /config and detail pages (flowpilot + ven-fleet-manager resolved via registry fallback
  because their stored manifests predate the field); 8 <details> config sections;
  /api/metrics carries mode; metrics page JS + config JS pass node --check.
- Contrast: every light-mode badge pair >= 4.5:1; dark grey badges 2.6 -> 8.5 and
  5.2 -> 10.0.
- Pushed as one commit on main; changelog card v0.15.9 added — tag not cut (user's call).

## Follow-up (2026-11-13, after v0.15.9)
- [x] v0.15.9 tagged; release run 43402335209 green (12 assets + cask); plugin images green
- [x] brew upgrade -> plugger 0.15.9; local daemon relaunched from /opt/homebrew/bin/plugger
- [x] /registry: combinable filters (mode/UI/status/access) + access & maturity badges
- [x] portal: light-mode badge palette fixed (already had access badge + filter since d235bdb)
- [x] v0.15.10 tagged: release green (12 assets + cask), brew 0.15.10, daemon relaunched on it
- [x] LICENSE added (Apache-2.0, Copyright 2026 Illumio, Inc.), packaged in deb/rpm (420adc4)
- [x] v0.15.11 tagged (1a5ac47): release green (12 assets + cask), brew 0.15.11, daemon relaunched on it (pid 58922)
- [x] Spike (2026-12-04): rule hit count surfacing — feasible via PCE Reports API only; hit counting disabled on demo PCE; see memory reference_rule_hit_count

## rule-hit-count plugin (2026-12-04)
- [x] Scaffold rule-hit-count/ (plugin.yaml, .plugger/metadata.yaml, Dockerfile, requirements.txt, plugger_sdk.py copy, README.md)
- [x] main.py: status check (template enabled + firewall_settings scopes), report create/poll/download, CSV parse, SQLite history (/data), rolling + daily windows
- [x] Dashboard: status banner w/ enable steps, summary cards, unused rules, top rules, per-ruleset table, daily trend chart, console links
- [x] Plugger report publish (unused rules digest, REPORT_INTERVAL_DAYS)
- [x] Unit tests for CSV parse + history math (pytest, no PCE)
- [x] Registry entry, portal card + PLUGIN_DOCS + order, README table + counts (portal changelog card: at the next plugger tag)
- [x] Validators, docker build, install on local daemon, verify dashboard against demo PCE
- [ ] End-to-end against a PCE with hit counting enabled (demo PCE has it off; enabling = firewall_settings + provision + template, user's call)

## Issues #58 + #57 (2026-12-14)
- [x] #58: honour PCE_TLS_SKIP_VERIFY — ai-assisted-rules, palo-alto-dag-sync, policy-diff, plugin-templates/python, policy-gitops action script (hardcoded verify=False)
- [x] SDK: silence urllib3 InsecureRequestWarning when skip is intentional (one INFO line instead); describe_error() unwrapping __cause__; Plugin.retry() with backoff; copy to all 13 vendored SDKs
- [x] #57: stale-workloads — retry traffic query, log the real cause, traffic_ok guard so a failed query never flags "no traffic"; surface in state + dashboard
- [x] Logging: use describe_error around traffic queries in ai-security-report, ai-assisted-rules, ztna-sync, app-dependency-intel, policy-gitops action script (non-SDK plugins get a vendored helper)
- [x] Tests: SDK describe_error/retry + stale-workloads traffic guard (pytest, no PCE)
- [x] Version bumps (all touched plugins incl. SDK copies), registry, validators
- [x] Rebuild policy-diff + traffic-reporter locally, verify TLS flag + warning gone; stale-workloads container smoke test
- [ ] Commit, push, reply on #57 and #58

### Review
- Verified live on the demo PCE: policy-diff with PCE_TLS_SKIP_VERIFY=false connects with certificate
  verification (0 urllib3 warnings; before: 48 per run); SDK plugins log one
  "PCE TLS certificate verification disabled" line instead of a warning per request.
- stale-workloads one-off: 221 workloads, traffic query ok, 47 stale; unit tests prove a failed query
  (3 attempts, cause logged) yields traffic_check=failed and zero "no traffic" flags.
- 23 tests pass (SDK 7, stale-workloads 3, rule-hit-count 13); registry + manifest validators pass.
- Not done: portal changelog card (convention: at the next plugger tag).
