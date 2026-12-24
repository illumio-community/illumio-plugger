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

## pqc-scout plugin (2026-12-18) — from the handoff doc "Handoff: pqc-scout plugin for Plugger"
Verify-first results:
- quantum-sniffer 0.6.0 is on PyPI (GPL-3.0, needs scapy). Probe: `--probe-list FILE --output-json OUT --timeout --workers [--policy]`.
  There is NO rate-limit flag — the plugin throttles by chunking the probe list. pcap replay: `-o BASE -r file -q` → BASE.jsonl.
- Probe JSON: `{metadata, summary, results:[{target_ip,target_port,protocol,status,kex_status,auth_status,quantum_priority,...}]}`.
- `pqc_label` in quantum-sniffer maps to yes/hybrid/no/unknown (collapses classical-weak) — does not fit; use kex_status values as the handoff says.
- Label dimension: `POST /label_dimensions {key, display_name}` (same call nozomi/ise/dragos-sync use). Workload label PUT replaces the full list.
- Listening ports: `services.open_service_ports`; not reliably in the list response → per-workload GET fallback. Unmanaged workloads have none.
- Demo PCE is down (HTTP 500 from every API call, certificate expired 2026-12-16) → no live PCE verification possible today.
- Deviation: `mode: daemon` with a weekly POLL_INTERVAL instead of `mode: cron` — a cron container exits, the dashboard/upload need a running one.

- [ ] Scaffold pqc-scout/ (plugin.yaml, metadata, Dockerfile with tcpdump for pcap replay, requirements, SDK copy)
- [ ] pqc_scout package: normalize, aggregate, state, probe, ingest, pce (dimension + labels + safe label write)
- [ ] main.py run pipeline + API (state, upload, run, writelog) + ui/dashboard.html (no innerHTML with data)
- [ ] SDK: opt-in `max_body_bytes` (413 before reading the body) — canonical + pqc-scout copy
- [ ] Real fixtures: probe JSON + capture JSONL from quantum-sniffer in the image
- [ ] Tests: aggregation/stability, label write safety, probe list, normalization, ingest type check
- [ ] README, registry entry, portal card + docs, root README counts, validators
- [ ] Build image, container smoke test (health, default config probes/writes nothing, upload → findings)

### pqc-scout — done (2026-12-18)
- [x] Scaffold, pqc_scout package, main.py pipeline + API, ui/dashboard.html (DOM built with textContent, no innerHTML)
- [x] SDK `max_body_bytes` (canonical + pqc-scout copy; the other 12 copies get it with the next SDK sync)
- [x] Real fixtures from quantum-sniffer 0.6.0 in the image (probe JSON, capture JSONL)
- [x] 58 tests (units + pipeline against an in-memory PCE), all pass in the image
- [x] README, registry entry (preview, readwrite), portal card + docs + counts (34), root README, validators pass
- [x] Image built; e2e in a container with the real quantum-sniffer (probes + pcap replay as uid 1000); HTTP smoke
      (health, dashboard, upload ok / wrong type 400 / oversize 413); installed on the local daemon, proxy path works
- [ ] Validate against a live PCE: label dimension create, workload label write, listening-port data (demo PCE was down)
- [x] Pushed 2026-12-18 (fa626eb); image ghcr.io/illumio-community/plugger-pqc-scout:0.1.0 is publicly pullable, live registry lists it
- [x] Announcement + call-for-testers page published as a private artifact (Alex shares it)

### Review
- Deviations from the handoff, all deliberate: daemon instead of cron (UI needs a running container); no rate-limit flag in
  quantum-sniffer, so the plugin chunks the probe list; a first label is written at once, STABLE_RUNS applies to changes;
  findings are kept per service and source with a TTL; label values stay kex_status (quantum-sniffer's own pqc_label
  collapses classical-weak into "no"); a probe rejected for its server name is retried once without one.
- Not verified live: everything that needs a PCE. Label write safety is proven against a fake that replaces the label
  list like the PCE does, plus read-back verification at run time.

## Dashboard Settings page: PCE connection (2026-12-18)
- [x] `config.UpdatePCE` (yaml node edit: only the five pce values change, comments and other sections kept, 0600, atomic), `ParsePCEAddress`, `config.Path`
- [x] `/settings` page + `POST /settings/pce` (save / test connection); nav link; secret never rendered or echoed
- [x] Safeguards: stored secret reused only for the same host + key; same-origin check on the POST; write key required when sign-in is on
- [x] Daemon: dashboard can request a reload; reload now updates the config in place (the dashboard kept the old PCE after `plugger reload` before — start/restart from the dashboard used stale credentials)
- [x] Tests: config (4), dashboard settings (8); `go test ./...` green; e2e on a throwaway instance (own config + data dir, port 18811)
- [x] docs/operations.md: "Changing the PCE or its API Key"
- [x] Release v0.15.12 (portal changelog card covers pqc-scout, rule-hit-count, Settings page, #57/#58, reload fix)

## Plugin settings lost + no supervision after a reload (2026-12-22)
Found while Alex set `SCOPE_LABELS=*` for pqc-scout and the container still started with an empty scope.
- [x] Root cause 1: `DaemonScheduler.Stop` wrote its own, older plugin snapshot back to the store, so settings saved in the
      dashboard since the last (re)start were dropped by a reload or a daemon shutdown. Cron and event schedulers ran with
      the snapshot from daemon start. Fix: schedulers take the stored copy (`freshPlugin`) before they start a container or write back.
- [x] Root cause 2: a reload started the schedulers on a context that was cancelled when the reload returned: no crash
      restarts, health-check restarts ignored, cron runs failed with "context canceled" (seen on the local daemon since the
      2026-12-18 reload: pce-expiry-watch failed daily, policy-diff stayed down). Fix: `restartSchedulers` starts on the daemon context.
- [x] Tests: scheduler (4, three of them fail on v0.15.12), reload (1); `go test -race ./...` green
- [x] e2e on a throwaway instance (own config, data dir, network; port 18811): setting saved without restart survives a
      reload and a shutdown and reaches the new container; killed container is restarted after a reload; cron runs after a reload
- [x] Released v0.15.13 (2026-12-22); local daemon restarted on it, pqc-scout settings kept, policy-diff back up
- [x] CI: stale-workloads tests had a fixed date (2026-12-14) and began failing once the real date passed the stale
      threshold; they now use the real clock (dc78b58)

## `plugger config`: change a plugin setting after install (2026-12-23)
Until now a setting could only be changed in the dashboard, or with `-e` at install time.
- [x] `plugin.Settings()` (declared settings: metadata config first, then manifest env) and `plugin.ChangeSettings`
      (validate everything, then apply: int / bool / regex / required; names the plugin does not declare are kept as extra env)
- [x] `plugger config <plugin>` lists the settings (secrets masked); `plugger config <plugin> KEY=VALUE ...` sets them;
      `--unset KEY` goes back to the default; `--restart` restarts a running daemon plugin
- [x] Tests: plugin package (settings, validation, nothing applied on error), cli (list, set, unset, bad input)
- [x] e2e on the throwaway instance: change with the daemon running, with and without `--restart`
- [x] docs/cli-reference.md, README command list
- Review: `go test -race ./...` green (plugin 5 tests, cli 5). e2e (own config, data dir, network; port 18811): a change
  without `--restart` is saved and the container keeps running; with `--restart` the new container has the values;
  `--unset` returns to the default; an extra variable reaches the container; a bad value saves nothing.
- Seen in the e2e, not new: with the daemon running, a restart from the CLI starts the plugin twice. The CLI starts a
  container, the daemon scheduler then sees the old one exit and replaces the CLI's a few seconds later (logged as a crash
  restart). `plugger restart` and the dashboard's Restart button do the same. End state is correct. Not fixed here.
- Not released yet: no portal changelog card until the next tag.

## Daemon supervisor undoes stop / restart / uninstall (2026-12-23)
Asked: fix the double start on a restart. Baseline on the throwaway instance (daemon running, v0.15.13 code) showed one
root cause with three faces: the watch loop treats every container exit as a crash.
- restart (CLI, dashboard, Save & Restart): plugin starts twice, logged as a crash restart
- stop (CLI, dashboard): plugin is back about 1 s later
- uninstall (CLI, dashboard): container and store record are back about 1 s later
Plan: whoever stops, restarts or uninstalls says so in the store before touching the container; the watch loop reads
the store when its container ends.
- [x] lifecycle: `StopPlugin` records `stopped` first; `RestartPlugin` records `starting` first and `errored` if the start fails
- [x] uninstall (CLI + dashboard): delete from the store first, then remove the container; `plugin.ErrNotFound`
- [x] daemon scheduler: stopped -> wait until someone starts it, then supervise that container; starting -> wait for the
      new container and adopt it (take over if none arrives); gone -> end; also re-check after the backoff; after
      max restart attempts wait for a manual start instead of ending supervision; Stop/Start never write back an uninstalled plugin
- [x] cron / event: no run and no write-back for an uninstalled plugin
- [x] Tests first (must fail on the current code), then e2e on the throwaway instance: stop, start, restart,
      `config --restart`, dashboard restart, uninstall, crash after each
- [x] Release prep v0.15.14: portal changelog card, docs
- Review: 9 new scheduler tests; 6 of them fail on the code before the fix, one hung (cron ran an uninstalled plugin).
  `go test -race ./...` green, validators and portal JS check pass.
- e2e (own config, data dir, network; port 18811), daemon running: CLI stop stays stopped; CLI start is adopted and a
  later crash is repaired; CLI restart, `config --restart` and dashboard restart each give one new container, which
  stays; dashboard stop / start the same; uninstall stays uninstalled, also across a reload.
- `plugger upgrade` help no longer warns about a race with the daemon: it is a stop followed by a start, both covered.
- [x] Released v0.15.14 (2026-12-23); local daemon upgraded and restarted on it, all 10 daemon plugins up, pqc-scout settings kept.

## pqc-scout 0.1.1: a run log that says what it scans and does (2026-12-23)
A tester could not tell from the log what a run did (it logged only start-up and one probe line), nor why nothing happened.
- [x] Run log in words: settings in effect, PCE inventory, scope result (with a hint when it is empty or matches nothing),
      probe plan per workload (probed ports, or why not), result per target, uploads, decision per workload, writes, summary
- [x] Goes to the container log and to a file per run under /data/runs (last 10 kept; container logs are lost on restart)
- [x] Dashboard: "Run log" section with Show and Download; `GET /api/runlog`
- [x] Start-up says in words what will happen (dry run, empty scope) and when the next run is due
- [x] `DETAILED_LOG` (default true): false leaves out the per-workload and per-target lines
- [x] Tests in the image; version 0.1.1 (plugin.yaml, metadata, Dockerfile, registry, README, TESTERS, portal docs)
- Review: 68 tests pass in the image (10 new). Live, read-only, with the built image against the test tenant (empty scope and a
  scope that matches nothing, so no probe was sent): inventory line, scope hint with the label values in use, run log file,
  `/api/runlog` and the dashboard section all there. Probe and decision lines are covered by tests only.
- The run log names hostnames and addresses: README, TESTERS.md and the dashboard say not to post it publicly.

## pqc-scout 0.1.2: change cap default 5000 and documented (2026-12-23)
- [x] `MAX_LABEL_CHANGES` default 200 -> 5000 (main.py, plugin.yaml, metadata.yaml)
- [x] README "The change cap": all or nothing, what counts, dimension and values are created first, not retried in parts;
      TESTERS.md and the portal docs follow; changelog line
- [x] Test for the default, exactly-at-the-cap and one-over; 69 pass in the image
- Note: an install whose settings were saved in the dashboard has the old 200 stored as a setting and keeps it.
  For installs without that, the new default changes the settings fingerprint, so one run starts right after the upgrade.

## pqc-scout 0.1.3: the statuses explained (2026-12-23)
- [x] README "What falls under each value": TLS / SSH / IKEv2 algorithms per status, taken from quantum-sniffer 0.6.0
      (`pq.py`, `crypto_risk.py`, the probers), and how to read a result (probe vs capture, authentication is separate)
- [x] README "Post-quantum background": threat, harvest now decrypt later, the NIST standards, why hybrid, what a move takes
- [x] Plugin dashboard: collapsible "What do the statuses mean" table under the status cards
- [x] Run log announces the per-workload port reads before they start (a minute of silence on 182 workloads otherwise)
- [x] 69 tests pass in the image; portal docs and changelog line follow
- Version claims about third-party software (OpenSSL 3.5, OpenSSH 9.0 / 10.0) are from memory, not checked against release notes.

## Full docs run (2026-12-24)
Goal: every doc says what the code does at v0.15.14. Audit first (read-only), then fix, then validate.
- [x] Mechanical checks: versions (plugin.yaml / metadata / registry / Dockerfile), settings named in each plugin README
      vs declared settings and defaults, portal cards / docs / order / counts vs registry, root README table vs registry
- [x] CLI docs vs `internal/cli` (cli-reference, README, getting-started, installation)
- [x] Operations / config / events / build-pipeline vs `internal/config`, reports, dashboard, workflows
- [x] Plugin development docs and CLAUDE.md guide vs manifest structs and `plugger create` templates
- [x] 34 plugin READMEs vs their code (three batches)
- [x] Portal: handbook section, PLUGIN_DOCS parity with the READMEs, how-tos, features, marketing
- [x] Fix confirmed findings, run validators and the portal JS check, commit, push

## Fix the code bugs the docs run found (2026-12-24)
Order: commit the docs run first (it describes v0.15.14 as released), then fix, and take each "known limit"
sentence out of the docs with the fix that removes it.

### Core (Go), release as v0.15.15
- [x] Supervisor: reset the failure counter only if the restarted container is still running after 30s
      (today a crash loop is retried for ever and never reaches errored)
- [x] `plugger run` refuses to start when another `plugger run` owns the PID file (a second one overwrote it and
      marked every plugin stopped)
- [x] Reconcile at start: a running container with a non-running stored state gets its state written
- [x] Dashboard TLS: plain HTTP on the same port stays available for plugins (`/api/reports/publish`,
      `/api/events/trigger`, `/healthz`), everything else is redirected to HTTPS; `plugger output test` follows
      the TLS setting and sends the master key; `plugger init` prints the right address
- [x] Auth: report publish and event trigger accept the webhook token; changes on dashboard-wide routes need a
      key with `access: write`
- [x] Webhook token: one effective token (configured, or generated once and kept in the data directory), passed
      to containers by daemon and CLI alike
- [x] Config: `PLUGGER_*` environment overrides work (key replacer); `~` in `dataDir` is expanded
- [x] Outputs: `plugger reload` rebuilds the report router
- [x] Secrets: masked in `GET /api/plugins*`; not rendered into the settings page
- [x] Proxy: `/brand/*` paths are not rewritten
- [x] `plugger create` templates: copy `plugin.yaml`, `info.version`, `/data` created before `USER`, Python
      template reads `PCE_TLS_SKIP_VERIFY`, mode from the manifest
- [x] Plugin Dockerfiles: drop the `ARG VERSION` + `sed` that stamps `0.1.0` into the image metadata

### Plugins (three batches, by the agents that audited them)
- [x] Fix what is unambiguous from the code, with a test where the logic can be tested; no new features
- [x] Settings that are declared and never read: implement if trivial, otherwise remove the declaration
- [x] Patch version bump per changed plugin; registry, portal docs and changelog follow
- Left alone: anything that needs a live vendor system to judge (ZPA group type, bulk_create verb)

### Review (2026-12-24)
- Docs run: ten read-only audits, then fixes; committed as abe7d9d. Every doc now matched v0.15.14, defects included.
- Core fixes verified by unit tests (`go test -race ./...`), by a throwaway instance on its own data directory
  (TLS split, redirect, reload of outputs, `output test` over HTTPS, second instance refused, env override,
  webhook token under authentication, read key refused on dashboard-wide changes), and by building the four
  scaffolded templates.
- Health-check restarts: a container that stays up but unhealthy would never have counted as a failed restart
  under the 30-second rule, so a forced restart counts unless the container was up for 10 minutes.
- Plugin fixes: 24 plugins bumped; all plugin suites run the way CI runs them (python:3.12, requirements
  installed): pass. That run caught a KeyError in the new vmaps-handler report helper.
- Pre-existing flaky test fixed: the scheduler test helper now waits for the watch loop before the temp dir goes.
- Left alone, need a live system or a product decision: bulk_create verb (dragos/nozomi), ZPA server group type,
  PCE console URL forms in the SDK (`pce_link`), pce-events `verify_tls` in the generated config, event containers
  without metadata defaults/volumes, plugins installed under a running `plugger run`, `auth.dashboard.method`,
  the 12 vendored SDK copies without `max_body_bytes`, registry maturity vs README "Untested" for several plugins.
- Incident: an unquoted heredoc executed `plugger reload` and `plugger run` on the live local daemon (see lessons).
