# Plugin Development Guide

Plugins are Docker containers that interact with the Illumio PCE. Plugger handles the container lifecycle, credential injection, scheduling, health checks, and web UI proxying.

## Quick Start

```bash
# Scaffold a new plugin
plugger create my-plugin -t python

# Edit the plugin logic
cd my-plugin
vim main.py

# Build and install
docker build -t my-plugin:latest .
plugger install plugin.yaml
plugger start my-plugin
```

`plugger start` runs the container once. Scheduling (cron, event), health checks and crash restarts are done by the orchestrator: `plugger run`. A plugin installed while `plugger run` is running is not scheduled or supervised until `plugger run` is restarted.

## Plugin Structure

Every plugin has two configuration files:

### 1. `plugin.yaml` — Install Manifest

Lives in your repo. Used by `plugger install`. Defines scheduling, env vars, and resource limits.

```yaml
apiVersion: plugger/v1
name: my-plugin
version: 1.0.0
image: my-plugin:latest
access: readonly              # readonly (default) | readwrite (the plugin writes to the PCE)

schedule:
  mode: daemon                # daemon | cron | event
  # cron: "0 */6 * * *"       # required for mode: cron

# events:                     # required for mode: event
#   types:
#     - workload.create

env:
  - name: MY_SETTING
    required: false
    default: "value"
    secret: false             # mask in status output

health:
  endpoint: /healthz
  port: 8080
  interval: 30s
  timeout: 5s
  retries: 3

resources:
  memoryLimit: 256m
  cpuLimit: "0.5"
```

### 2. `/.plugger/metadata.yaml` — Container Metadata

Baked into the Docker image. Plugger discovers it at install time to auto-configure ports, volumes, and config validation.

```yaml
plugger: v1

ports:
  - port: 8080
    protocol: tcp
    name: dashboard
    description: Plugin web UI
    type: ui                  # ui | api | service | metrics
    path: /

config:
  - name: MY_SETTING
    description: What this setting does
    required: false
    type: string              # string | int | bool | secret
    default: "value"
    example: "custom"
    validation: "^[a-z]+$"   # optional regex

volumes:
  - path: /data
    description: Persistent storage
    required: true

info:
  title: My Plugin
  version: "1.0.0"            # required by .github/scripts/validate-manifests.py for plugins in this repo
  description: What the plugin does
  author: Your Name
  license: Apache-2.0
  homepage: https://github.com/your-org/my-plugin

healthcheck:
  endpoint: /healthz
  port: 8080
  interval: 30s
```

## Plugin Types

### Daemon Plugin (24/7)

Runs continuously. Under `plugger run`, a container that exits is restarted with backoff (1s, 2s, 4s, 8s, 16s). A restart counts as failed when the container ends within 30 seconds of its start; after 5 failed restarts in a row the plugin is marked errored and waits for a manual start. A container that ran for 30 seconds or more starts a new count.

**Use for:** monitoring, web UIs, continuous polling, long-running services

```yaml
schedule:
  mode: daemon
```

**Your code:** run a main loop or HTTP server, handle SIGTERM for graceful shutdown.

### Cron Plugin (Periodic)

Runs on a schedule, does work, exits. Plugger creates a fresh container each time.

**Use for:** periodic reports, data syncs, cleanup tasks

```yaml
schedule:
  mode: cron
  cron: "0 */6 * * *"    # standard 5-field cron expression
```

**Your code:** do the work and exit. Exit code 0 = success, non-zero = error logged.

### Event Plugin (Webhook-Triggered)

Spawned when a matching event arrives via webhook. Container is ephemeral — runs once per event.

**Use for:** reacting to PCE events (workload creation, policy changes), traffic alerts

```yaml
schedule:
  mode: event
events:
  types:
    - workload.create
    - workload.update
```

**Your code:** read `PLUGGER_EVENT_PAYLOAD` env var (JSON), process the event, exit.

## Integrating an External System

A common plugin shape is a bridge between a third-party vendor API and the Illumio PCE — pulling an
asset inventory *in* (as unmanaged workloads) or pushing PCE data *out*. The repo's newer integration
plugins (`meraki-sync`, `nozomi-sync`, `ise-sync`, `dragos-sync`) are all **daemon**
plugins written in Python on the `plugger_sdk`.

**Mode:** default an ongoing sync to `daemon` + `plugger_sdk` — you get a dashboard, `/healthz`, and
an on-demand trigger for free. Use `cron` only for a periodic one-shot report (e.g.
`pce-expiry-watch`).

**Daemon skeleton** (`plugger_sdk`: copy `plugin-templates/plugger_sdk.py` next to `main.py` and
`COPY` it in the Dockerfile; `plugger create` does not generate it. Do not copy it from another
plugin: most of those copies are older and lack `app.max_body_bytes`):

```python
from plugger_sdk import Plugin

app = Plugin("acme-sync")

@app.poll(interval_env="POLL_INTERVAL", default=21600)   # initial run + every N seconds
def sync(pce):                                            # pce: a connected PolicyComputeEngine
    ...
    app.update_state({"last_sync": ..., "created": ...})  # feeds the dashboard

@app.api("POST", "/api/sync")
def trigger_sync(request):
    app.trigger_poll()                                   # on-demand run from the UI button
    return {"status": "triggered"}

@app.dashboard
def dashboard():
    return f"<!doctype html>...{app.state.get('created', 0)}..."

if __name__ == "__main__":
    app.run()
```

The SDK provides `app.pce`, `app.ensure_label(key, value)` (find-or-create label, returns href),
`app.report(...)`, `app.log`, `app.pce_link(href)`, `app.state` / `app.update_state(...)`,
`app.trigger_poll()`, and a built-in `/healthz`.

**PCE errors and retries:** the `illumio` SDK raises `IllumioApiException` with an empty
message — the real error is only on `e.__cause__`, so `log.error("...: %s", e)` prints nothing
useful. Use `describe_error(e)` (from `plugger_sdk`) in log lines; it renders the whole cause
chain (`IllumioApiException <- HTTPError: 429 ...`). For calls that fail transiently — async
traffic queries are rejected while another one is running, which happens when several plugins
start at once — wrap them in `app.retry(fn, attempts=3, delay=5, what="Traffic query")`
(exponential backoff, each failure logged with its cause, last one re-raised). And never let a
failed query masquerade as an empty result: track whether it succeeded and skip the dependent
logic for that cycle (see `stale-workloads`).

**Uploads:** a route that accepts a request body should set `app.max_body_bytes` before
`app.run()`. A larger request gets a `413` before its body is read; without the cap the SDK
buffers whatever the client announces. Treat the body as untrusted: check its type by content,
store it under a sanitized name, never execute it (see `pqc-scout`).

**External API hygiene:**
- Credentials are `secret: true` env vars (reference the names, never the values).
- Prefer the vendor's official SDK — it handles pagination and rate-limit/429 backoff. `meraki-sync`
  uses the `meraki` SDK with `total_pages="all"`.
- Otherwise paginate yourself, honor `429`/`Retry-After`, set timeouts, and re-auth on `401`
  once (`nozomi-sync` shows the page loop, the timeouts and the `401` re-auth).
- Tolerate one bad sub-resource (log a warning, keep going) rather than aborting the whole sync.

**Idempotent sync into the PCE** (`meraki-sync` is the worked example):
- Stamp each workload with `external_data_set="<plugin-name>"` and
  `external_data_reference="<stable external id>"`.
- Find existing ones with `GET /workloads?external_data_set=<plugin-name>`, keyed on the reference.
- Find-or-create labels with `app.ensure_label`.
- Write with `pce.put("/workloads/bulk_create")` / `bulk_update` in batches ≤ 1000.
- Compute a change signature and only update what changed.
- **Never modify workloads outside your own `external_data_set`** (no VEN-managed or hand-created
  workloads).

**Safety:** any plugin that writes to the PCE defaults `DRY_RUN=true` — surface the plan in logs,
dashboard, and report before anything is written.

**Labels:** mapping is heuristic. Map a small, obvious set (e.g. `loc`, `role`) and make it
configurable; don't over-map in v1 (`nozomi-sync` shows a configurable `LABEL_MAP`).

**Reporting:** publish results with `app.report(title, body, severity, tags, data)`; plugger routes
them to Slack/email/webhook centrally. Publishing is plain HTTP to `PLUGGER_URL`; it works with
dashboard TLS and with dashboard authentication on (the report is signed with `PLUGGER_WEBHOOK_TOKEN`).

## Environment Variables

Every plugin container receives these:

| Variable | Description |
|----------|-------------|
| `PCE_HOST` | PCE hostname |
| `PCE_PORT` | PCE port |
| `PCE_ORG_ID` | Organization ID |
| `PCE_API_KEY` | PCE API key |
| `PCE_API_SECRET` | PCE API secret |
| `PLUGGER_PLUGIN_NAME` | Name of the plugin |
| `PLUGGER_URL` | `http://host.docker.internal:8800`, the address plugins publish reports to |
| `PLUGGER_WEBHOOK_TOKEN` | Only when `plugger.webhookToken` is set in `config.yaml` |
| `PYTHONUNBUFFERED` | `1`, so Python log output is not buffered |

`PCE_TLS_SKIP_VERIFY` is not injected: a plugin gets it only if its own `plugin.yaml` env or `metadata.yaml` config declares it with a default (`"true"` skips PCE certificate verification, `"false"` enforces it). Plugins must read it — never hardcode `verify=False` (issue #58). `plugger_sdk` reads it; the Python and JavaScript templates declare it in `plugin.yaml` (default `"true"`) and read it.

Plus any variables from `plugin.yaml` env section and `metadata.yaml` config section. User overrides (set via `--env` at install, `plugger config`, or the dashboard config UI) take highest priority. Event-mode containers get only the `plugin.yaml` env defaults and the overrides: `metadata.yaml` config defaults, ports and volumes are not applied to them.

For event plugins: `PLUGGER_EVENT_PAYLOAD` contains the triggering event as JSON.

## Templates

The shell, Python and JavaScript templates pick daemon, cron or event behaviour from the `PLUGIN_MODE` env var, which their `plugin.yaml` declares with default `"daemon"`. Plugger does not set it from `schedule.mode`: when you change `schedule.mode`, change the `PLUGIN_MODE` default in `plugin.yaml` to the same value.

### Go Template

Best for compiled plugins with web UIs, high performance, and health endpoints.

```bash
plugger create my-plugin -t go
```

Includes: HTTP server with `/healthz`, signal handling, PCE env loading, periodic work loop.

### Shell Template

Best for simple scripts that call the PCE API with curl.

```bash
plugger create my-plugin -t shell
```

Includes: `pce_api` helper function for authenticated PCE calls, daemon/cron/event modes.

### Python Template

Best for rapid development with the Illumio SDK.

```bash
plugger create my-plugin -t python
```

Includes: `PolicyComputeEngine` client pre-configured from env vars, Illumio SDK examples.

**Illumio SDK quick reference:**
```python
from illumio import PolicyComputeEngine

pce = PolicyComputeEngine(url=os.environ["PCE_HOST"], port=os.environ["PCE_PORT"])
pce.set_credentials(username=os.environ["PCE_API_KEY"], password=os.environ["PCE_API_SECRET"])
pce.set_tls_settings(verify=os.environ.get("PCE_TLS_SKIP_VERIFY", "true").lower() != "true")

workloads = pce.workloads.get()
labels = pce.labels.get()
rulesets = pce.get("/sec_policy/active/rule_sets").json()
```

### JavaScript Template

Best for plugins where you want zero external dependencies — uses only Node.js built-in modules.

```bash
plugger create my-plugin -t javascript
```

Also accepts `-t js` as shorthand.

Includes: Built-in PCE API client using `node:https`, HTTP server with `/healthz`, Tailwind CSS dashboard, daemon/cron/event modes. No npm packages — everything uses Node.js built-ins (`http`, `https`, `Buffer`, `URL`).

**PCE API quick reference:**
```javascript
// GET workloads
const { status, data } = await pce.get("/workloads", { max_results: 100 });

// POST (create label)
await pce.post("/labels", { key: "role", value: "web" });

// PUT (update workload)
await pce.put("/workloads/abc", { labels: [...] });
```

## Dockerfile

A typical plugin Dockerfile:

```dockerfile
FROM python:3.12-slim
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
RUN useradd -m -u 1000 plugin
COPY main.py /app/main.py
COPY plugin.yaml /.plugger/plugin.yaml
COPY .plugger/metadata.yaml /.plugger/metadata.yaml
USER plugin
WORKDIR /app
EXPOSE 8080
ENTRYPOINT ["python3", "main.py"]
```

Key points:
- Copy both `plugin.yaml` and `.plugger/metadata.yaml` into `/.plugger/`: `plugger install <image>` and registry installs read the manifest from the image, and plugger discovers the metadata there
- Run as non-root user
- `EXPOSE` the ports declared in metadata
- `ENTRYPOINT` or `CMD` both work

## Health Checks

For daemon plugins, expose an HTTP endpoint that returns 200 when healthy:

```python
# Python
from http.server import HTTPServer, BaseHTTPRequestHandler

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/healthz":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status":"healthy"}')
```

```go
// Go
http.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
    json.NewEncoder(w).Encode(map[string]string{"status": "healthy"})
})
```

Under `plugger run`, plugger polls this endpoint and restarts the container after `retries` (default 3) failed checks in a row. The health port must also be listed under `ports` in `metadata.yaml`: a port that is not published on the host is not checked.

## Web UI via Reverse Proxy

If your plugin serves a web UI, declare the port in metadata:

```yaml
ports:
  - port: 8080
    protocol: tcp
    type: ui
    name: dashboard
    path: /
```

The UI is then accessible at `https://localhost:8800/plugins/{name}/ui/` through the dashboard's reverse proxy (self-signed certificate, generated by `plugger init`; with `plugger.tls.enabled: false` the address is `http://localhost:8800`; see [Dashboard TLS](installation.md#dashboard-tls)). Plugger handles URL rewriting so absolute links work correctly.

## Claude Code Integration

If you use Claude Code, run `/project:build-plugin` in the plugger repo to have Claude build a complete plugin from a natural language description.
