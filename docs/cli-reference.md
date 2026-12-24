# CLI Reference

## Commands

### `plugger init`

Interactive setup wizard — auto-detects Docker, configures PCE connection.

```bash
plugger init [flags]
```

**What it does:**
1. Creates `~/.plugger/` directory structure
2. Auto-detects Docker socket (Docker Desktop, Colima, Rancher, Podman)
3. Reads PCE credentials from `.env` file or environment variables
4. Prompts for missing values (PCE host, API key, API secret)
5. Tests PCE connectivity
6. Writes `config.yaml` with all detected settings
7. Generates a self-signed TLS certificate in `~/.plugger/tls/`. The config it writes has `plugger.tls.enabled: true`, so the dashboard then serves HTTPS (see [Dashboard TLS](installation.md#dashboard-tls))

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--non-interactive` | `false` | Skip interactive prompts (use env vars/.env only) |

Safe to run multiple times — won't overwrite existing config.

---

### `plugger run`

Start all enabled plugins with scheduling, health checks, and the web dashboard.

```bash
plugger run [flags]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--addr` | `localhost:8800` | Dashboard listen address |
| `--no-dashboard` | `false` | Run without the web dashboard |

**What it does:**
1. Reconciles stored state vs actual Docker containers
2. Starts daemon plugins with auto-restart (exponential backoff)
3. Starts cron plugins with scheduling
4. Registers event plugins for webhook triggering
5. Starts health checkers for plugins with health endpoints
6. Embeds the web dashboard and prints its address (`https://` when `plugger.tls.enabled` is true, as `plugger init` sets it; otherwise `http://`)
7. Handles SIGTERM/SIGINT for graceful shutdown, and SIGHUP for [`plugger reload`](#plugger-reload)

Only one `plugger run` can run per data directory: a second one is refused and names the PID of the first.

**Examples:**
```bash
plugger run                         # Default: dashboard on localhost:8800
plugger run --addr 0.0.0.0:8800     # Listen on all interfaces
plugger run --no-dashboard          # Headless mode
```

---

### `plugger create`

Scaffold a new plugin project from a template.

```bash
plugger create <name> [flags]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `-t, --template` | `go` | Template type: `go`, `shell`, `python`, or `javascript` (`js`) |

**Templates:**
- **go** — compiled Go binary with HTTP server, health endpoint, signal handling
- **shell** — lightweight shell script with curl + jq for PCE API calls
- **python** — Python 3 with the [illumio](https://pypi.org/project/illumio/) SDK pre-installed
- **javascript** — Node.js with no dependencies (built-in `https` module), HTTP server with health endpoint

**Example:**
```bash
plugger create workload-tagger -t python
cd workload-tagger
# Edit main.py
docker build -t workload-tagger:latest .
plugger install plugin.yaml
```

---

### `plugger install`

Install a plugin from the registry, a manifest file, a URL, or a container image.

```bash
plugger install <source> [flags]
```

**Flags:**

| Flag | Description |
|------|-------------|
| `-e, --env KEY=VALUE` | Environment variable overrides (repeatable) |

**Sources:**
```bash
plugger install pce-health-monitor                      # Name in a configured registry
plugger install ./plugin.yaml                           # Local file
plugger install https://example.com/plugin.yaml         # Remote URL
plugger install ghcr.io/org/my-plugin:v1.0              # Container image
```

**What it does:**
1. Loads/fetches the manifest
2. Pulls the Docker image
3. Discovers in-container metadata (`/.plugger/metadata.yaml`)
4. Validates required config variables
5. Saves plugin state

Fails if a plugin of that name is already installed. To move an installed plugin to a new version use [`plugger upgrade`](#plugger-upgrade); to change its settings use [`plugger config`](#plugger-config).

---

### `plugger uninstall`

Remove a plugin and its container.

```bash
plugger uninstall <name>
```

Deletes the plugin from the store, then stops and removes its container. With `plugger run` active, the daemon does not bring the plugin back.

---

### `plugger start`

Start a single plugin container.

```bash
plugger start <name>
```

Creates a new container, injects environment variables, exposes ports, mounts volumes, and starts it.

---

### `plugger stop`

Stop a running plugin container.

```bash
plugger stop <name>
```

Gracefully stops the container (10s timeout), then removes it.

With `plugger run` active, a stopped plugin stays stopped until you start it again. A reload or a restart of `plugger run` starts every enabled plugin.

---

### `plugger restart`

Restart a plugin container.

```bash
plugger restart <name>
```

Stops (if running), then starts with fresh container. With `plugger run` active, the daemon keeps supervising the new container.

---

### `plugger list`

List all installed plugins and their state.

```bash
plugger list
```

Output:
```
NAME                VERSION  MODE    STATE    ENABLED
pce-health-monitor  0.1.0    daemon  running  true
traffic-reporter    0.1.0    daemon  running  true
policy-diff         0.1.0    daemon  running  true
pce-events          0.1.0    daemon  running  true
```

Alias: `plugger ls`

---

### `plugger status`

Show the Plugger overview, or the detailed status of one plugin.

```bash
plugger status              # overview: PCE, data directory, counts, one line per plugin
plugger status <name>       # detail for one plugin
```

With a name it displays: plugin info, container state, ports, volumes, environment variables, metadata, and errors.

---

### `plugger config`

Show or change the settings of an installed plugin.

```bash
plugger config <name>                       # list the settings
plugger config <name> KEY=VALUE [KEY=VALUE ...]
plugger config <name> --unset KEY
```

**Flags:**

| Flag | Description |
|------|-------------|
| `--unset KEY` | Put a setting back to its default (repeatable) |
| `--restart` | Restart the plugin afterwards if it is running |

**Examples:**

```bash
plugger config pqc-scout                           # NAME / VALUE / SOURCE table, secrets masked
plugger config pqc-scout SCOPE_LABELS='env=prod'   # saved; applies at the next restart
plugger config pqc-scout PROBE_RATE=5 --restart    # saved and applied now
plugger config pqc-scout --unset SCOPE_LABELS      # back to the default
```

Values are checked against what the plugin declares (`int`, `bool`, a validation pattern, required). If one value is wrong, nothing is saved.

A running plugin keeps its old settings until it is restarted (`--restart`, or `plugger restart <name>` later). Cron and event plugins use the new settings on their next run.

A name the plugin does not declare is kept as an extra environment variable for the container, as with `plugger install -e`. Saving the plugin's settings in the dashboard drops such extra variables.

---

### `plugger logs`

View logs from a plugin container.

```bash
plugger logs <name> [flags]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `-f, --follow` | `false` | Follow log output |
| `-n, --tail` | `100` | Number of lines to show |
| `--since` | | Show logs since timestamp or duration (e.g. `1h`) |

---

### `plugger dashboard`

Start only the web dashboard (without the orchestrator).

```bash
plugger dashboard [flags]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--addr` | `localhost:8800` | Listen address |

Use this when you want the dashboard UI without auto-restart and scheduling. For production, use `plugger run` instead.

---

### `plugger search`

Search available plugins across all configured registries.

```bash
plugger search [query]
```

**Examples:**
```bash
plugger search                # List all available plugins
plugger search monitoring     # Search by keyword
plugger search ai             # Find AI-related plugins
```

---

### `plugger outdated`

Check installed plugins against the registry.

```bash
plugger outdated [--pull]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--pull` | `false` | Also pull each installed image and report those whose digest changed (catches a moved `:latest` tag) |

Lists the plugins whose registry version differs from the installed one and the registry plugins that are not installed yet. It also says when a newer Plugger release is available.

---

### `plugger upgrade`

Reinstall a plugin from the registry at its current registry version.

```bash
plugger upgrade <plugin>
plugger upgrade --all        # every plugin whose registry version differs
```

**Flags:**

| Flag | Description |
|------|-------------|
| `--all` | Upgrade all plugins that have a different version in the registry |

Pulls the image named in the registry and reads the manifest and metadata from it. Your settings and the enabled state are kept. A plugin that was running is stopped and started on the new image; a stopped plugin stays stopped. The plugin must be in a configured registry.

Alias: `plugger reinstall`

---

### `plugger repo`

Manage plugin registries.

```bash
plugger repo list                                    # Show configured registries
plugger repo add <name> <url>                        # Add a custom registry
plugger repo remove <name>                           # Remove a custom registry
```

Aliases: `plugger repo ls`, `plugger repo rm`.

The official registry (`illumio-community.github.io/illumio-plugger/registry.json`) is always present and cannot be removed.

---

### `plugger output`

Manage the output channels that reports are routed to (Slack, Teams, email, webhook, Splunk). Outputs added here are stored in the data directory and merged with the `plugger.outputs` list in `config.yaml`.

```bash
plugger output add <name> --type <type> [flags]
plugger output list
plugger output remove <name>
plugger output test <name> [--addr host:port]
```

**Flags of `output add`:**

| Flag | Applies to | Description |
|------|------------|-------------|
| `--type` | all | `slack`, `teams`, `email`, `webhook` or `splunk` |
| `--dry-run` | all | Log reports without sending |
| `--severity`, `--plugins`, `--tags` | all | Filters (comma-separated); empty matches everything |
| `--webhook` | slack, teams | Incoming webhook URL |
| `--url`, `--method`, `--header Key=Value` | webhook | Target URL, HTTP method (default `POST`), headers (repeatable) |
| `--smtp-host`, `--smtp-port`, `--smtp-user`, `--smtp-password-env`, `--from`, `--to` | email | SMTP server (port default `587`), the name of the env var holding the password, sender, recipients |
| `--schedule`, `--aggregate` | email | Cron schedule for digest delivery; bundle reports into one digest |
| `--hec-url`, `--hec-token-env`, `--index`, `--sourcetype`, `--tls-skip-verify` | splunk | HEC endpoint, the name of the env var holding the token, target index, sourcetype (default `plugger:report`), skip TLS verification |

**Examples:**
```bash
plugger output add soc-slack --type slack --webhook https://hooks.slack.com/services/... --severity warning,critical
plugger output list
plugger output test soc-slack
```

A running `plugger run` loads its outputs when it starts and again on `plugger reload`. After `output add` or `output remove`, run `plugger reload`. Outputs added or removed on the dashboard's Reports page are active at once.

`output test` asks the running dashboard to send a test report (default address `127.0.0.1:8800`). It uses HTTPS when `plugger.tls.enabled` is true and trusts the dashboard's certificate; when authentication is on it signs in with `plugger.auth.masterKey` from the config.

---

### `plugger reload`

Reload the configuration without stopping the orchestrator.

```bash
plugger reload
```

Sends SIGHUP to the running `plugger run` (found through `plugger.pid` in the data directory). It re-reads `config.yaml`, loads the outputs again and restarts every scheduled plugin with the new values, for example after changing the PCE connection. The dashboard stays up. Changes under `plugger.auth` and `plugger.tls` need a restart of `plugger run`.

---

### `plugger self-update`

Update the `plugger` binary to the latest release.

```bash
plugger self-update [--force]
```

| Flag | Description |
|------|-------------|
| `--force` | Update even if already on the latest version, or when running a dev build |

Downloads the release binary for this OS and architecture from GitHub, checks it against the published `SHA256SUMS`, and replaces the running binary. If Plugger was installed with Homebrew or a `.deb` / `.rpm` package, update it through that package manager instead.

Alias: `plugger selfupdate`

---

### `plugger auth`

Manage API keys for dashboard and plugin authentication. See the [Operations Guide](operations.md#authentication) for full details on configuring authentication.

---

### `plugger auth create-key`

Generate a new API key with per-plugin permissions.

```bash
plugger auth create-key [flags]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--name` | _(required)_ | Key name (e.g. "SOC Team") |
| `--plugins` | | Plugin permissions: `name:access,...` (e.g. `workload-isolator:write,*:read`) |
| `--dashboard` | `true` | Allow dashboard access |
| `--description` | | Key description |

**Examples:**
```bash
# Key with specific plugin permissions
plugger auth create-key --name "SOC Team" --plugins workload-isolator:write,ai-security-report:read

# Read-only key for all plugins
plugger auth create-key --name "Viewer" --plugins "*:read"

# API-only key (no dashboard)
plugger auth create-key --name "CI/CD" --plugins policy-gitops:write --dashboard=false
```

Outputs the key value and a YAML snippet to paste into `config.yaml` under `plugger.auth.keys`. Save the key immediately -- it cannot be retrieved later.

---

### `plugger auth list-keys`

List all configured API keys with masked values.

```bash
plugger auth list-keys
```

**Output:**
```
Master key: pk_master_a1b2...

NAME                 KEY PREFIX      PLUGINS                                  DASHBOARD
----                 ----------      -------                                  ---------
SOC Team             pk_soc_a1b2c... workload-isolator:write, ai-securi...    yes
CrowdStrike          pk_edr_d4e5f... workload-isolator:write                  no
```

If auth is disabled, prints a message and exits.

---

### `plugger auth revoke-key`

Show instructions for revoking an API key.

```bash
plugger auth revoke-key <key-prefix>
```

Keys are revoked by removing them from `config.yaml` and restarting plugger. This command prints the steps.

---

### `plugger auth test-key`

Test whether an API key is valid and display its permissions.

```bash
plugger auth test-key <api-key>
```

**Examples:**
```bash
plugger auth test-key pk_soc_a1b2c3d4e5f6...
# ✓ Valid: SOC Team
#   Description: Security Operations
#   Dashboard: true
#   workload-isolator: write
#   ai-security-report: read

plugger auth test-key pk_invalid_xxx
# ✗ Invalid: key not found
```

Exits with code 1 if the key is not found. If auth is disabled, it says that every key is accepted and exits with code 0.

---

### `plugger version`

Print the plugger version.

```bash
plugger version
```

## Global Flags

| Flag | Description |
|------|-------------|
| `--config <path>` | Config file path (default: `~/.plugger/config.yaml`) |
| `-h, --help` | Help for any command |
