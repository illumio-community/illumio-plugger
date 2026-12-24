# PCE Events

Wraps [illumio-pretty-cool-events](https://github.com/alexgoller/illumio-pretty-cool-events) as a plugger plugin.

Real-time PCE event monitoring with 10+ output plugins: Slack, Teams, PagerDuty, Email, SNS, ServiceNow, Jira, Syslog, Webhooks, and more. Events are matched against configurable watcher rules using regex patterns and routed to one or more output plugins.

## Install

```bash
plugger install pce-events
```

## Setup

1. Install the plugin:
   ```bash
   plugger install pce-events
   ```

2. Start the plugin:
   ```bash
   plugger start pce-events
   ```
   If `~/.plugger/volumes/pce-events/config/config.yaml` does not exist and Plugger has a PCE connection configured, Plugger writes it at start from that connection: poll interval 60 s, timeout 120 s, web UI on port 8443, and one catch-all watcher to `PCEStdout`. An existing file is kept; Plugger only adds `pce_port` and `pce_timeout` to it when they are missing.

3. Edit that file to add output plugins and watchers, then restart:
   ```bash
   plugger restart pce-events
   ```
   To start from your own file instead, put it there before the first start:
   ```bash
   cp config.yaml.example ~/.plugger/volumes/pce-events/config/config.yaml
   # Edit with your PCE credentials and output plugin settings
   ```

4. Open the web UI (check the assigned port):
   ```bash
   plugger status pce-events
   ```

## Configuration

This plugin uses a `config.yaml` file (not environment variables) for all settings. The config file is mounted from the host via the `/config` volume.

The path of the config file is fixed: `/config/config.yaml` inside the container, which is `~/.plugger/volumes/pce-events/config/config.yaml` on the host. The plugin's metadata lists a setting `PCE_EVENTS_CONFIG`; changing it has no effect, because the container always starts with `--config /config/config.yaml`.

### Config File Reference

The `config.yaml` has two sections:

**`config`** -- PCE connection and web UI settings:

| Key | Default | Description |
|-----|---------|-------------|
| `pce` | -- | PCE hostname |
| `pce_port` | `8443` | PCE API port |
| `pce_api_user` | -- | API key ID |
| `pce_api_secret` | -- | API secret |
| `pce_org` | `1` | Organization ID |
| `pce_poll_interval` | `10` | Seconds between event polls |
| `pce_timeout` | `30` | API request timeout |
| `verify_tls` | `true` | Verify TLS certificates |
| `httpd` | `false` | Enable web UI |
| `httpd_listener_port` | `8443` | Web UI port |

The defaults apply to keys that are missing from the file. The file Plugger writes sets `pce_port` to the port of its PCE connection, `pce_poll_interval: 60`, `pce_timeout: 120` and `httpd: true`; `config.yaml.example` sets `pce_timeout: 60`, `verify_tls: false` and `httpd: true`.

**`watchers`** -- Map event type regex patterns to output plugins:

```yaml
watchers:
  "^sec_policy\\.":          # Match security policy events
    - plugin: PCESlack
      extra_data:
        channel: "#policy-changes"
  "^user\\.(login|logout)":  # Match user auth events
    - plugin: PCEMail
      extra_data:
        subject: "PCE login event"
  ".*":                       # Catch-all
    - plugin: PCEStdout
```

`PCEMail` sends to the address in `plugin_config.PCEMail.email_to`; a watcher's `extra_data` can set the `subject` and the `template`, not the recipient.

## Features

- Real-time PCE event streaming with configurable poll interval
- Regex-based event matching with multiple watchers per pattern
- Web UI for viewing events and managing watchers
- Output plugins: Slack, Teams, PagerDuty, Email, SNS, ServiceNow, Jira, Syslog, Webhooks, Stdout
- Template-based event formatting
- Event filtering by status

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/` | Event viewer and watcher management UI (port 8443) |

## Output Plugins

| Plugin | Description |
|--------|-------------|
| `PCEStdout` | Log events to stdout |
| `PCESlack` | Send to Slack channel via bot token |
| `PCETeams` | Send to Microsoft Teams via webhook |
| `PCEMail` | Send email via SMTP |
| `PCEPagerDuty` | Create PagerDuty incidents |
| `PCEWebhook` | POST to any HTTP endpoint |
| `PCESyslog` | Forward to syslog |
| `PCESNS` | Publish to AWS SNS topic |
| `PCEServiceNow` | Create ServiceNow incidents |
| `PCEJira` | Create Jira tickets |

See `config.yaml.example` for a starting point. It has commented examples for `PCESlack`, `PCETeams`, `PCEMail`, `PCEWebhook` and `PCEPagerDuty`, not for every output plugin. Three keys in it differ from what the plugins read: `PCETeams` reads `webhook` (not `webhook_url`), `PCEPagerDuty` reads `api_key` (not `routing_key`), and `PCEMail` reads `email_from` and `email_to` (not `from_addr` and `to_addr`).
