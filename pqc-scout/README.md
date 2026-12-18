# PQC Scout

> **Status: Preview** — built and tested against an in-memory PCE and real quantum-sniffer output. Not yet validated against a live PCE. It writes workload labels: run it in dry run first, on a narrow scope.

**Testers wanted.** If you have a PCE with real TLS, SSH or IKE listeners, [TESTERS.md](https://github.com/illumio-community/illumio-plugger/blob/main/pqc-scout/TESTERS.md) says what to try and what to report.

PQC Scout works out the post-quantum crypto status of each workload and writes it to the PCE as a label in a custom dimension, `pqc`. The label makes the status usable wherever labels work: traffic queries ("everything `pqc=classical-weak` talking to the internet"), map grouping, and policy scopes. No Vulnerability Maps license is needed.

It gets its data from [quantum-sniffer](https://github.com/illumio-community/quantum-sniffer) in two ways:

- **Probe**: the plugin takes the in-scope workloads and their listening ports from the PCE and probes the TLS, SSH and IKE listeners among them.
- **Ingest**: you upload a quantum-sniffer capture log, probe report or a pcap taken elsewhere (SPAN port, tap, sniffer host).

The plugin labels; people write the rules. It never changes policy and never touches Role, App, Env, Loc or any other label dimension.

## Before you probe

**Active probing sends connections to the workloads in scope. Get the approval of whoever owns that network first.** Each probe is a normal TLS, SSH or IKE handshake that is dropped once the server has answered, but it shows up in logs, in the PCE's traffic data (as flows from the Plugger host) and possibly in an IDS.

Probing is off until you set `SCOPE_LABELS`. With the default configuration the plugin probes nothing and writes nothing.

## Install

```bash
plugger install pqc-scout
```

Open the dashboard at `/plugins/pqc-scout/ui/` on the Plugger dashboard.

## First run, step by step

1. Set `SCOPE_LABELS` to a small set of workloads, for example `env=test,app=payments`. Leave `DRY_RUN` on.
2. Press **Run now**. The dashboard shows the status per workload and the planned label changes. Nothing has been written.
3. Check the plan. Look at "No answer" under *Last run*: a timeout usually means the Plugger host is not allowed to reach that port.
4. Set `DRY_RUN` to `false`. The next run creates the `pqc` label dimension and its five values if they are missing, and writes the labels.
5. Widen the scope when you are satisfied.

## Label values

The values are quantum-sniffer's key-exchange statuses, unchanged.

| Label value | Meaning | Rank (worst first) |
|---|---|---|
| `classical-weak` | At least one service with weak classical key exchange | 1 |
| `classical` | Classical key exchange, nothing weak seen | 2 |
| `hybrid` | Hybrid key exchange on every observed service | 3 |
| `pq` | Post-quantum key exchange on every observed service | 4 |
| `unknown` | Observed, but the status could not be determined | not ranked |

Rules:

- A workload gets the **worst** rank across all its observed services. SSH classical plus TLS hybrid gives `classical`.
- The label is based on key exchange only, which is what matters for harvest now, decrypt later. The authentication key status is shown in the dashboard.
- The status belongs to the listener. What clients offered in an uploaded capture is shown in the dashboard and never becomes a label.
- `unknown` never replaces a known value. A workload with no finding keeps whatever label it has.
- A first label is written at once. A **change** of an existing value is written only after `STABLE_RUNS` consecutive runs that saw the workload agree on the new value. Every label change makes the PCE recompute policy, so labels must not flap.
- A finding stays valid for `FINDING_TTL_DAYS` unless a later probe finds the port closed.

A probe and a capture can disagree about the same service. A probe shows what the listener *can* negotiate; a capture shows what its sessions *did* negotiate, and a client that offers nothing post-quantum gets a classical session from a hybrid-capable server. Both are kept and the worse one counts. Do not feed the plugin a capture of its own probe traffic: the prober tests classical groups too.

## Configuration

PCE credentials come from Plugger and are not listed here.

| Variable | Default | Purpose |
|---|---|---|
| `DRY_RUN` | `true` | Show the planned label changes, write nothing |
| `MODE` | `probe,ingest` | Which data sources a run uses |
| `LABEL_KEY` | `pqc` | Key of the custom label dimension. `role`, `app`, `env` and `loc` are refused |
| `SCOPE_LABELS` | empty | Workloads the plugin may probe and label: `key=value` pairs, AND across keys, OR within a key (`env=prod,env=staging,app=payments`). `*` means every workload. Empty means nothing |
| `PROBE_PORTS` | `22,443,500,4500,8443` | Allowlist of ports. A port is probed only where the workload reports it as listening |
| `PROBE_RATE` | `10` | Maximum probe targets per second |
| `PROBE_TIMEOUT` | `5` | Connection timeout per probe, seconds |
| `PROBE_WITHOUT_PORT_DATA` | `false` | Also probe the allowlist on workloads that report no listening ports (unmanaged workloads report none) |
| `STABLE_RUNS` | `2` | Consecutive agreeing runs before an existing label value changes |
| `MAX_LABEL_CHANGES` | `200` | A run that would change more workloads than this writes nothing |
| `POLICY` | `general` | quantum-sniffer policy: `general`, `cnsa2`, or `none` |
| `POLL_INTERVAL` | `604800` | Seconds between runs (one week) |
| `FINDING_TTL_DAYS` | `30` | How long a finding counts when the service is not observed again |
| `MAX_UPLOAD_MB` | `50` | Size limit for one uploaded file |
| `PCE_TLS_SKIP_VERIFY` | `true` | Skip TLS verification for the PCE connection |

A restart alone does not start a probe run. A run starts when one is due by `POLL_INTERVAL`, when the configuration changed, or when you press **Run now**.

## What a run does

1. Load workloads and labels from the PCE and select those matching `SCOPE_LABELS`.
2. Build the probe list: one `address:port [hostname]` line per listening port in the allowlist. IKE ports (500, 4500) count as UDP listeners, everything else as TCP. A workload is probed on its first usable address; two workloads sharing that address are both skipped.
3. Run quantum-sniffer in probe mode, at most `PROBE_RATE` targets per second. A probe the server rejected because of the server name is repeated once without one.
4. Read the uploaded files. pcap files go through quantum-sniffer replay first.
5. Normalize every finding to one record shape and match uploaded findings to workloads by IP address, then by exact hostname. A finding that matches no workload, or more than one, is listed as unmatched and never labelled.
6. Aggregate to one status per workload and compare with the label it carries.
7. In dry run, show the plan. Otherwise write the labels.
8. Store the state, update the dashboard, publish a report to the Plugger outputs.

## Safety

- `DRY_RUN=true` is the default. The first real write needs a deliberate configuration change.
- A workload label update replaces the whole label list in the PCE. The plugin reads the workload again right before the write, sends the full list with only the `pqc` entry swapped, then reads it back and compares. If any other label differs, it stops writing and reports the error.
- `MAX_LABEL_CHANGES` stops a run that would relabel an unexpected number of workloads.
- Every write is logged with the workload, the old value, the new value and the findings behind it. **Download** in the dashboard gives you that log as JSONL. To roll a run back, set each workload's `pqc` label to the `old` value of its line (`null` means it had none).
- Uploads are untrusted input: size-limited, type-checked by content, stored under a sanitized name, never executed. pcap files are parsed by quantum-sniffer in a subprocess.
- No secrets are written to logs or reports.

## API

| Route | Purpose |
|---|---|
| `GET /api/state` | Everything the dashboard shows |
| `POST /api/run` | Start a run now. `?source=ingest` reads the uploads only and probes nothing |
| `POST /api/upload?filename=NAME` | Upload a capture log, probe report or pcap as the request body |
| `GET /api/writelog` | The full write log |

```bash
curl -X POST --data-binary @capture.jsonl \
  "https://plugger.example.com:8800/plugins/pqc-scout/ui/api/upload?filename=capture.jsonl"
```

## Requirements and limits

- **PCE**: custom label dimensions (Illumio Core 22.5 or later). The API key Plugger uses must be allowed to create label dimensions and labels and to update workloads. If it is not, the run reports the PCE's refusal and writes nothing.
- **Network**: probes leave from the Plugger host. In an enforced environment the Plugger host needs a rule that allows it to reach the probed ports, or every probe times out.
- **Listening ports** come from the VEN. Unmanaged workloads have none and are skipped unless `PROBE_WITHOUT_PORT_DATA` is on.
- **Server names**: the probe sends the workload hostname as the TLS server name. A listener behind name-based routing that knows neither that name nor a default may reject the probe; it is then listed under "No answer".
- Live capture inside the plugin container is not offered: the Plugger host only sees its own traffic.

## Troubleshooting

| What you see | Likely cause |
|---|---|
| "SCOPE_LABELS is empty: nothing is probed" | The default. Set a scope |
| Every probe times out | The Plugger host cannot reach the workloads: routing, a firewall, or Illumio enforcement |
| "cannot read label dimensions" | The PCE is older than 22.5, or the API key has no access to label dimensions |
| "cannot create label dimension" | The API key may not create label dimensions. Create `pqc` once in the PCE console, or use a key that can |
| A change stays "waiting (1 of 2 runs)" | Working as intended: the next run that sees the workload confirms it |
| Findings under "Unmatched" | The address belongs to no workload, to more than one, or to a workload outside the scope |

## License

The plugin is Apache-2.0. The container image also contains [quantum-sniffer](https://github.com/illumio-community/quantum-sniffer) (GPL-3.0) and its dependency scapy (GPL-2.0), installed unmodified from PyPI. The plugin runs quantum-sniffer as a separate program and reads its output files; it does not import it.
