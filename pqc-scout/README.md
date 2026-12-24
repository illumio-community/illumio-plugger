# PQC Scout

> **Status: Preview** — built and tested against an in-memory PCE and real quantum-sniffer output. Not yet validated against a live PCE. It writes workload labels: run it in dry run first, on a narrow scope.

**Testers wanted.** If you have a PCE with real TLS, SSH or IKE listeners, [TESTERS.md](https://github.com/illumio-community/illumio-plugger/blob/main/pqc-scout/TESTERS.md) says what to try and what to report.

PQC Scout works out the post-quantum crypto status of each workload and writes it to the PCE as a label in a custom dimension, `pqc`. The label makes the status usable wherever labels work: traffic queries ("everything `pqc=classical-weak` talking to the internet"), map grouping, and policy scopes. No Vulnerability Maps license is needed.

It gets its data from [quantum-sniffer](https://github.com/illumio-community/quantum-sniffer) in two ways:

- **Probe**: the plugin takes the in-scope workloads and their listening ports from the PCE and probes the TLS, SSH and IKE listeners among them.
- **Ingest**: you upload a quantum-sniffer capture log, probe report or a pcap taken elsewhere (SPAN port, tap, sniffer host).

The plugin labels; people write the rules. It never changes policy and never touches Role, App, Env, Loc or any other label dimension.

## Before you probe

**Active probing sends connections to the workloads in scope. Get the approval of whoever owns that network first.** Each probed port receives one or more normal TLS, SSH or IKE handshakes, each dropped once the server has answered; with a `POLICY` other than `none` the prober tests the post-quantum groups one by one. The handshakes show up in logs, in the PCE's traffic data (as flows from the Plugger host) and possibly in an IDS.

Probing is off until you set `SCOPE_LABELS`. With the default configuration the plugin probes nothing and writes nothing.

## Install

```bash
plugger install pqc-scout
```

Open the dashboard at `/plugins/pqc-scout/ui/` on the Plugger dashboard.

## Upgrade

```bash
plugger outdated             # is there a newer version?
plugger upgrade pqc-scout
```

The Plugins page of the Plugger dashboard offers the same as an update button.

- Your settings are kept, and so is everything under `/data`: findings, the write log and the run logs.
- A setting you saved keeps its value, even when a new version changes the default. Saving on the plugin page of the dashboard stores every field that has a value, so from then on those values are your own. `plugger config pqc-scout` shows for each setting whether it is `set` or still `default`, and this puts one back on the current default:

  ```bash
  plugger config pqc-scout --unset MAX_LABEL_CHANGES --restart
  ```

  Example: 0.1.2 raised the default of `MAX_LABEL_CHANGES` from 200 to 5000. An install with saved settings still has 200 after the upgrade.
- A run starts right after an upgrade, or after any restart, when a setting that affects the result differs from the last run: `DRY_RUN`, `MODE`, `LABEL_KEY`, `SCOPE_LABELS`, `PROBE_PORTS`, `PROBE_WITHOUT_PORT_DATA`, `STABLE_RUNS`, `MAX_LABEL_CHANGES` or `POLICY`. That includes a default that changed with the new version. With `DRY_RUN` on the run writes nothing, but it does probe. Otherwise the next run comes on schedule.

## First run, step by step

1. Set `SCOPE_LABELS` to a small set of workloads, for example `env=test,app=payments`. Leave `DRY_RUN` on. Do it on the plugin's page in the Plugger dashboard (Configuration, then Save & Restart), or from the command line with Plugger 0.15.14 or later:

   ```bash
   plugger config pqc-scout SCOPE_LABELS='env=test,app=payments' --restart
   ```

2. Press **Run now**. The dashboard shows the status per workload and the planned label changes. Nothing has been written. The **Run log** section says line by line what the run looked at and why.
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
- A first label is written at once, and so is a known value that replaces `unknown`. A **change** from one known value to another is written only after `STABLE_RUNS` consecutive runs that saw the workload agree on the new value. Every label change makes the PCE recompute policy, so labels must not flap.
- A finding stays valid for `FINDING_TTL_DAYS` unless a later probe finds the port closed.

### What falls under each value

The status is about the **key exchange**: the step where client and server agree on the session keys. These are the algorithms quantum-sniffer sorts into each value, per protocol.

| Value | In one sentence | TLS | SSH | IKEv2 |
|---|---|---|---|---|
| `classical-weak` | Breakable with ordinary computers today. No quantum computer needed | Diffie-Hellman with a group below 2048 bits | Only `diffie-hellman-group1-sha1` (1024 bit) on offer | MODP 768, 1024 or 1536 bit (groups 1, 2, 5), group 22 |
| `classical` | Safe today, but a recording of the traffic can be decrypted once a large quantum computer exists | `x25519`, `x448`, `secp256r1`, `secp384r1`, `secp521r1`, `ffdhe2048` and larger. Every other key exchange on TLS 1.2 or older | `curve25519-sha256`, `ecdh-sha2-nistp256/384/521`, `diffie-hellman-group14-sha256`, `-group16-sha512`, `-group18-sha512`, `-group-exchange-sha256` | MODP 2048 to 8192 bit (groups 14 to 18), ECP P-256/384/521 (19 to 21), Curve25519 (31), Curve448 (32) |
| `hybrid` | A classical and a post-quantum exchange combined. Safe as long as one of the two holds | `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, and the older `X25519Kyber768Draft00` | `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `sntrup761x25519-sha512@openssh.com` | A classical group plus ML-KEM as an additional key exchange (RFC 9370) |
| `pq` | Post-quantum only, no classical part | `MLKEM512`, `MLKEM768`, `MLKEM1024` | None in common use: every post-quantum SSH exchange today is a hybrid | ML-KEM-512, -768 or -1024 alone (groups 35 to 37) |
| `unknown` | A service answered, but its key exchange could not be read | A TLS 1.3 server whose group the probe could not identify | An SSH server that sent no algorithm list | A responder that accepted none of the offered proposals |

How to read a result:

- **A probe rates what the listener can do with a modern client.** An SSH server that offers `mlkem768x25519-sha256` next to `curve25519-sha256` is `hybrid`, although an old client still gets a classical session from it. An uploaded capture shows what sessions really negotiated.
- **Certificates and host keys are a separate question.** They are the authentication side, shown per service in the dashboard's Authentication column: RSA, ECDSA and Ed25519 keys are `classical`, RSA below 2048 bits and DSA are `classical-weak`, ML-DSA keys are `pq`. They do not change the label, because a recording cannot be decrypted through the signature key. The one exception is RSA key transport in old TLS (cipher suites named `TLS_RSA_WITH_...`): there the certificate key is the key exchange, and the detail column says so.
- **Which value to aim for:** `hybrid` is what current browsers, TLS libraries and OpenSSH negotiate by default. `classical-weak` is a finding to fix now, whatever your quantum plans are.

A probe and a capture can disagree about the same service. A probe shows what the listener *can* negotiate; a capture shows what its sessions *did* negotiate, and a client that offers nothing post-quantum gets a classical session from a hybrid-capable server. Both are kept and the worse one counts. Do not feed the plugin a capture of its own probe traffic: the prober tests classical groups too.

## Post-quantum background

A short primer for readers who have not followed the topic.

- **The threat.** A large enough quantum computer running Shor's algorithm breaks RSA, Diffie-Hellman and elliptic-curve cryptography, which is what nearly all key exchange and all certificates rest on today. No such machine exists yet. Symmetric ciphers and hashes are affected far less: AES-256 and SHA-384 stay strong.
- **Harvest now, decrypt later.** Someone who records encrypted traffic today can decrypt it once that machine exists, if the session keys were agreed with a classical key exchange. Data that must stay secret for years is therefore exposed from the day it crosses the network. This is why PQC Scout labels the key exchange.
- **Signatures can wait a little longer.** A classical certificate or host key lets an attacker with a quantum computer impersonate the server at that time. Old recordings are not affected. The migration still has to finish before such a computer exists.
- **The standards.** NIST published the first post-quantum standards in August 2024: ML-KEM (FIPS 203, known before as Kyber) for key exchange, in the sizes 512, 768 and 1024, and ML-DSA (FIPS 204, formerly Dilithium) and SLH-DSA (FIPS 205, formerly SPHINCS+) for signatures.
- **Why hybrid.** ML-KEM is young compared with elliptic curves. A hybrid exchange runs a classical exchange (X25519 or P-256) and ML-KEM side by side and mixes both secrets into the session key. The session is safe as long as one of the two holds: against a flaw found in ML-KEM, and against a quantum computer.
- **What a move from `classical` to `hybrid` takes.** In TLS it needs TLS 1.3, since the post-quantum groups exist only there, and a library that knows ML-KEM, for example OpenSSL 3.5 or later. OpenSSH offers a hybrid exchange by default since 9.0 (`sntrup761x25519-sha512`) and prefers `mlkem768x25519-sha256` since 10.0. In IKEv2 both peers need ML-KEM as an additional key exchange (RFC 9370). In most cases it is a software upgrade and a configuration change, not new certificates.
- **`pq` without a classical part** is what some policies ask for in the long run. The NSA's CNSA 2.0 suite, for example, names ML-KEM-1024. `POLICY=cnsa2` makes the probe test against it.

Terms you will meet: **KEM** (key encapsulation mechanism, the post-quantum way to agree on a key), **CRQC** (cryptographically relevant quantum computer), **HNDL** (harvest now, decrypt later), **PQC** (post-quantum cryptography).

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
| `STABLE_RUNS` | `2` | Consecutive agreeing runs before one known label value replaces another |
| `MAX_LABEL_CHANGES` | `5000` | A run that would change more workloads than this writes no label at all. See [The change cap](#the-change-cap) |
| `POLICY` | `general` | quantum-sniffer policy: `general`, `cnsa2`, or `none` |
| `POLL_INTERVAL` | `604800` | Seconds between runs (one week) |
| `FINDING_TTL_DAYS` | `30` | How long a finding counts when the service is not observed again |
| `MAX_UPLOAD_MB` | `50` | Size limit for one uploaded file |
| `DETAILED_LOG` | `true` | One log line per workload and per probe target. `false` logs only the summary of each run |
| `PCE_TLS_SKIP_VERIFY` | `true` | Skip TLS verification for the PCE connection |

A restart alone does not start a probe run. A run starts when one is due by `POLL_INTERVAL`, when the configuration changed, or when you press **Run now**.

## What a run does

1. Load workloads and labels from the PCE and select those matching `SCOPE_LABELS`.
2. Build the probe list: one `address:port [hostname]` line per listening port in the allowlist. IKE ports (500, 4500) count as UDP listeners, everything else as TCP. A workload is probed on its first usable address; two workloads sharing that address are both skipped.
3. Run quantum-sniffer in probe mode, at most `PROBE_RATE` targets per second. A target that was probed with a server name and came back with an error is probed once more without one.
4. Read the uploaded files. pcap files go through quantum-sniffer replay first.
5. Normalize every finding to one record shape and match uploaded findings to workloads by IP address, then by exact hostname. A finding that matches no workload, or more than one, is listed as unmatched and never labelled.
6. Aggregate to one status per workload and compare with the label it carries.
7. In dry run, show the plan. Otherwise write the labels.
8. Store the state, update the dashboard, publish a report to the Plugger outputs.

## The run log

Every run writes down what it looked at and what it did:

- the settings in effect, and whether it is a dry run
- how many workloads the PCE returned and how many `SCOPE_LABELS` selected. If it selected none, the log says which label values are in use
- per in-scope workload: the ports it probes, or why it is not probed (no address, no listening-port data, none of `PROBE_PORTS`, address shared with another workload)
- per probe target: what came back (open with protocol and key-exchange status, closed, timeout, error)
- per uploaded file: how many findings it held and how many belong to workloads in scope
- per workload with findings: the observed status, the label it carries, and what follows (set, change, wait for another run, nothing)
- every label written, and every warning and error

Where to read it:

- **Run log** in the plugin dashboard: **Show** displays the last run, **Download** saves it as a text file. The last 10 runs are kept under `/data/runs`, so the log is still there after a restart.
- `plugger logs pqc-scout`, or the Logs view of the Plugger dashboard: the same lines, for the runs since the container started.

The run log names hostnames and addresses. Do not post it in a public place.

On a large estate the per-workload and per-target lines add up; `DETAILED_LOG=false` leaves them out and keeps the summary lines. A detailed log is capped at 100,000 lines per run.

## Safety

- `DRY_RUN=true` is the default. The first real write needs a deliberate configuration change.
- A workload label update replaces the whole label list in the PCE. The plugin reads the workload again right before the write, sends the full list with only the `pqc` entry swapped, then reads it back and compares. If any other label differs, it stops writing and reports the error.
- `MAX_LABEL_CHANGES` stops a run that would relabel an unexpected number of workloads. See [The change cap](#the-change-cap).
- Every write is logged with the workload, the old value, the new value and the findings behind it. **Download** in the dashboard gives you that log as JSONL. To roll a run back, set each workload's `pqc` label to the `old` value of its line (`null` means it had none).
- Uploads are untrusted input: size-limited, type-checked by content, stored under a sanitized name, never executed. pcap files are parsed by quantum-sniffer in a subprocess.
- No secrets are written to logs or reports.

## The change cap

`MAX_LABEL_CHANGES` (default 5000) is all or nothing for a run:

- A run that would change more workloads than the cap writes no workload label at all. It does not write the first 5000 and stop, and it never writes labels and takes them back. The run ends with an error that says how many workloads would have changed.
- A run at or under the cap writes all of its changes. With the default, 5000 planned changes are written and 5001 are not.
- Only changes that are ready to be written count: first labels, and changes that enough runs have confirmed. A workload whose label is already right does not count, nor does a change that still waits for another agreeing run.
- The `pqc` dimension and its five values are created before the cap is checked. After a run over the cap they exist in the PCE, but no workload carries them.
- A run over the cap is not split up or retried in parts. The next run plans the same changes and stops again, until you raise `MAX_LABEL_CHANGES` or narrow `SCOPE_LABELS`.
- In dry run nothing is written anyway; the dashboard and the run log warn that a real run would write nothing.

The first real run is where the cap matters most: every in-scope workload with a finding gets its first label then. If your scope holds more workloads than the cap, raise the cap for that run, or widen the scope in steps. On an estate you know, a cap a little above the number of in-scope workloads catches a scope that selects far more than you meant.

## API

| Route | Purpose |
|---|---|
| `GET /api/state` | Everything the dashboard shows |
| `POST /api/run` | Start a run now. `?source=ingest` reads the uploads only and probes nothing |
| `POST /api/upload?filename=NAME` | Upload a capture log, probe report or pcap as the request body |
| `GET /api/writelog` | The full write log |
| `GET /api/runlog` | The run log of the last run: `{"name", "text"}` |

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
| Nothing happens after a restart | A restart alone starts no run: the log says "No run is due" and when the next one is. Press **Run now** |
| "SCOPE_LABELS is empty: nothing is probed" | The default. Set a scope |
| "SCOPE_LABELS ... matches 0 of N workload(s)" | No workload carries those labels. The run log lists the values in use for each key you asked for |
| A workload is "not probed" | The run log gives the reason per workload. Unmanaged workloads need `PROBE_WITHOUT_PORT_DATA=true` |
| Every probe times out | The Plugger host cannot reach the workloads: routing, a firewall, or Illumio enforcement |
| "cannot read label dimensions" | The PCE is older than 22.5, or the API key has no access to label dimensions |
| "cannot create label dimension" | The API key may not create label dimensions. Create `pqc` once in the PCE console, or use a key that can |
| A change stays "waiting (1 of 2 runs)" | Working as intended: the next run that sees the workload confirms it |
| Findings under "Unmatched" | The address belongs to no workload, to more than one, or to a workload outside the scope |

## License

The plugin is Apache-2.0. The container image also contains [quantum-sniffer](https://github.com/illumio-community/quantum-sniffer) (GPL-3.0) and its dependency scapy (GPL-2.0), installed unmodified from PyPI. The plugin runs quantum-sniffer as a separate program and reads its output files; it does not import it.
