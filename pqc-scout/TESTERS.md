# PQC Scout: testers wanted

PQC Scout is a new Plugger plugin. It works out the post-quantum crypto status of each workload and writes it to the PCE as a label in a custom dimension, `pqc`, so the status can be used in traffic queries, map grouping and policy scopes. The [README](README.md) describes it in full.

It is published as a **preview**. It passes 69 tests against a simulated PCE and real quantum-sniffer output, but it has not yet run against a live PCE with real listeners. A lab PCE with simulated workloads cannot answer a probe, so this needs people with a real environment.

## What you need

- A PCE that supports custom label dimensions, with workloads that really serve TLS, SSH or IKE.
- Plugger on a host that can reach those ports. Probes leave from the Plugger host; in an enforced network it needs a rule to the probed ports.
- Approval to probe the workloads you pick. Each probed port receives one or more normal TLS, SSH or IKE handshakes, each dropped once the server has answered; with a `POLICY` other than `none` the prober tests the post-quantum groups one by one. They show up as flows from the Plugger host.

No Vulnerability Maps license is needed.

## What to do

1. Install the plugin and open its dashboard at `/plugins/pqc-scout/ui/`.

   ```bash
   plugger install pqc-scout
   ```

2. Set `SCOPE_LABELS` to a handful of test workloads, for example `env=test,app=payments`. Leave `DRY_RUN` on. Either open the plugin's page in the Plugger dashboard, change the value under Configuration and press Save & Restart, or run (Plugger 0.15.14 or later):

   ```bash
   plugger config pqc-scout SCOPE_LABELS='env=test,app=payments' --restart
   ```

3. Press **Run now** and read the planned label changes. This is a dry run: nothing is written to the PCE.
   **Run log** in the same dashboard says line by line what the run looked at: which workloads were in scope, which ports were probed or why not, what each probe returned, and which label would follow. If nothing happens, the reason is in there.
4. Cannot probe? Upload a pcap or a quantum-sniffer capture in the dashboard and press **Process uploads now**.
5. If the plan looks right and you may relabel those workloads, set `DRY_RUN` to `false` and run once more. The plugin creates the `pqc` dimension and its five values, then writes the labels.

A dry run on its own is already useful. Step 5 is optional.

## What to send back

- Did the status per workload match what you know about those services?
- Which probes got no answer (listed under *Last run* in the dashboard), and can the Plugger host reach those ports?
- With dry run off: was the `pqc` dimension created, and did every other label on the workloads stay as it was?
- Your PCE version, whether the workloads are managed or unmanaged, and any error the dashboard shows.

[Open an issue](https://github.com/illumio-community/illumio-plugger/issues/new?title=pqc-scout%20test%20report) with `pqc-scout` in the title. A short report is fine:

```text
PCE version:
Plugger version:
Workloads in scope (count, managed/unmanaged):
Sources used: probe / pcap upload / quantum-sniffer capture
Dry run result: statuses plausible? yes / no, details
Probes without an answer:
Real write (optional): dimension created? other labels unchanged?
Errors or surprises:
```

Please leave hostnames, addresses and anything else you would not post publicly out of the report.

The run log (**Run log**, then **Download** in the plugin dashboard) answers most of our follow-up questions, but it names hostnames and addresses. Do not attach it to a public issue as it is: send it to us directly, or replace the names first.

## Not verified on a live PCE yet

- Creating the label dimension through the API, and whether a typical API key is allowed to.
- Writing a workload label and reading it back.
- Reading listening ports from the workload list (the plugin falls back to one read per workload).
- Probing through an enforced network.

## What keeps a test safe

- Out of the box the plugin probes nothing and writes nothing. Probing starts when you set a scope; writing starts when you turn dry run off.
- It writes only the `pqc` dimension. Every write sends the workload's full label set with one entry swapped, then reads it back; if any other label differs, writing stops.
- A run that would relabel more than `MAX_LABEL_CHANGES` workloads (default 5000) writes nothing at all, not the first 5000. For a test, set it just above the number of workloads you expect to label.
- Every write is logged with the previous value. The log downloads from the dashboard; to undo a run, set each workload's `pqc` label back to the `old` value of its line.

To remove the plugin afterwards: `plugger uninstall pqc-scout`. Labels it wrote stay on the workloads until you remove them in the PCE.
