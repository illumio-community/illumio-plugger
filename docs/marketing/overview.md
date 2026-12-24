# Plugger — Plugin Framework for Illumio PCE

**An Illumio community project, created by Alex Goller, Illumio Solutions Architect**
GitHub: https://github.com/illumio-community/illumio-plugger | Portal: https://illumio-community.github.io/illumio-plugger/

---

## The Problem

Illumio PCE handles segmentation well. But every deployment generates a list of adjacent requirements: export policy as firewall rules, quarantine a compromised workload from an EDR alert, generate a posture score for auditors, keep CMDB attributes in sync with labels, analyze which applications break if a shared service goes down.

Building these as standalone scripts works once. It doesn't scale — credentials scattered across hosts, no restart logic, no observability, no upgrade path.

---

## The Solution

Plugger is the **agent-native Illumio plugin framework**: it is designed to be built and operated by AI coding agents. Plugins are scaffolded and authored by agents such as Claude Code via the `build-plugin` skill, the dashboard, HTTP APIs and reporting bus are all drivable by an agent, and the Python SDK keeps a working plugin to roughly 50 lines.

Plugger is an open-source Go CLI that manages PCE extensions as Docker containers. It handles the operational boilerplate so each plugin can focus on its function:

- Install plugins from a registry, a local file, a URL, or a container image
- Three scheduling modes: daemon (continuous), cron (periodic), event (webhook-triggered)
- Auto-restart with exponential backoff; HTTP health checks
- Unified web dashboard at `http://localhost:8800` — all plugin UIs proxied under one port
- PCE credentials injected at runtime; never baked into images
- Plugin scaffolding in Go, Python, Shell, or JavaScript

---

## How It Works

```
Step 1: Install
  brew install illumio-community/tap/plugger     # macOS; .deb, .rpm and binaries are on the releases page

Step 2: Initialize
  plugger init          # creates ~/.plugger/config.yaml with PCE connection

Step 3: Install and run
  plugger install ai-security-report
  plugger run           # starts all installed plugins; dashboard at :8800
```

---

## Plugin Reference (34 plugins)

> Plugins marked **preview** or **example** in the registry may not have been tested against a live PCE or the target integration. The portal shows the maturity of each.

### Monitoring & Visibility

| Plugin | Description | Mode |
|--------|-------------|------|
| pce-health-monitor | Real-time PCE health dashboard — endpoint checks, CPU/memory/disk | Daemon + UI |
| traffic-reporter | Interactive traffic flow analysis — top talkers, blocked flows, Sankey diagram | Daemon + UI |
| policy-diff | Git-like policy change tracker — field-level diffs, user attribution, audit trail | Daemon + UI |
| pce-events | Real-time PCE event fan-out — Slack, Teams, PagerDuty, Email, 15+ outputs | Daemon + UI |
| ven-fleet-manager | VEN fleet visibility — enforcement progress, compatibility, version distribution, upgrade readiness | Daemon + UI |
| pce-expiry-watch | Warns before PCE service accounts, pairing keys, license, or TLS certificate expire — daily checks publish to the reporting bus | Cron |
| stale-workloads | Find offline, unresponsive, and traffic-silent workloads — with optional cleanup | Daemon + UI |
| network-discovery | Scan traffic for bare IPs, reverse-DNS, create unmanaged workloads | Daemon + UI |
| pqc-scout | Post-quantum crypto status per workload — probes TLS/SSH/IKE listeners with quantum-sniffer or ingests its captures, writes a custom `pqc` label (dry run by default) | Daemon + UI |

### AI & Security Analysis

| Plugin | Description | Mode |
|--------|-------------|------|
| ai-security-report | AI-powered security posture scoring across 10 categories — NIST/PCI mapping, heatmap, roadmap | Daemon + UI |
| ai-assisted-rules | Policy advisor — blocked traffic analysis, tiered rule generation, label gap detection, LLM recommendations | Daemon + UI |
| pce-posture-report | Enforcement coverage, label coverage, policy rules scoring — HTML+JSON output | Cron |
| app-dependency-intel | Application dependency graph — blast radius, SPOF detection, resiliency scoring, D3.js visualization | Daemon + UI |
| vmaps-handler | Import vulnerability scans into PCE vmaps — Nessus, Qualys, Tenable, Rapid7 (Qualys-compatible export) | Daemon + UI |

### Policy Management

| Plugin | Description | Mode |
|--------|-------------|------|
| policy-resolver | Resolve label-based policy to IP-level firewall rules — JSON export, searchable dashboard | Daemon + UI |
| usage-explorer | Where and how every label, label group, service and IP list is used — workloads, rules with numbers, boundaries, pairing profiles, unused objects | Daemon + UI |
| rule-hit-count | Per-rule hit counts from the PCE's Rule Hit Count report — never-hit / idle / active rules, per-day history beyond the PCE's 90 days, rule-set breakdown, digest to outputs | Daemon + UI |
| rule-scheduler | Time-based rule scheduling — business hours, maintenance windows, weekend lockdowns | Daemon + UI |
| workload-isolator | Webhook-triggered workload quarantine — EDR/SOAR integration, TTL auto-release, audit trail | Daemon + UI |
| policy-gitops | Policy-as-code — sync rulesets/IP lists/services as YAML to Git with drift detection | Daemon + UI |
| policy-workflow | Approval workflow engine — multi-stage pipelines, Slack/ServiceNow integration, audit log | Daemon + UI |
| policy-backup | Snapshot PCE policy objects and workload inventory to versioned JSON backups, diff over time, restore to draft with guarded preview | Daemon + UI |

### Integrations

| Plugin | Description | Mode |
|--------|-------------|------|
| palo-alto-dag-sync | Sync Illumio labels to Palo Alto Dynamic Address Groups via PAN-OS XML API | Daemon + UI |
| ztna-sync | Sync workloads to ZTNA apps — Zscaler ZPA, Netskope NPA, Cloudflare Access, Cisco Secure Access | Daemon + UI |
| infoblox-ipam-sync | Bi-directional sync between Illumio labels and Infoblox extensible attributes | Daemon + UI |
| remedy-cmdb-sync | Sync BMC Helix/Remedy CMDB CIs to Illumio labels — analytics mode for feasibility testing | Daemon + UI |
| ad-label-sync | Discover AD computers via LDAP, map OU/group/location attributes to Illumio labels | Daemon + UI |
| fortigate-sync | Sync to FortiGate via RSSO + REST API | Daemon + UI |
| vcenter-sync | Bi-directional VMware vCenter sync | Daemon + UI |
| dragos-sync | Sync OT/ICS asset inventory from the Dragos Platform to labeled unmanaged workloads | Daemon + UI |
| nozomi-sync | Sync OT/ICS/IoT asset inventory from Nozomi Networks (Vantage or Guardian) to labeled unmanaged workloads | Daemon + UI |
| meraki-sync | Import Cisco Meraki clients as labeled unmanaged workloads for IoT/BYOD/branch visibility (dry-run by default) | Daemon + UI |
| ise-sync | Mirror Cisco ISE TrustSec context (SGTs and host IP-SGT mappings) into Illumio as labels and unmanaged workloads (read-only on ISE, dry-run by default) | Daemon + UI |
| flowpilot | Collect NetFlow/IPFIX/sFlow/text flows to the PCE with an ingestion-health dashboard and silent-exporter alerts (preview) | Daemon + UI |

---

## Selected Use Cases

**Incident Response Automation**
CrowdStrike detects a compromise. SOAR calls the Workload Isolator webhook. Illumio flips the workload into selective enforcement. Lateral movement is blocked in seconds, before the analyst finishes reading the alert.

**Audit Readiness**
Run ai-security-report for a scored posture summary mapped to NIST CSF and PCI-DSS controls. Run policy-resolver to produce concrete IP-level firewall rules from your label-based policy. Export both before an audit engagement.

**Change Impact Analysis**
Before a maintenance window or infrastructure change, run app-dependency-intel to see which applications depend on the target service, what the blast radius looks like, and whether any compliance boundaries are crossed.

**Multi-Team Policy Governance**
Use policy-gitops to store rulesets as YAML in Git. Changes go through pull requests with traffic evidence gates — a rule only provisions if observed traffic supports it. Security team reviews, network team reviews, audit trail is automatic.

**VEN Fleet Operations**
Use ven-fleet-manager to see which VENs are candidates for enforcement progression, which are on outdated versions, and which have compatibility issues before a PCE upgrade. Replaces ad hoc API queries with a persistent fleet dashboard.

---

## Building Custom Plugins

```bash
plugger create -t python my-plugin   # scaffold a Python plugin
plugger create -t go my-plugin       # scaffold a Go plugin with Illumio SDK
```

Plugins are standard Docker containers with a `plugin.yaml` manifest. Publish to any registry.json URL — teams install with `plugger install <name>`.

---

## Links

| Resource | URL |
|----------|-----|
| GitHub | https://github.com/illumio-community/illumio-plugger |
| Plugin Portal | https://illumio-community.github.io/illumio-plugger/ |
| Policy GitOps | https://github.com/alexgoller/illumio-policy-gitops |
| Documentation | https://github.com/illumio-community/illumio-plugger/tree/main/docs |

---

*Plugger is an open-source Illumio community project, created by Alex Goller.*
*Apache-2.0 License — contributions welcome.*
