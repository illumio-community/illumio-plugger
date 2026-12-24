# vCenter Sync

> **Status: Untested** — This plugin has not been validated against a live vCenter. Use analytics mode first.

Bi-directional sync between VMware vCenter and Illumio PCE. Import VMs as unmanaged workloads with labels derived from vCenter tags and folder hierarchy. Optionally push Illumio labels back as vCenter tags.

## Install

```bash
plugger install vcenter-sync \
  --env VCENTER_HOST=<vcenter-host> \
  --env VCENTER_USER=<vcenter-user> \
  --env VCENTER_PASSWORD=<vcenter-password>
```

`VCENTER_HOST`, `VCENTER_USER` and `VCENTER_PASSWORD` are required; the install fails without them.

## Why

VMware is the most common hypervisor in enterprise. Thousands of VMs that may not run VEN agents still need Illumio policy. vCenter already has organizational metadata (tags, folders) that maps naturally to Illumio labels.

## Modes

| Mode | Direction | What It Does |
|------|-----------|-------------|
| `analytics` (default) | Read-only | Discovers VMs, shows tag mapping, previews what would sync |
| `import` | vCenter → PCE | Creates unmanaged workloads for unmatched VMs + applies labels from tags/folders, updates labels on matched workloads |
| `export` | PCE → vCenter | Pushes Illumio labels as vCenter tags on matched VMs |
| `bidirectional` | Both | Import + export in one cycle |

Any other `MODE` value writes nothing and behaves like `analytics`.

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `VCENTER_HOST` | _(required)_ | vCenter Server hostname or IP |
| `VCENTER_USER` | _(required)_ | Username (e.g., `administrator@vsphere.local`) |
| `VCENTER_PASSWORD` | _(required)_ | Password |
| `VCENTER_PORT` | `443` | vCenter port for the inventory (pyVmomi) connection; the tag REST API always uses 443 |
| `VCENTER_SSL_VERIFY` | `false` | Not used by the plugin at present — the vCenter TLS certificate is never verified |
| `MODE` | `analytics` | `analytics`, `import`, `export`, `bidirectional` |
| `SYNC_INTERVAL` | `3600` | Seconds between sync cycles |
| `TAG_MAPPING` | _(default)_ | JSON: vCenter tag category → Illumio label key (replaces the default mapping) |
| `DEFAULT_TAG_MAPPING` | `true` | Not used by the plugin at present — the default mapping applies whenever `TAG_MAPPING` is empty |
| `CREATE_UNMANAGED` | `true` | Not used by the plugin at present — `import` and `bidirectional` always create unmanaged workloads for unmatched VMs |
| `FOLDER_TO_LABEL` | `false` | Derive labels from VM folder hierarchy |
| `FOLDER_MAPPING` | `{"0": "env", "1": "role"}` | JSON: folder depth → Illumio label key (used when `FOLDER_TO_LABEL=true`) |
| `VM_FILTER` | _(empty)_ | Not used by the plugin at present — all VMs are included |
| `SKIP_TEMPLATES` | `true` | Skip VM templates |
| `PCE_TLS_SKIP_VERIFY` | `true` | Skip TLS certificate verification for the PCE |

## Tag-to-Label Mapping

Default mapping (vCenter tag category → Illumio label key):

| vCenter Tag Category | Illumio Label Key |
|---------------------|-------------------|
| Application | `app` |
| Environment | `env` |
| Role | `role` |
| Location | `loc` |

Override with `TAG_MAPPING` JSON:
```bash
TAG_MAPPING='{"Business Unit": "app", "Tier": "role", "Site": "loc", "Stage": "env"}'
```

The label value is the tag name, lowercased, with spaces replaced by `-`.

## Folder-to-Label Mapping

When `FOLDER_TO_LABEL=true`, derive labels from VM folder path:

```
/Datacenter/vm/Production/WebServers/web01
                ^^^^^^^^^^  ^^^^^^^^^^
                env=production  role=webservers
```

First folder level → `env`, second level → `role`. The label value is the folder name, lowercased, with spaces replaced by `-`. Change the depth mapping with `FOLDER_MAPPING` JSON (folder depth → label key). Tag-derived labels take precedence over folder-derived ones.

## What Gets Created in Illumio

For each vCenter VM without a matching Illumio workload (in `import` or `bidirectional` mode):

```json
{
  "name": "web01",
  "hostname": "web01",
  "interfaces": [{"address": "10.0.1.5", "friendly_name": "eth0"}],
  "service_provider": "vcenter",
  "description": "Imported from vCenter: vcenter.example.com",
  "labels": [
    {"href": "/orgs/1/labels/app-payments"},
    {"href": "/orgs/1/labels/env-prod"},
    {"href": "/orgs/1/labels/role-web"}
  ]
}
```

One interface is created per discovered IP address of the VM (`eth0`, `eth1`, ...). VMs without an IP address are skipped.

## Features

- VM discovery via pyVmomi (all VMs in all datacenters; templates skipped unless `SKIP_TEMPLATES=false`)
- Tag reading via vSphere REST API (categories + tags + associations)
- Configurable tag category → label key mapping
- Folder hierarchy → label derivation
- Match engine: vCenter VMs ↔ Illumio workloads by IP/hostname
- Create unmanaged workloads for unmatched VMs
- Update labels on matched workloads when tags change
- Push Illumio labels back as vCenter tags
- Dashboard with VM inventory, tag mapping, sync results
- Analytics mode for safe preview
