# Feature Proposals

Design documents for proposed plugins and capabilities. Each doc captures the problem, solution, architecture, configuration, and rationale.

## Proposed Plugins

| Plugin | Priority | Complexity | Status |
|--------|----------|-----------|--------|
| [App Dependency Map](app-dependency-map.md) | High | Medium-High | Shipped as `app-dependency-intel` |
| [Workload Isolator](workload-isolator.md) | High | Low | Shipped as `workload-isolator` |
| [Threat Feed Sync](threat-feed-sync.md) | High | Medium | Proposed |
| [VEN Fleet Manager](ven-fleet-manager.md) | High | Medium | Shipped as `ven-fleet-manager` |
| [Compliance Evidence Generator](compliance-reporter.md) | High | Medium | Proposed |
| [Label Lifecycle Manager](label-lifecycle.md) | High | Medium | Proposed |
| [Segmentation Drift Detector](segmentation-drift.md) | Medium-High | Low-Medium | Proposed |

## Build Priority

Recommended order based on impact vs effort:

1. **Workload Isolator** (shipped) — half-day build, immediate security value
2. **App Dependency Map** (shipped) — biggest demo wow-factor
3. **Threat Feed Sync** — every SOC wants this
4. **VEN Fleet Manager** (shipped) — biggest operational pain at scale
5. **Compliance Evidence Generator** — auditor-ready, replaces $100K tools
6. **Label Lifecycle Manager** — #1 adoption blocker
7. **Segmentation Drift Detector** — PCI-DSS continuous validation

## Existing Plugins

34 plugins exist today (32 built in this repository, 2 external). The current list is on the [plugin portal](https://illumio-community.github.io/illumio-plugger/) and in [`docs/portal/registry.json`](../portal/registry.json).
