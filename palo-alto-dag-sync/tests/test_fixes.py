"""Sync counting (0.1.2). Run from the plugin directory:  python -m pytest tests/ -q"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import main  # noqa: E402  (the poller and the HTTP server only start under main())

ENV_PROD = "/orgs/1/labels/1"


class Resp:
    status_code = 200

    def __init__(self, data):
        self._data = data

    def json(self):
        return self._data


class FakePCE:
    def __init__(self, workloads):
        self.workloads = workloads

    def get(self, path, params=None):
        if path == "/labels":
            return Resp([{"href": ENV_PROD, "key": "env", "value": "prod"}])
        return Resp(self.workloads)


def workload(*addresses, online=True):
    return {"online": online, "labels": [{"href": ENV_PROD}],
            "interfaces": [{"address": a} for a in addresses]}


def test_workloads_synced_counts_workloads_not_addresses(monkeypatch):
    monkeypatch.delenv("PALO_HOST", raising=False)      # dry run: no PAN-OS call
    monkeypatch.setattr(main, "label_cache", {})
    main.run_sync(FakePCE([
        workload("10.0.0.1", "10.0.0.2", "127.0.0.1"),  # two usable addresses: one workload
        workload("10.0.0.3"),
        workload("169.254.1.1"),                        # no usable address: not counted
        workload("10.0.0.4", online=False),             # offline: skipped
    ]))
    assert main.sync_state["workloads_synced"] == 2
    assert main.sync_state["ips_registered"] == 3
    assert main.sync_state["tag_summary"] == {"illumio-env-prod": 3}
