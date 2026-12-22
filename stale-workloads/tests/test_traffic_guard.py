"""stale-workloads: a failed traffic query must never flag workloads as "no traffic".

Regression tests for issue #57. Run from the repo root:
    python -m pytest stale-workloads/tests
"""

import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))

os.environ.setdefault("CHECK_TRAFFIC", "true")
os.environ.setdefault("TRAFFIC_RETRIES", "3")

import plugger_sdk  # noqa: E402
plugger_sdk.Plugin.run = lambda self, port=None: None  # never start the HTTP server under test
import main  # noqa: E402


class IllumioApiException(Exception):
    pass


# Relative to the real clock: the plugin compares heartbeats with the current time.
NOW = datetime.now(timezone.utc)
ONLINE_RECENT = (NOW - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _workload(i, href_traffic=True):
    return {
        "href": f"/orgs/1/workloads/{i}",
        "hostname": f"host{i}",
        "online": True,
        "interfaces": [{"address": f"10.0.0.{i}"}],
        "agent": {"href": f"/orgs/1/agents/{i}", "status": {"last_heartbeat_on": ONLINE_RECENT}},
        "labels": [],
        "enforcement_mode": "visibility_only",
    }


class FakeResp:
    status_code = 200

    def __init__(self, data):
        self._data = data

    def json(self):
        return self._data


class FakePCE:
    def __init__(self, workloads, traffic):
        """traffic: list of flows to return, or an exception instance to raise every time."""
        self.workloads = workloads
        self.traffic = traffic
        self.traffic_calls = 0

    def get(self, path, params=None):
        assert path == "/workloads"
        return FakeResp(self.workloads)

    def get_traffic_flows_async(self, query_name, traffic_query):
        self.traffic_calls += 1
        if isinstance(self.traffic, Exception):
            raise self.traffic
        return self.traffic


def _flow(src_href, dst_href):
    return {"src": {"workload": {"href": src_href}}, "dst": {"workload": {"href": dst_href}}}


@pytest.fixture(autouse=True)
def quiet(monkeypatch):
    monkeypatch.setattr(plugger_sdk.time, "sleep", lambda s: None)
    monkeypatch.setattr(main.app, "report", lambda *a, **k: None)
    monkeypatch.setattr(main.app, "resolve_workload_labels", lambda wl: {})
    main.app.state = {}
    yield


def test_successful_query_flags_only_silent_workloads():
    wls = [_workload(1), _workload(2), _workload(3)]
    pce = FakePCE(wls, [_flow("/orgs/1/workloads/1", "/orgs/1/workloads/2")])
    main.check_stale(pce)
    st = main.app.state
    assert st["traffic_check"] == "ok"
    assert st["traffic_error"] is None
    assert [w["hostname"] for w in st["stale_workloads"]] == ["host3"]
    assert st["stale_workloads"][0]["reasons"] == ["no traffic"]
    assert st["by_reason"] == {"no": 1}


def test_failed_query_retries_and_never_flags_no_traffic(caplog):
    wls = [_workload(1), _workload(2), _workload(3)]
    try:
        raise IllumioApiException() from RuntimeError("HTTP 429: too many concurrent async queries")
    except IllumioApiException as e:
        err = e
    pce = FakePCE(wls, err)

    with caplog.at_level("WARNING"):
        main.check_stale(pce)

    st = main.app.state
    assert pce.traffic_calls == 3  # TRAFFIC_RETRIES
    assert st["traffic_check"] == "failed"
    assert "429" in st["traffic_error"]
    assert st["stale_workloads"] == []  # nothing is "no traffic" when we could not check
    assert "no" not in st["by_reason"]
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert "Traffic query failed (attempt 1/3)" in text
    assert "429" in text  # the real cause, not an empty message
    assert "skipping the 'no traffic' reason" in text


def test_traffic_check_disabled(monkeypatch):
    monkeypatch.setattr(main, "CHECK_TRAFFIC", False)
    pce = FakePCE([_workload(1)], RuntimeError("must not be called"))
    main.check_stale(pce)
    assert pce.traffic_calls == 0
    assert main.app.state["traffic_check"] == "disabled"
    assert main.app.state["stale_workloads"] == []
