"""rule-scheduler: failed PCE calls show up in /api/status; the real interval is reported.

Run from the repo root:
    python -m pytest rule-scheduler/tests
"""

import importlib.util
import json
import os
import sys
import types

HERE = os.path.dirname(__file__)
MAIN = os.path.join(HERE, "..", "main.py")

try:
    import illumio  # noqa: F401
except ImportError:  # the PCE client is faked in these tests
    sys.modules["illumio"] = types.SimpleNamespace(PolicyComputeEngine=object)


def load_main(**env):
    """Import main.py as a fresh module with the given environment."""
    saved = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        spec = importlib.util.spec_from_file_location("rule_scheduler_main", MAIN)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


class FakeResponse:
    def __init__(self, status_code, body=None, text=""):
        self.status_code = status_code
        self._body = body
        self.text = text

    def json(self):
        return self._body


class FakePCE:
    """get/put/post answer with the configured status codes and record the calls."""

    def __init__(self, get=200, put=204, post=201, enabled=False):
        self.codes = {"get": get, "put": put, "post": post}
        self.enabled = enabled
        self.calls = []

    def get(self, href):
        self.calls.append(("GET", href))
        return FakeResponse(self.codes["get"], {"name": "rs", "enabled": self.enabled})

    def put(self, href, json=None):
        self.calls.append(("PUT", href, json))
        return FakeResponse(self.codes["put"])

    def post(self, path, json=None):
        self.calls.append(("POST", path, json))
        return FakeResponse(self.codes["post"], text="nope")


HREF = "/orgs/1/sec_policy/draft/rule_sets/7"
ALWAYS = {"name": "always", "enabled": True, "targets": [HREF], "target_type": "ruleset",
          "days": ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
          "start_time": "00:00", "end_time": "23:59",
          "action_in_window": "enable", "action_outside": "enable"}


def test_check_interval_is_reported():
    assert load_main(CHECK_INTERVAL="300").app_state["check_interval"] == 300
    saved = os.environ.pop("CHECK_INTERVAL", None)
    try:
        assert load_main().app_state["check_interval"] == 120
    finally:
        if saved is not None:
            os.environ["CHECK_INTERVAL"] = saved


def test_apply_schedule_collects_failures():
    m = load_main()
    for pce, expected in (
        (FakePCE(get=500), "GET " + HREF + ": HTTP 500"),
        (FakePCE(put=406), "PUT " + HREF + ": HTTP 406"),
        (FakePCE(post=500), "provision " + HREF + ": HTTP 500"),
    ):
        errors = []
        m.apply_schedule(pce, ALWAYS, True, errors)
        assert errors == [expected]

    errors = []
    changes = m.apply_schedule(FakePCE(), ALWAYS, True, errors)
    assert errors == [] and len(changes) == 1 and changes[0]["action"] == "enabled"


def test_run_check_sets_error_and_pce_status():
    env = {"SCHEDULES_YAML": "/nonexistent/schedules.yaml", "SCHEDULES_FILE": "/nonexistent/schedules.json",
           "SCHEDULES": json.dumps([ALWAYS])}
    m = load_main(**env)
    saved = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        m.run_check(FakePCE(get=503))
        assert m.app_state["pce_status"] == "error"
        assert "HTTP 503" in m.app_state["error"]

        m.run_check(FakePCE())
        assert m.app_state["pce_status"] == "connected"
        assert m.app_state["error"] is None
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
