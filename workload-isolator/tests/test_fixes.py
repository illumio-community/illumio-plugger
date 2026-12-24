"""workload-isolator: state survives a restart, unknown methods fall back, token header.

Run from the repo root:
    python -m pytest workload-isolator/tests
"""

import importlib.util
import os
import sys
import tempfile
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
        spec = importlib.util.spec_from_file_location("workload_isolator_main", MAIN)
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
    def __init__(self, status_code=200, body=None):
        self.status_code = status_code
        self._body = body

    def json(self):
        return self._body


class FakePCE:
    def __init__(self, workload):
        self.workload = workload
        self.puts = []

    def get(self, path, params=None):
        if path == self.workload["href"]:
            return FakeResponse(200, self.workload)
        return FakeResponse(200, [self.workload])

    def put(self, href, json=None):
        self.puts.append((href, json))
        return FakeResponse(204)


HREF = "/orgs/1/workloads/abc"
WORKLOAD = {"href": HREF, "hostname": "web01", "enforcement_mode": "visibility_only",
            "interfaces": [{"address": "10.0.0.5"}], "labels": []}


def test_isolation_survives_restart_and_release_restores_mode():
    with tempfile.TemporaryDirectory() as tmp:
        state_file = os.path.join(tmp, "state.json")

        first = load_main(STATE_FILE=state_file)
        pce = FakePCE(dict(WORKLOAD))
        result = first.isolate_workload(pce, "web01", "test", "pytest", ttl=3600)
        assert result["status"] == "isolated"
        assert pce.puts == [(HREF, {"enforcement_mode": "full"})]
        assert os.path.isfile(state_file)

        # "restart": a fresh module knows nothing until it loads the state file
        second = load_main(STATE_FILE=state_file)
        assert second.isolated_workloads == {}
        second.load_state()
        assert HREF in second.isolated_workloads
        record = second.isolated_workloads[HREF]
        assert record["previous_mode"] == "visibility_only"
        assert record["auto_release_at"]
        assert [e["action"] for e in second.audit_log] == ["isolate"]

        pce2 = FakePCE(dict(WORKLOAD, enforcement_mode="full"))
        released = second.release_workload(pce2, HREF, reason="done")
        assert released["status"] == "released"
        assert pce2.puts == [(HREF, {"enforcement_mode": "visibility_only"})]

        third = load_main(STATE_FILE=state_file)
        third.load_state()
        assert third.isolated_workloads == {}
        assert [e["action"] for e in third.audit_log] == ["isolate", "release"]


def test_load_state_ignores_missing_and_broken_files():
    with tempfile.TemporaryDirectory() as tmp:
        state_file = os.path.join(tmp, "state.json")
        m = load_main(STATE_FILE=state_file)
        m.load_state()  # no file
        assert m.isolated_workloads == {} and m.audit_log == []
        with open(state_file, "w") as f:
            f.write("{not json")
        m.load_state()
        assert m.isolated_workloads == {} and m.audit_log == []


def test_dry_run_changes_nothing():
    with tempfile.TemporaryDirectory() as tmp:
        m = load_main(STATE_FILE=os.path.join(tmp, "state.json"))
        pce = FakePCE(dict(WORKLOAD))
        result = m.isolate_workload(pce, "web01", "test", "pytest", ttl=0, dry_run=True)
        assert result["status"] == "dry_run"
        assert pce.puts == []
        assert m.isolated_workloads == {}


def test_unknown_isolation_method_falls_back_to_enforcement():
    assert load_main(ISOLATION_METHOD="deny_rule").ISOLATION_METHOD == "enforcement"
    assert load_main(ISOLATION_METHOD="Enforcement").ISOLATION_METHOD == "enforcement"


def _handler(module, headers, path="/api/state"):
    handler = object.__new__(module.IsolatorHandler)
    handler.headers = headers
    handler.path = path
    return handler


def test_token_is_accepted_from_all_three_places():
    m = load_main(AUTH_TOKEN="s3cret")
    assert m.IsolatorHandler._check_auth(_handler(m, {"Authorization": "Bearer s3cret"}))
    assert m.IsolatorHandler._check_auth(_handler(m, {"X-Auth-Token": "s3cret"}))
    assert m.IsolatorHandler._check_auth(_handler(m, {}, "/api/state?token=s3cret"))
    assert not m.IsolatorHandler._check_auth(_handler(m, {"X-Auth-Token": "wrong"}))
    assert not m.IsolatorHandler._check_auth(_handler(m, {}))


def test_no_token_configured_means_open():
    m = load_main(AUTH_TOKEN="")
    assert m.IsolatorHandler._check_auth(_handler(m, {}))
