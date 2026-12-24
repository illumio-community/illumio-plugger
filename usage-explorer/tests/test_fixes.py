"""usage-explorer: no "pending delete" when draft policy is not indexed.

Run from the repo root:
    python -m pytest usage-explorer/tests
"""

import importlib.util
import os
import sys

HERE = os.path.dirname(__file__)
PLUGIN_DIR = os.path.join(HERE, "..")
sys.path.insert(0, PLUGIN_DIR)


def load_main(include_draft):
    """Import main.py as a fresh module with the given INCLUDE_DRAFT."""
    saved = os.environ.get("INCLUDE_DRAFT")
    os.environ["INCLUDE_DRAFT"] = include_draft
    try:
        spec = importlib.util.spec_from_file_location("usage_explorer_main", os.path.join(PLUGIN_DIR, "main.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        if saved is None:
            os.environ.pop("INCLUDE_DRAFT", None)
        else:
            os.environ["INCLUDE_DRAFT"] = saved


class FakeResponse:
    status_code = 200

    def __init__(self, body):
        self._body = body

    def json(self):
        return self._body


class FakePCE:
    """One IP list that exists in active (and, when asked, in draft) and is used by a rule."""

    def get(self, path, params=None):
        for pv in ("active", "draft"):
            if path == f"/sec_policy/{pv}/ip_lists":
                return FakeResponse([{"href": f"/orgs/1/sec_policy/{pv}/ip_lists/5", "name": "corp"}])
            if path == f"/sec_policy/{pv}/rule_sets":
                return FakeResponse([{
                    "href": f"/orgs/1/sec_policy/{pv}/rule_sets/9", "name": "rs", "enabled": True, "scopes": [],
                    "rules": [{"href": f"/orgs/1/sec_policy/{pv}/rule_sets/9/sec_rules/1", "enabled": True,
                               "consumers": [{"ip_list": {"href": f"/orgs/1/sec_policy/{pv}/ip_lists/5"}}],
                               "providers": [], "ingress_services": []}],
                }])
        return FakeResponse([])


def ip_list(state):
    return next(o for o in state["objects"] if o["kind"] == "ip_list")


def test_policy_state():
    m = load_main("true")
    assert m.policy_state(["draft"]) == "draft-only"
    assert m.policy_state(["active"]) == "active-only"
    assert m.policy_state(["active", "draft"]) == ""
    assert m.policy_state([]) == ""
    assert m.policy_state(["active"], include_draft=False) == ""


def test_active_only_index_does_not_report_pending_delete():
    m = load_main("false")
    assert m.PVERSIONS == ["active"]
    obj = ip_list(m.build_index(FakePCE()))
    assert obj["pversions"] == ["active"]
    assert obj["unused"] is False
    assert obj["state"] == ""


def test_with_draft_indexed_an_object_in_both_versions_has_no_state():
    m = load_main("true")
    obj = ip_list(m.build_index(FakePCE()))
    assert obj["pversions"] == ["active", "draft"]
    assert obj["state"] == ""
