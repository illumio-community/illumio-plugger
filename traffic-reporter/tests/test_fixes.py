"""traffic-reporter: one bad squelch rule does not drop the rest; the panel state stays current.

Run from the repo root:
    python -m pytest traffic-reporter/tests
"""

import importlib.util
import json
import os
import sys
import types

HERE = os.path.dirname(__file__)
PLUGIN_DIR = os.path.join(HERE, "..")
sys.path.insert(0, PLUGIN_DIR)

try:
    import illumio.explorer  # noqa: F401
except ImportError:  # no traffic query is made in these tests
    sys.modules.setdefault("illumio", types.ModuleType("illumio"))
    sys.modules["illumio.explorer"] = types.SimpleNamespace(TrafficQuery=object)

import plugger_sdk  # noqa: E402

plugger_sdk.Plugin.run = lambda self, port=None: None  # main.py calls app.run() on import


def load_main(squelch_rules=""):
    """Import main.py as a fresh module with the given SQUELCH_RULES."""
    saved = os.environ.get("SQUELCH_RULES")
    os.environ["SQUELCH_RULES"] = squelch_rules
    try:
        spec = importlib.util.spec_from_file_location("traffic_reporter_main", os.path.join(PLUGIN_DIR, "main.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        if saved is None:
            os.environ.pop("SQUELCH_RULES", None)
        else:
            os.environ["SQUELCH_RULES"] = saved


class Req:
    def __init__(self, body):
        self.json = body


RULES = [
    {"type": "service", "port": 53, "proto": "udp", "label": "DNS"},
    {"type": "subnet", "cidr": "not-a-cidr", "label": "broken"},
    {"type": "hostname", "pattern": "([unclosed", "label": "broken too"},
    {"type": "decision", "value": "allowed", "label": "Hide allowed"},
]


def test_bad_rule_is_skipped_alone():
    m = load_main(json.dumps(RULES))
    assert [r["label"] for r in m.squelch_state["rules"]] == ["DNS", "Hide allowed"]
    assert [r["label"] for r in m.app.state["squelch_rules"]] == ["DNS", "Hide allowed"]


def test_invalid_json_or_wrong_shape_loads_nothing():
    assert load_main("{not json").squelch_state["rules"] == []
    assert load_main('{"type": "service"}').squelch_state["rules"] == []
    assert load_main("").squelch_state["rules"] == []


def test_panel_state_follows_add_toggle_remove():
    m = load_main(json.dumps(RULES[:1]))
    m.add_squelch(Req({"type": "ip", "pattern": "10.0.0.1", "label": "one host"}))
    assert [r["label"] for r in m.app.state["squelch_rules"]] == ["DNS", "one host"]

    m.toggle_squelch(Req({"index": 0}))
    assert m.app.state["squelch_rules"][0]["enabled"] is False

    m.remove_squelch(Req({"index": 0}))
    assert [r["label"] for r in m.app.state["squelch_rules"]] == ["one host"]
