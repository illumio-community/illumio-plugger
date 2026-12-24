"""ven-fleet-manager: numeric version comparison, filters, prompt scan requests.

Run from the repo root:
    python -m pytest ven-fleet-manager/tests
"""

import importlib.util
import os
import sys
import types

HERE = os.path.dirname(__file__)
MAIN = os.path.join(HERE, "..", "main.py")

try:
    import illumio  # noqa: F401
except ImportError:  # the PCE client is not used in these tests
    sys.modules["illumio"] = types.SimpleNamespace(PolicyComputeEngine=object)

spec = importlib.util.spec_from_file_location("ven_fleet_manager_main", MAIN)
main = importlib.util.module_from_spec(spec)
spec.loader.exec_module(main)


def workload(name, version, mode="idle"):
    return {"hostname": name, "href": "/orgs/1/workloads/" + name, "online": True, "managed": True,
            "enforcement_mode": mode, "agent": {"status": {"agent_version": version}}}


def test_version_key_compares_numbers_not_strings():
    versions = ["9.1.0", "22.5.9", "22.5.10", "21.2.4-1234"]
    assert max(versions, key=main.version_key) == "22.5.10"
    assert min(versions, key=main.version_key) == "9.1.0"
    assert main.version_key("22.5.30-9903") == (22, 5, 30, 9903)
    assert main.version_key("") == ()


def test_fleet_target_oldest_and_newest_are_numeric():
    fleet = main.analyze_fleet([workload("a", "9.1.0"), workload("b", "22.5.9"),
                                workload("c", "22.5.10"), workload("d", "22.5.10")], [])
    assert fleet["versions"]["target"] == "22.5.10"
    assert fleet["versions"]["newest"] == "22.5.10"
    assert fleet["versions"]["oldest"] == "9.1.0"
    assert fleet["versions"]["on_target"] == 2


def test_idle_filters():
    fleet = {"progression": {"idle_compat_pass": ["p"], "idle_compat_fail": ["f"], "idle_compat_unknown": ["u"]}}
    assert main.FILTER_MAP["idle_compat_pass"](fleet) == ["p"]
    assert main.FILTER_MAP["idle_compat_unknown"](fleet) == ["u"]
    assert main.FILTER_MAP["idle_no_known_issues"](fleet) == ["p", "u"]
    assert main.FILTER_MAP["idle_all"](fleet) == ["p", "f", "u"]


def test_request_scan_wakes_the_poller():
    main.scan_event.clear()
    main.request_scan()
    assert main.scan_event.is_set()
    assert main.fleet_state["scan_requested"] is True
    main.scan_event.clear()
    main.fleet_state["scan_requested"] = False
