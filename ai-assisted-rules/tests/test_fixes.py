"""ai-assisted-rules: WinRM counts as a risky service; breach radius stops at 5 hops.

Run from the repo root:
    python -m pytest ai-assisted-rules/tests
or, without pytest:
    python ai-assisted-rules/tests/test_fixes.py
"""

import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

# main.py imports the illumio SDK at module level. The functions under test do
# not use it, so a placeholder is enough where the SDK is not installed.
try:
    import illumio  # noqa: F401
    import illumio.explorer  # noqa: F401
except ImportError:
    _illumio = types.ModuleType("illumio")
    _illumio.PolicyComputeEngine = object
    _explorer = types.ModuleType("illumio.explorer")
    _explorer.TrafficQuery = object
    _illumio.explorer = _explorer
    sys.modules["illumio"] = _illumio
    sys.modules["illumio.explorer"] = _explorer

import main  # noqa: E402


def test_winrm_is_risky():
    assert main.is_risky_service(5985, "tcp")[0] is True
    assert main.is_risky_service(5986, "tcp")[0] is True
    assert main.is_risky_service(5985, "udp")[0] is False


def test_other_risk_flags_unchanged():
    assert main.is_risky_service(445, "tcp")[0] is True
    assert main.is_risky_service(3389, "tcp")[0] is True
    assert main.is_risky_service(23, "tcp")[0] is True
    assert main.is_risky_service(443, "tcp")[0] is False
    assert main.is_risky_service(1433, "tcp")[0] is False


def _chain(n):
    """a0 -> a1 -> ... -> an, one blocked pair per link."""
    return [{"src_group": f"a{i}|prod", "dst_group": f"a{i + 1}|prod",
             "services": [("443/6", 10)], "total_connections": 10} for i in range(n)]


def test_breach_radius_stops_at_five_hops():
    result = main.compute_breach_radius("a0|prod", _chain(8), [], [])
    assert result["max_depth"] == 5
    assert result["total_reachable"] == 5
    assert "a5|prod" in result["reachable"]
    assert "a6|prod" not in result["reachable"]


def test_breach_radius_short_chain():
    result = main.compute_breach_radius("a0|prod", _chain(2), [], [])
    assert result["max_depth"] == 2
    assert sorted(result["reachable"]) == ["a1|prod", "a2|prod"]


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("ok:", name)
