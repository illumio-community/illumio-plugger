"""ai-security-report: historical reports are found by ISO timestamp, and the
published report uses the keys a report really has.

Run from the repo root:
    python -m pytest ai-security-report/tests
or, without pytest:
    python ai-security-report/tests/test_fixes.py
"""

import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

# main.py imports the illumio SDK and the LLM helper at module level. The
# functions under test use neither, so placeholders are enough where the
# packages are not installed.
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


def _saved_stamp(timestamp):
    """The stamp save_report() puts in the file name for this report timestamp."""
    return timestamp.replace(":", "").replace("-", "").split(".")[0].replace("T", "_")


def test_iso_timestamp_maps_to_file_stamp():
    iso = "2026-12-24T10:11:12.123456+00:00"
    assert main.report_file_stamp(iso) == "20261224_101112"
    assert main.report_file_stamp(iso) == _saved_stamp(iso)


def test_iso_timestamp_without_microseconds():
    iso = "2026-12-24T10:11:12+00:00"
    assert main.report_file_stamp(iso) == _saved_stamp(iso)


def test_file_name_fragment_is_unchanged():
    assert main.report_file_stamp("20261224_101112") == "20261224_101112"
    assert main.report_file_stamp("20261224") == "20261224"


def _report():
    return {
        "overall_score": 62, "overall_grade": "D", "scan_duration_seconds": 12.4,
        "data_summary": {"total_workloads": 240},
        "sections": {
            "label_hygiene": {"title": "Label Hygiene", "score": 40,
                              "severity_counts": {"high": 2, "medium": 1, "info": 3}},
            "agent_health": {"title": "Agent Health", "score": 95,
                             "severity_counts": {"low": 1}},
        },
    }


def test_published_report_counts_workloads():
    body = "\n".join(main.report_publish_lines(_report()))
    assert "240 workloads analyzed" in body


def test_published_report_lists_weak_sections_only():
    body = "\n".join(main.report_publish_lines(_report()))
    assert "Areas needing attention" in body
    assert "- Label Hygiene: 40/100 (3 findings)" in body
    assert "Agent Health" not in body


def test_published_report_without_weak_sections():
    report = _report()
    report["sections"]["label_hygiene"]["score"] = 90
    body = "\n".join(main.report_publish_lines(report))
    assert "Areas needing attention" not in body


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("ok:", name)
