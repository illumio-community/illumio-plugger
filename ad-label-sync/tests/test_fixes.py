"""ad-label-sync: a dry run must not write to the PCE.

Run from the repo root:
    python -m pytest ad-label-sync/tests
or, without pytest:
    python ad-label-sync/tests/test_fixes.py
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

import main  # noqa: E402


class NoWrites:
    """Stands in for the requests module: any write fails the test."""

    def post(self, *args, **kwargs):
        raise AssertionError("dry run sent a POST to the PCE")

    def put(self, *args, **kwargs):
        raise AssertionError("dry run sent a PUT to the PCE")


def _syncer():
    s = main.PCESync()
    s.label_href = {("role", "web"): "/orgs/1/labels/1", ("env", "prod"): "/orgs/1/labels/2"}
    s.label_key = {"/orgs/1/labels/1": "role", "/orgs/1/labels/2": "env"}
    return s


def _with_no_writes(fn):
    real = main.requests
    main.requests = NoWrites()
    try:
        return fn()
    finally:
        main.requests = real


def test_dry_run_does_not_create_a_missing_label():
    s = _syncer()
    wl = {"href": "/orgs/1/workloads/a", "labels": []}
    out = _with_no_writes(lambda: s.apply(wl, {"app": "payments"}, True))
    assert out == "would-apply"
    assert ("app", "payments") not in s.label_href


def test_dry_run_reports_a_change_with_existing_labels():
    s = _syncer()
    wl = {"href": "/orgs/1/workloads/a", "labels": [{"href": "/orgs/1/labels/2"}]}
    out = _with_no_writes(lambda: s.apply(wl, {"role": "web", "env": "prod"}, True))
    assert out == "would-apply"


def test_dry_run_reports_no_change_when_labels_already_match():
    s = _syncer()
    wl = {"href": "/orgs/1/workloads/a",
          "labels": [{"href": "/orgs/1/labels/1"}, {"href": "/orgs/1/labels/2"}]}
    out = _with_no_writes(lambda: s.apply(wl, {"role": "Web", "env": "prod"}, True))
    assert out == "skip-noop"


def test_nothing_to_apply_is_skipped():
    s = _syncer()
    wl = {"href": "/orgs/1/workloads/a", "labels": []}
    assert _with_no_writes(lambda: s.apply(wl, {"owner": "x"}, True)) == "skip-no-labels"


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("ok:", name)
