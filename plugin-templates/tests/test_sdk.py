"""Unit tests for plugger_sdk helpers (no PCE, no network).

Run from the repo root:
    python -m pytest plugin-templates/tests
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import plugger_sdk  # noqa: E402
from plugger_sdk import Plugin, describe_error  # noqa: E402


class IllumioApiException(Exception):
    """Mimics illumio.exceptions.IllumioApiException: raised with no args."""


def _chained():
    try:
        try:
            raise ConnectionError("Connection refused")
        except ConnectionError as inner:
            raise RuntimeError("HTTPSConnectionPool(host='pce'): Max retries exceeded") from inner
    except RuntimeError as e:
        try:
            raise IllumioApiException() from e
        except IllumioApiException as outer:
            return outer


def test_describe_error_unwraps_cause_chain():
    text = describe_error(_chained())
    assert text.startswith("IllumioApiException <- RuntimeError: HTTPSConnectionPool")
    assert text.endswith("<- ConnectionError: Connection refused")


def test_describe_error_plain():
    assert describe_error(ValueError("bad")) == "ValueError: bad"
    assert describe_error(IllumioApiException()) == "IllumioApiException"


def test_describe_error_implicit_context_and_suppressed():
    try:
        try:
            raise KeyError("k")
        except KeyError:
            raise ValueError("v")  # implicit __context__
    except ValueError as e:
        assert describe_error(e) == "ValueError: v <- KeyError: 'k'"
    try:
        try:
            raise KeyError("k")
        except KeyError:
            raise ValueError("v") from None  # suppressed
    except ValueError as e:
        assert describe_error(e) == "ValueError: v"


@pytest.fixture
def app(monkeypatch):
    sleeps = []
    monkeypatch.setattr(plugger_sdk.time, "sleep", lambda s: sleeps.append(s))
    plugin = Plugin("test-plugin")
    plugin._sleeps = sleeps
    return plugin


def test_retry_succeeds_after_transient_failures(app, caplog):
    calls = {"n": 0}

    def flaky():
        calls["n"] += 1
        if calls["n"] < 3:
            raise IllumioApiException() from RuntimeError("429 Too Many Requests")
        return "flows"

    with caplog.at_level("WARNING"):
        assert app.retry(flaky, attempts=3, delay=5, what="Traffic query") == "flows"
    assert calls["n"] == 3
    assert app._sleeps == [5, 10]  # exponential backoff
    msgs = [r.getMessage() for r in caplog.records]
    assert len(msgs) == 2
    assert "attempt 1/3" in msgs[0] and "429 Too Many Requests" in msgs[0]


def test_retry_reraises_last_error(app):
    calls = {"n": 0}

    def broken():
        calls["n"] += 1
        raise IllumioApiException() from RuntimeError("boom")

    with pytest.raises(IllumioApiException) as ei:
        app.retry(broken, attempts=3, delay=1)
    assert calls["n"] == 3
    assert app._sleeps == [1, 2]
    assert "boom" in describe_error(ei.value)


def test_retry_only_catches_listed_exceptions(app):
    def typed():
        raise KeyError("not retried")

    with pytest.raises(KeyError):
        app.retry(typed, attempts=3, exceptions=(ValueError,))
    assert app._sleeps == []


def test_pce_tls_skip_verify_is_honoured(app, monkeypatch):
    """Regression for issue #58: the env var must decide verification."""
    captured = {}

    class FakePCE:
        base_url = "https://pce:8443/api/v2"

        def __init__(self, **kw):
            pass

        def set_credentials(self, username, password):
            pass

        def set_tls_settings(self, verify):
            captured["verify"] = verify

    import types
    fake_illumio = types.ModuleType("illumio")
    fake_illumio.PolicyComputeEngine = FakePCE
    monkeypatch.setitem(sys.modules, "illumio", fake_illumio)
    for var, val in {"PCE_HOST": "pce", "PCE_API_KEY": "k", "PCE_API_SECRET": "s"}.items():
        monkeypatch.setenv(var, val)

    monkeypatch.setenv("PCE_TLS_SKIP_VERIFY", "false")
    app._pce = None
    app.pce
    assert captured["verify"] is True

    monkeypatch.setenv("PCE_TLS_SKIP_VERIFY", "true")
    app._pce = None
    app.pce
    assert captured["verify"] is False

    monkeypatch.delenv("PCE_TLS_SKIP_VERIFY")
    app._pce = None
    app.pce
    assert captured["verify"] is False  # default stays "skip" for lab PCEs
