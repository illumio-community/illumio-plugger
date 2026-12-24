"""nozomi-sync: a persistent HTTP 401 from Vantage must end the fetch, not loop.

Run from the repo root:
    python -m pytest nozomi-sync/tests
or, without pytest:
    python nozomi-sync/tests/test_fixes.py
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

os.environ.setdefault("NOZOMI_MODE", "vantage")
os.environ.setdefault("NOZOMI_HOST", "https://nozomi.invalid")
os.environ.setdefault("PAGE_SIZE", "2")

import plugger_sdk  # noqa: E402
plugger_sdk.Plugin.run = lambda self, port=None: None  # never start the HTTP server under test
import main  # noqa: E402


class Resp:
    def __init__(self, status_code, body=None):
        self.status_code = status_code
        self._body = body if body is not None else []
        self.text = "body"
        self.headers = {}

    def json(self):
        return self._body


class FakeSession:
    """Answers sign_in with a token and /assets with the queued responses."""

    def __init__(self, asset_responses):
        self.asset_responses = list(asset_responses)
        self.headers = {}
        self.cookies = {}
        self.sign_ins = 0
        self.asset_calls = 0

    def post(self, url, **kwargs):
        self.sign_ins += 1
        return Resp(200, {"token": "jwt"})

    def get(self, url, **kwargs):
        self.asset_calls += 1
        if self.asset_calls > 50:
            raise AssertionError("asset fetch did not stop")
        if len(self.asset_responses) > 1:
            return self.asset_responses.pop(0)
        return self.asset_responses[0]


def _client(responses):
    client = main.NozomiClient()
    client.mode = "vantage"
    client.session = FakeSession(responses)
    return client


def test_persistent_401_raises_after_one_reauth():
    client = _client([Resp(401)])
    try:
        client.get_assets()
    except RuntimeError as e:
        assert "HTTP 401" in str(e)
    else:
        raise AssertionError("expected RuntimeError")
    assert client.session.asset_calls == 2   # first try + one retry after re-auth
    assert client.session.sign_ins == 2      # initial sign-in + one re-auth


def test_expired_token_is_refreshed_once_and_fetch_continues():
    page = [{"id": "a"}, {"id": "b"}]
    client = _client([Resp(200, page), Resp(401), Resp(200, [{"id": "c"}])])
    assets = client.get_assets()
    assert [a["id"] for a in assets] == ["a", "b", "c"]
    assert client.session.sign_ins == 2


def test_each_page_may_reauth_once():
    page = [{"id": "a"}, {"id": "b"}]
    client = _client([Resp(401), Resp(200, page), Resp(401), Resp(200, [])])
    assert len(client.get_assets()) == 2
    assert client.session.sign_ins == 3


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("ok:", name)
