"""Unit tests for rule-hit-count: CSV parsing, history bookkeeping and the
catalogue merge / classification. No PCE involved."""

import datetime as dt
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("DATA_DIR", "/tmp/rule-hit-count-tests")

import main  # noqa: E402  (app.run() is guarded by __main__)

CSV = (
    "﻿Rule HREF,Rule Name,Rule Set HREF,Rule Set Name,Rule Hit Count,Days Since Last Hit,Last Updated Timestamp,Last Updated By,Start Date,End Date\n"
    "/orgs/1/sec_policy/active/rule_sets/10/sec_rules/100,allow web,/orgs/1/sec_policy/active/rule_sets/10,Shop,1234,0,2026-11-01T10:00:00Z,alex,2026-11-04T00:00:00Z,2026-12-04T00:00:00Z\n"
    "/orgs/1/sec_policy/active/rule_sets/10/deny_rules/5,,/orgs/1/sec_policy/active/rule_sets/10,Shop,7,12,2026-11-01T10:00:00Z,alex,2026-11-04T00:00:00Z,2026-12-04T00:00:00Z\n"
    "/orgs/1/sec_policy/active/enforcement_boundaries/3,RDP boundary,,,0,-1,2026-11-01T10:00:00Z,alex,2026-11-04T00:00:00Z,2026-12-04T00:00:00Z\n"
    ",,,,,,,,,\n"
)


def test_parse_csv_normalises_rows():
    rows = main.parse_csv(CSV)
    assert [r["kind"] for r in rows] == ["allow", "deny", "boundary"]
    assert rows[0]["hits"] == 1234 and rows[0]["days_since_last_hit"] == 0
    assert rows[1]["rule_name"] == "" and rows[1]["days_since_last_hit"] == 12
    assert rows[2]["ruleset_href"] == "" and rows[2]["days_since_last_hit"] is None
    assert rows[2]["rule_name"] == "RDP boundary"


def test_parse_csv_rejects_json():
    with pytest.raises(ValueError):
        main.parse_csv('[{"foo": 1}]')


def test_kind_of():
    assert main.kind_of("/orgs/1/sec_policy/active/rule_sets/1/sec_rules/2") == "allow"
    assert main.kind_of("/orgs/1/sec_policy/active/rule_sets/1/deny_rules/2") == "deny"
    assert main.kind_of("/orgs/1/sec_policy/active/enforcement_boundaries/2") == "boundary"
    assert main.kind_of("/orgs/1/whatever") == "other"


def test_missing_days_first_run_backfills_up_to_yesterday():
    today = dt.date(2026, 12, 4)
    assert main.missing_days(None, today, 3) == ["2026-12-01", "2026-12-02", "2026-12-03"]


def test_missing_days_continues_from_last_and_caps_backfill():
    today = dt.date(2026, 12, 4)
    assert main.missing_days("2026-12-02", today, 7) == ["2026-12-03"]
    assert main.missing_days("2026-12-03", today, 7) == []
    assert main.missing_days("2026-11-01", today, 2) == ["2026-11-02", "2026-11-03"]


def test_missing_days_respects_retention_and_zero_backfill():
    today = dt.date(2026, 12, 4)
    days = main.missing_days("2026-01-01", today, 60, retention=90)
    assert days[0] == (today - dt.timedelta(days=89)).isoformat()
    assert main.missing_days(None, today, 0) == []


def test_merge_and_classify():
    catalogue = {
        "/r/1": {"rule_href": "/r/1", "kind": "allow", "ruleset_href": "/rs/1", "ruleset_name": "A", "position": 1, "note": "", "summary": "x → y : 80/tcp", "enabled": 1},
        "/r/2": {"rule_href": "/r/2", "kind": "allow", "ruleset_href": "/rs/1", "ruleset_name": "A", "position": 2, "note": "", "summary": "x → z : 443/tcp", "enabled": 1},
        "/r/3": {"rule_href": "/r/3", "kind": "deny", "ruleset_href": "/rs/1", "ruleset_name": "A", "position": 1, "note": "", "summary": "any → z : 22/tcp", "enabled": 0},
    }
    report = [
        {"rule_href": "/r/1", "rule_name": "", "ruleset_href": "/rs/1", "ruleset_name": "A", "hits": 10, "days_since_last_hit": 1, "kind": "allow"},
        {"rule_href": "/r/9", "rule_name": "gone", "ruleset_href": "/rs/9", "ruleset_name": "Deleted", "hits": 3, "days_since_last_hit": 45, "kind": "allow"},
    ]
    rules = main.merge(catalogue, report, 90)
    by = {r["rule_href"]: r for r in rules}
    assert by["/r/1"]["window_hits"] == 10 and by["/r/1"]["in_report"] == 1
    assert by["/r/2"]["window_hits"] == 0 and by["/r/2"]["in_report"] == 0
    assert by["/r/9"]["summary"].startswith("(not in the active policy")
    assert main.classify(by["/r/1"], 30) == "active"
    assert main.classify(by["/r/2"], 30) == "unused"
    assert main.classify(by["/r/3"], 30) == "disabled"
    assert main.classify(by["/r/9"], 30) == "idle"
    s = main.summarize(rules, 30)
    assert (s["rules"], s["unused"], s["idle"], s["active"], s["disabled"], s["window_hits"]) == (4, 1, 1, 1, 1, 13)
    assert s["rulesets"][0]["name"] == "A" and s["rulesets"][0]["hits"] == 10


def test_store_roundtrip(tmp_path):
    st = main.Store(str(tmp_path / "hits.db"))
    assert st.last_collected_day() is None
    st.put_day("2026-12-01", [{"rule_href": "/r/1", "hits": 5}, {"rule_href": "/r/2", "hits": 0}])
    st.put_day("2026-12-02", [{"rule_href": "/r/1", "hits": 0}, {"rule_href": "/r/2", "hits": 0}])  # zero-hit day still counts
    assert st.last_collected_day() == "2026-12-02"
    assert st.last_day() == "2026-12-01"
    assert st.collected_days()[0] == 1
    series = st.rule_series("/r/1", days=3650)
    assert series == [{"day": "2026-12-01", "hits": 5}]
    st.replace_rules([{"rule_href": "/r/1", "kind": "allow", "ruleset_href": "/rs/1", "ruleset_name": "A", "position": 1, "note": "", "summary": "s",
                       "enabled": 1, "window_hits": 5, "window_days": 90, "days_since_last_hit": 1, "in_report": 1}])
    assert st.rules()[0]["window_hits"] == 5 and st.rules()[0]["updated_at"]
    st.add_run("2026-12-02T00:00:00Z", True, "ok", 1, 5, ["2026-12-01"])
    assert st.last_runs()[0]["days_collected"] == "2026-12-01"
    st.set_meta("k", "v")
    assert st.get_meta("k") == "v"


class FakeResponse:
    def __init__(self, status_code, body=None, content=b""):
        self.status_code = status_code
        self._body = body
        self.content = content
        self.text = content.decode() if content else (str(body) if body is not None else "")

    def json(self):
        return self._body


class FakePCE:
    """Stands in for main.PCE: scripted report lifecycle + static catalogue data."""

    def __init__(self, csv_text=CSV, fail_create=False):
        self.org = "/orgs/1"
        self.created = []
        self.deleted = []
        self.polls = 0
        self.csv_text = csv_text
        self.fail_create = fail_create
        self.data = {
            "/sec_policy/active/label_groups": [{"href": "/orgs/1/sec_policy/active/label_groups/1", "name": "DB tier"}],
            "/sec_policy/active/ip_lists": [{"href": "/orgs/1/sec_policy/active/ip_lists/1", "name": "Corp"}],
            "/sec_policy/active/services": [{"href": "/orgs/1/sec_policy/active/services/1", "name": "HTTPS"}],
            "/sec_policy/active/rule_sets": [{
                "href": "/orgs/1/sec_policy/active/rule_sets/10", "name": "Shop", "enabled": True,
                "rules": [{"href": "/orgs/1/sec_policy/active/rule_sets/10/sec_rules/100", "enabled": True, "description": "web in",
                           "consumers": [{"ip_list": {"href": "/orgs/1/sec_policy/active/ip_lists/1"}}],
                           "providers": [{"label": {"href": "/orgs/1/labels/7"}}],
                           "ingress_services": [{"href": "/orgs/1/sec_policy/active/services/1"}, {"port": 8080, "proto": 6}]},
                          {"href": "/orgs/1/sec_policy/active/rule_sets/10/sec_rules/101", "enabled": True, "description": "",
                           "consumers": [{"actors": "ams"}], "providers": [{"label_group": {"href": "/orgs/1/sec_policy/active/label_groups/1"}}],
                           "ingress_services": [{"port": 3306, "to_port": 3307, "proto": 6}]}],
                "deny_rules": [{"href": "/orgs/1/sec_policy/active/rule_sets/10/deny_rules/5", "enabled": True,
                                "consumers": [{"actors": "ams"}], "providers": [{"actors": "ams"}], "ingress_services": [{"port": 23, "proto": 6}]}],
            }],
            "/sec_policy/active/enforcement_boundaries": [{"href": "/orgs/1/sec_policy/active/enforcement_boundaries/3", "name": "RDP boundary", "enabled": True,
                                                           "consumers": [{"actors": "ams"}], "providers": [{"actors": "ams"}], "ingress_services": [{"port": 3389, "proto": 6}]}],
        }

    def post(self, path, body):
        assert path == "/reports" and body["report_template"]["href"].endswith("/report_templates/rule_hit_count_report")
        if self.fail_create:
            return FakeResponse(403, content=b'{"error":"template disabled"}')
        self.created.append(body)
        return FakeResponse(201, {"href": f"/orgs/1/reports/r{len(self.created)}", "status": "pending"})

    def get_json(self, path, **params):
        if path.startswith("/orgs/1/reports/"):
            self.polls += 1
            return {"href": path, "status": "done" if self.polls >= 2 else "pending", "progress_percentage": 50}
        return self.data[path]

    def get(self, path, **kw):
        assert path.endswith("/download")
        return FakeResponse(200, content=self.csv_text.encode())

    def delete(self, path):
        self.deleted.append(path)
        return FakeResponse(204)


def test_run_report_creates_polls_downloads_and_deletes(monkeypatch):
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    pce = FakePCE()
    rows = main.run_report(pce, {"last_num_days": 30}, "test")
    assert len(rows) == 3 and rows[0]["hits"] == 1234
    assert pce.created[0]["report_parameters"] == {"report_time_range": {"last_num_days": 30}, "rule_sets": []}
    assert pce.polls == 2 and pce.deleted == ["/orgs/1/reports/r1"]


def test_run_report_keeps_pce_report_when_configured(monkeypatch):
    monkeypatch.setattr(main.time, "sleep", lambda s: None)
    monkeypatch.setenv("DELETE_PCE_REPORTS", "false")
    pce = FakePCE()
    main.run_report(pce, {"last_num_days": 30}, "test")
    assert pce.deleted == []


def test_run_report_surfaces_create_failure():
    with pytest.raises(RuntimeError, match="HTTP 403"):
        main.run_report(FakePCE(fail_create=True), {"last_num_days": 30}, "test")


def test_catalogue_summaries_and_merge_with_report(monkeypatch):
    monkeypatch.setattr(main.app, "resolve_label", lambda href: ("role", "web") if href.endswith("/7") else (None, None))
    pce = FakePCE()
    cat = main.fetch_catalogue(pce)
    assert set(cat) == {
        "/orgs/1/sec_policy/active/rule_sets/10/sec_rules/100", "/orgs/1/sec_policy/active/rule_sets/10/sec_rules/101",
        "/orgs/1/sec_policy/active/rule_sets/10/deny_rules/5", "/orgs/1/sec_policy/active/enforcement_boundaries/3"}
    r100 = cat["/orgs/1/sec_policy/active/rule_sets/10/sec_rules/100"]
    assert r100["summary"] == "iplist:Corp → role=web : HTTPS, 8080/tcp" and r100["position"] == 1 and r100["note"] == "web in"
    r101 = cat["/orgs/1/sec_policy/active/rule_sets/10/sec_rules/101"]
    assert r101["summary"] == "All workloads → group:DB tier : 3306-3307/tcp" and r101["position"] == 2
    assert cat["/orgs/1/sec_policy/active/rule_sets/10/deny_rules/5"]["kind"] == "deny"
    b = cat["/orgs/1/sec_policy/active/enforcement_boundaries/3"]
    assert b["kind"] == "boundary" and b["ruleset_name"] == "Enforcement boundaries" and b["note"] == "RDP boundary"

    rules = main.merge(cat, main.parse_csv(CSV), 90)
    by = {r["rule_href"]: r for r in rules}
    assert by["/orgs/1/sec_policy/active/rule_sets/10/sec_rules/100"]["window_hits"] == 1234
    assert by["/orgs/1/sec_policy/active/rule_sets/10/sec_rules/101"]["window_hits"] == 0  # not in report -> unused
    assert main.classify(by["/orgs/1/sec_policy/active/rule_sets/10/sec_rules/101"], 30) == "unused"
    assert main.classify(by["/orgs/1/sec_policy/active/enforcement_boundaries/3"], 30) == "unused"
    assert main.classify(by["/orgs/1/sec_policy/active/rule_sets/10/deny_rules/5"], 30) == "active"


def test_console_url_strips_policy_version(monkeypatch):
    monkeypatch.setenv("PCE_HOST", "pce.example.com")
    assert main.console_url("/orgs/1/sec_policy/active/rule_sets/12") == "https://pce.example.com/#/rulesets/12"
    assert main.console_url("/orgs/1/sec_policy/active/enforcement_boundaries/3") == "https://pce.example.com/#/boundaries/3"
