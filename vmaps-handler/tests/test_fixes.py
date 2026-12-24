"""vmaps-handler: manual imports publish a report, unusable files fail the import
(not the plugin), partial Qualys parses are reported, the dashboard HTML is well formed.

Run from the repo root:
    python -m pytest vmaps-handler/tests
"""

import importlib.util
import os
import sys
import tempfile
from html.parser import HTMLParser

HERE = os.path.dirname(__file__)
PLUGIN_DIR = os.path.join(HERE, "..")
FIXTURES = os.path.join(PLUGIN_DIR, "sample-data")
sys.path.insert(0, PLUGIN_DIR)

spec = importlib.util.spec_from_file_location("vmaps_handler_main", os.path.join(PLUGIN_DIR, "main.py"))
main = importlib.util.module_from_spec(spec)
spec.loader.exec_module(main)  # app.run() is guarded by __main__


class FakePCEClient:
    org_id = 1

    def __init__(self):
        self.reports = []

    def post_vulnerabilities(self, vulns):
        return 200, ""

    def get_workloads(self):
        return [{"href": "/orgs/1/workloads/w1", "interfaces": [{"address": "10.0.0.5"}]}]

    def put_report(self, reference_id, body):
        self.reports.append((reference_id, body))
        return 204, ""


class Req:
    def __init__(self, body):
        self.json = body


def capture_reports():
    calls = []
    main.app.report = lambda **kwargs: calls.append(kwargs)
    return calls


def test_report_is_published_only_for_successful_imports_with_matches():
    calls = capture_reports()
    base = {"scanner_type": "nessus-file", "vulns_defined": 1, "detections_total": 2,
            "ips_scanned": 1, "duration": 0.1}
    main.publish_import_report(dict(base, status="success", detections_matched=0))
    main.publish_import_report(dict(base, status="error", detections_matched=2))
    assert calls == []
    main.publish_import_report(dict(base, status="success", detections_matched=2))
    assert len(calls) == 1
    assert calls[0]["title"] == "Vulnerability import: 2 findings uploaded"


def test_manual_import_publishes_the_same_report():
    calls = capture_reports()
    saved = (main._pce_client, main.app.state)
    main._pce_client = FakePCEClient
    try:
        result = main.trigger_import(Req({"scanner_type": "nessus-file",
                                          "import_file": os.path.join(FIXTURES, "sample.nessus")}))
    finally:
        main._pce_client = saved[0]
    assert result["status"] == "success" and result["detections_matched"] == 1
    assert len(calls) == 1 and "1 findings uploaded" in calls[0]["title"]


def test_unusable_file_fails_the_import_without_system_exit():
    # io.csv is a Tenable.io export: as Tenable.sc CSV it lacks required columns,
    # which the ported parser answers with SystemExit(1).
    result = main.run_import(FakePCEClient(), "tenable-sc-csv", os.path.join(FIXTURES, "io.csv"))
    assert result["status"] == "error"
    assert "could not be parsed" in result["error"]


QUALYS_BAD_SEVERITY = """<?xml version="1.0"?>
<SCAN value="scan/1">
  <IP value="10.0.0.5">
    <VULNS>
      <CAT value="Web" port="443" protocol="tcp">
        <VULN number="100" severity="3"><TITLE>first</TITLE></VULN>
        <VULN number="200" severity="8"><TITLE>second</TITLE></VULN>
        <VULN number="300" severity="2"><TITLE>third</TITLE></VULN>
      </CAT>
    </VULNS>
  </IP>
</SCAN>
"""


def test_partial_qualys_parse_is_reported_in_the_result():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "export.xml")
        with open(path, "w") as f:
            f.write(QUALYS_BAD_SEVERITY)
        pce = FakePCEClient()
        result = main.run_import(pce, "qualys-file", path)
    assert result["status"] == "success"
    assert result["detections_total"] == 1  # only the entry before the bad severity
    assert "Parsing stopped early" in result["warning"]
    assert "Unknown severity level" in result["warning"]
    assert any("Parsing stopped early" in line for line in result["log"])


def test_complete_qualys_parse_has_no_warning():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "export.xml")
        with open(path, "w") as f:
            f.write(QUALYS_BAD_SEVERITY.replace('severity="8"', 'severity="4"'))
        result = main.run_import(FakePCEClient(), "qualys-file", path)
    assert result["status"] == "success"
    assert result["detections_total"] == 3
    assert "warning" not in result


class ScriptCollector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.current = None
        self.scripts = []

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            self.current = {"attrs": dict(attrs), "data": ""}

    def handle_endtag(self, tag):
        if tag == "script" and self.current is not None:
            self.scripts.append(self.current)
            self.current = None

    def handle_data(self, data):
        if self.current is not None:
            self.current["data"] += data


def test_dashboard_tailwind_config_is_its_own_script():
    parser = ScriptCollector()
    parser.feed(main.DASHBOARD_HTML)
    assert "<\\/script>" not in main.DASHBOARD_HTML
    assert parser.scripts[0]["attrs"].get("src") == "https://cdn.tailwindcss.com"
    assert parser.scripts[0]["data"] == ""
    assert parser.scripts[1]["data"].startswith("tailwind.config=")
    assert "logLines.join('\\n')" in main.DASHBOARD_HTML  # a newline escape, not a literal backslash-n
