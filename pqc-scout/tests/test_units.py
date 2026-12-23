"""pqc-scout unit tests: ranking, stability, normalization, probe list, uploads, PCE helpers.

Run from the plugin directory:  python -m pytest tests/ -q
"""

import json
import os
import sys

import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)

from pqc_scout import aggregate, ingest, normalize, probe, state  # noqa: E402
from pqc_scout import pce as pce_api  # noqa: E402
from fakes import FakePCE, FakeSniffer  # noqa: E402

FIXTURES = os.path.join(HERE, "fixtures")
FINDING_KEYS = {"ip", "port", "transport", "protocol", "kex_status", "auth_status",
                "quantum_priority", "reason", "source", "timestamp", "side", "names", "detail"}


def _f(kex, side="server"):
    return {"kex_status": kex, "side": side}


# -- aggregation -------------------------------------------------------------

def test_worst_rank_wins_across_services():
    assert aggregate.workload_status([_f("hybrid"), _f("classical")]) == "classical"   # SSH classical + TLS hybrid
    assert aggregate.workload_status([_f("pq"), _f("hybrid")]) == "hybrid"
    assert aggregate.workload_status([_f("classical"), _f("classical-weak"), _f("pq")]) == "classical-weak"
    assert aggregate.workload_status([_f("pq")]) == "pq"


def test_unknown_is_not_ranked_and_no_finding_is_none():
    assert aggregate.workload_status([_f("unknown"), _f("hybrid")]) == "hybrid"
    assert aggregate.workload_status([_f("unknown")]) == "unknown"
    assert aggregate.workload_status([]) is None


def test_client_side_findings_never_count():
    assert aggregate.workload_status([_f("classical-weak", side="client"), _f("pq")]) == "pq"


def test_decide_first_label_is_set_at_once():
    assert aggregate.decide(None, "hybrid", None, 0, 2, True)[0] == "set"
    assert aggregate.decide("unknown", "classical", None, 0, 2, True)[0] == "set"


def test_decide_unknown_never_replaces_a_known_value():
    assert aggregate.decide("hybrid", "unknown", None, 0, 2, True) == ("keep", None, 0)
    assert aggregate.decide(None, "unknown", None, 0, 2, True)[0] == "set"


def test_decide_no_finding_keeps_whatever_label_there_is():
    assert aggregate.decide("classical", None, "hybrid", 1, 2, False) == ("none", "hybrid", 1)


def test_decide_change_needs_consecutive_agreeing_runs():
    action, cand, streak = aggregate.decide("hybrid", "classical", None, 0, 2, True)
    assert (action, cand, streak) == ("pending", "classical", 1)
    action, cand, streak = aggregate.decide("hybrid", "classical", cand, streak, 2, True)
    assert (action, cand, streak) == ("change", "classical", 2)


def test_decide_streak_resets_when_runs_disagree_or_label_is_right_again():
    _, cand, streak = aggregate.decide("hybrid", "classical", None, 0, 3, True)
    action, cand, streak = aggregate.decide("hybrid", "classical-weak", cand, streak, 3, True)
    assert (action, cand, streak) == ("pending", "classical-weak", 1)
    assert aggregate.decide("hybrid", "hybrid", cand, streak, 3, True) == ("keep", None, 0)


def test_decide_a_run_without_new_data_does_not_count():
    _, cand, streak = aggregate.decide("hybrid", "classical", None, 0, 2, True)
    assert aggregate.decide("hybrid", "classical", cand, streak, 2, False) == ("pending", "classical", 1)


# -- normalization from real quantum-sniffer output ---------------------------

def _probe_fixture():
    with open(os.path.join(FIXTURES, "probe-report.json")) as fh:
        return json.load(fh)


def _capture_fixture():
    with open(os.path.join(FIXTURES, "capture.jsonl")) as fh:
        return [json.loads(line) for line in fh if line.strip()]


def test_probe_report_normalizes_to_findings():
    findings, closed, counts = normalize.from_probe_report(_probe_fixture())
    assert counts == {"open": 4, "closed": 1}
    assert closed == [("127.0.0.1", 9)]
    by_service = {(f["names"][0] if f["names"] else "ssh", f["port"]): f for f in findings}
    assert by_service[("cloudflare.com", 443)]["kex_status"] == "hybrid"
    assert by_service[("github.com", 443)]["kex_status"] == "classical"
    assert by_service[("ssh", 22)]["protocol"] == "SSH"
    assert by_service[("ssh", 22)]["kex_status"] == "hybrid"
    for f in findings:
        assert set(f) == FINDING_KEYS
        assert f["source"] == "probe" and f["side"] == "server" and f["transport"] == "tcp"
        assert f["auth_status"] == "classical"


def test_capture_log_gives_the_same_record_shape_as_a_probe():
    findings, clients = normalize.from_capture_events(_capture_fixture())
    assert len(findings) == 4
    for f in findings:
        assert set(f) == FINDING_KEYS
        assert f["source"] == "ingest"
        assert f["kex_status"] in aggregate.STATUSES
    # the capture holds the prober's own sessions, some offered classical groups only:
    # the listener negotiated classical with them, and that is what a capture reports
    assert {f["kex_status"] for f in findings} == {"classical"}
    ssh = [f for f in findings if f["protocol"] == "SSH"][0]
    assert (ssh["port"], ssh["transport"]) == (22, "tcp")
    # what clients offered is reported separately and is never a server finding
    assert {c["protocol"]: c["offers_pq"] for c in clients} == {"TLS": True, "SSH": False}


def test_na_and_non_crypto_events_are_ignored():
    events = [
        {"protocol": "HTTP", "type": "HTTP Request", "post_quantum_secure": "N/A",
         "dst_ip": "10.0.0.1", "dst_port": 80, "direction": "outbound"},
        {"protocol": "TLS", "type": "TLS ServerHello", "post_quantum_secure": "N/A",
         "src_ip": "10.0.0.1", "src_port": 443, "direction": "inbound"},
        {"protocol": "DNS", "type": "DNS Query", "post_quantum_secure": "No",
         "dst_ip": "10.0.0.1", "dst_port": 53},
    ]
    assert normalize.from_capture_events(events) == ([], [])
    report = {"results": [{"target_ip": "10.0.0.1", "target_port": 443, "status": "open",
                           "protocol": "tls", "post_quantum_secure": "N/A"}]}
    assert normalize.from_probe_report(report)[0] == []


def test_probe_result_without_kex_status_falls_back_to_the_pq_label():
    report = {"results": [
        {"target_ip": "10.0.0.1", "target_port": 443, "status": "open", "protocol": "tls",
         "post_quantum_secure": "Hybrid"},
        {"target_ip": "10.0.0.2", "target_port": 443, "status": "open", "protocol": "tls",
         "kex_status": "made-up"},
        {"target_ip": "10.0.0.3", "target_port": 500, "status": "open", "protocol": "ikev2",
         "kex_status": "classical-weak"},
    ]}
    findings = normalize.from_probe_report(report)[0]
    assert [f["kex_status"] for f in findings] == ["hybrid", "unknown", "classical-weak"]
    assert findings[2]["transport"] == "udp" and findings[2]["protocol"] == "IKE"


def test_malformed_input_is_tolerated():
    assert normalize.from_probe_report("nonsense") == ([], [], {})
    assert normalize.from_probe_report({"results": [None, {"status": "open"}, 7]})[0] == []
    assert normalize.from_capture_events([None, "x", {"protocol": "TLS"}]) == ([], [])


# -- probe list ----------------------------------------------------------------

def _workloads():
    pce = FakePCE()
    pce.workload("web01.corp.example", "10.0.0.5", ports=((6, 443), (6, 22), (6, 8080)))
    pce.workload("vpn01", "10.0.0.6", ports=((17, 500), (17, 4500), (6, 500)))
    pce.workload("db01", "10.0.0.7", ports=((6, 5432),))
    pce.workload("printer", "10.0.0.8", ports=None, managed=False)
    pce.workload("9000", "fd00::9", ports=((6, 443),))
    return list(pce.workloads.values())


def test_probe_list_has_one_line_per_listening_port_in_the_allowlist():
    targets, skipped = probe.build_targets(_workloads(), [22, 443, 500, 4500, 8443])
    assert probe.probe_list_lines(targets) == [
        "10.0.0.5:22 web01.corp.example",
        "10.0.0.5:443 web01.corp.example",
        "10.0.0.6:500",                    # IKE is UDP: TCP 500 does not count, no server name
        "10.0.0.6:4500",
        "[fd00::9]:443",                   # an all-digit hostname would be read as a port
    ]
    assert skipped["no_allowed_port"] == 1 and skipped["no_port_data"] == 1
    assert {t["transport"] for t in targets if t["port"] in (500, 4500)} == {"udp"}


def test_workloads_without_port_data_are_probed_only_on_request():
    targets, skipped = probe.build_targets(_workloads(), [443], without_port_data=True)
    assert "10.0.0.8:443 printer" in probe.probe_list_lines(targets)
    assert skipped["no_port_data"] == 0


def test_workloads_sharing_an_address_are_not_probed():
    pce = FakePCE()
    pce.workload("a", "10.0.0.5")
    pce.workload("b", "10.0.0.5")
    pce.workload("c", "10.0.0.6")
    targets, skipped = probe.build_targets(list(pce.workloads.values()), [443])
    assert [t["ip"] for t in targets] == ["10.0.0.6"]
    assert skipped["ambiguous_address"] == 2


def test_loopback_and_link_local_addresses_are_never_probed():
    w = {"href": "/w/1", "interfaces": [{"address": "127.0.0.1"}, {"address": "169.254.1.1"},
                                        {"address": "fe80::1"}, {"address": "junk"}],
         "services": {"open_service_ports": [{"protocol": 6, "port": 443}]}}
    assert probe.build_targets([w], [443]) == ([], {"no_address": 1, "no_port_data": 0,
                                                   "no_allowed_port": 0, "ambiguous_address": 0})


def test_probe_is_rate_limited_and_uses_no_shell(tmp_path):
    targets = [{"href": "/w/%d" % i, "ip": "10.0.0.%d" % i, "port": 443, "transport": "tcp",
                "sni": None} for i in range(1, 8)]
    sniffer = FakeSniffer({("10.0.0.%d" % i, 443): "hybrid" for i in range(1, 8)})
    slept, now = [], [0.0]

    def clock():
        now[0] += 0.1          # every chunk "takes" well under a second
        return now[0]

    reports, errors = probe.run_probe(targets, 3, 5, "cnsa2", str(tmp_path / "w"),
                                      runner=sniffer, sleep=slept.append, clock=clock)
    assert errors == []
    assert [len(r["results"]) for r in reports] == [3, 3, 1]      # chunks of PROBE_RATE
    assert len(slept) == 2 and all(0.8 < s <= 1.0 for s in slept)  # one chunk per second
    for cmd in sniffer.calls:
        assert isinstance(cmd, list) and cmd[1:3] == ["-m", "quantum_sniffer"]
        assert cmd[cmd.index("--policy") + 1] == "cnsa2"
    assert os.listdir(str(tmp_path / "w")) == []                   # nothing left behind


def test_probe_without_policy_and_with_a_failing_run(tmp_path):
    targets = [{"href": "/w/1", "ip": "10.0.0.1", "port": 443, "transport": "tcp", "sni": None}]
    calls = []

    def broken(cmd, **kwargs):
        calls.append(cmd)

        class Done:
            stderr = "ERROR: nothing to probe"
        return Done()

    reports, errors = probe.run_probe(targets, 10, 5, "none", str(tmp_path), runner=broken)
    assert reports == [] and "wrote no report" in errors[0] and "nothing to probe" in errors[0]
    assert "--policy" not in calls[0]


# -- uploads -------------------------------------------------------------------

def test_upload_type_is_checked_by_content():
    assert ingest.sniff_type(b"\xd4\xc3\xb2\xa1rest") == "pcap"
    assert ingest.sniff_type(b"\x0a\x0d\x0d\x0arest") == "pcapng"
    assert ingest.sniff_type(b'  {"type": "TLS ServerHello"}\n') == "json"
    assert ingest.sniff_type(b"#!/bin/sh\nrm -rf /") is None
    assert ingest.sniff_type(b"MZ\x90\x00") is None
    assert ingest.sniff_type(b"{\x00\x00binary") is None


def test_upload_name_is_sanitized():
    assert ingest.safe_name("../../etc/passwd") == "passwd"
    assert ingest.safe_name("..\\..\\boot.ini") == "boot.ini"
    assert ingest.safe_name(".hidden") == "hidden"
    assert ingest.safe_name("a b;c$(x).jsonl") == "a_b_c__x_.jsonl"
    assert ingest.safe_name("") == "upload"


def test_upload_limits(tmp_path):
    d = str(tmp_path / "up")
    stored = ingest.store_upload(d, "../x/cap.jsonl", b'{"a": 1}\n', 100)
    assert stored["type"] == "json" and stored["name"].endswith("-cap.jsonl")
    assert os.path.dirname(os.path.join(d, stored["name"])) == d
    with pytest.raises(ValueError, match="larger"):
        ingest.store_upload(d, "big.jsonl", b"{" + b" " * 200, 100)
    with pytest.raises(ValueError, match="not a pcap"):
        ingest.store_upload(d, "evil.sh", b"#!/bin/sh\n", 100)
    with pytest.raises(ValueError, match="empty"):
        ingest.store_upload(d, "none", b"", 100)
    for i in range(ingest.MAX_PENDING - 1):
        ingest.store_upload(d, "f%d" % i, b"{}", 100)
    with pytest.raises(ValueError, match="already waiting"):
        ingest.store_upload(d, "one-too-many", b"{}", 100)


def test_uploaded_capture_and_probe_report_load_to_findings(tmp_path):
    cap = os.path.join(FIXTURES, "capture.jsonl")
    findings, clients, error = ingest.load_file(cap, str(tmp_path))
    assert error is None and len(findings) == 4 and len(clients) == 2
    findings, clients, error = ingest.load_file(os.path.join(FIXTURES, "probe-report.json"),
                                                str(tmp_path))
    assert error is None and len(findings) == 4 and clients == []
    assert {f["source"] for f in findings} == {"ingest"}


def test_pcap_is_replayed_by_the_sniffer_subprocess(tmp_path):
    pcap = tmp_path / "cap.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    sniffer = FakeSniffer()
    sniffer.capture_events = _capture_fixture()
    findings, clients, error = ingest.load_file(str(pcap), str(tmp_path / "w"), runner=sniffer)
    assert error is None and len(findings) == 4
    cmd = sniffer.calls[0]
    assert cmd[1:3] == ["-m", "quantum_sniffer"] and cmd[cmd.index("-r") + 1] == str(pcap)
    assert os.listdir(str(tmp_path / "w")) == []
    # a capture the sniffer cannot read is reported, not raised
    assert ingest.load_file(str(pcap), str(tmp_path / "w2"), runner=lambda c, **k: None)[2]


# -- PCE helpers ---------------------------------------------------------------

def test_scope_is_and_across_keys_or_within_a_key():
    scope, everything = pce_api.parse_scope("env=prod, app=payments,env=staging")
    assert scope == {"env": {"prod", "staging"}, "app": {"payments"}} and not everything
    assert pce_api.in_scope({"env": "prod", "app": "payments"}, scope, everything)
    assert pce_api.in_scope({"env": "staging", "app": "payments", "loc": "x"}, scope, everything)
    assert not pce_api.in_scope({"env": "prod"}, scope, everything)
    assert not pce_api.in_scope({"env": "dev", "app": "payments"}, scope, everything)


def test_empty_scope_matches_nothing_and_star_matches_everything():
    scope, everything = pce_api.parse_scope("")
    assert scope is None and not pce_api.in_scope({"env": "prod"}, scope, everything)
    scope, everything = pce_api.parse_scope("*")
    assert pce_api.in_scope({}, scope, everything)
    with pytest.raises(ValueError):
        pce_api.parse_scope("env:prod")


def test_core_dimensions_are_refused_as_label_key():
    for key in ("role", "app", "env", "loc", ""):
        with pytest.raises(pce_api.PCEError):
            pce_api.check_label_key(key)
    pce_api.check_label_key("pqc")


def test_dimension_and_values_are_created_once():
    pce = FakePCE()
    assert pce_api.ensure_dimension(pce, "pqc", "PQC") == "created"
    labels = pce_api.load_labels(pce)
    hrefs, created = pce_api.ensure_labels(pce, "pqc", labels)
    assert sorted(created) == sorted(aggregate.STATUSES) and set(hrefs) == set(aggregate.STATUSES)
    writes = len(pce.writes)
    assert pce_api.ensure_dimension(pce, "pqc", "PQC") == "exists"
    assert pce_api.ensure_labels(pce, "pqc", pce_api.load_labels(pce))[1] == []
    assert len(pce.writes) == writes


def test_dimension_errors_are_reported_not_swallowed():
    class NoDimensions(FakePCE):
        def get(self, path, params=None, **kwargs):
            if path == "/label_dimensions":
                raise RuntimeError("HTTP 404")
            return super().get(path, params)
    with pytest.raises(pce_api.PCEError, match="custom label"):
        pce_api.ensure_dimension(NoDimensions(), "pqc", "PQC")

    class ReadOnly(FakePCE):
        def post(self, path, json=None, **kwargs):
            raise RuntimeError("HTTP 403")
    with pytest.raises(pce_api.PCEError, match="cannot create label dimension"):
        pce_api.ensure_dimension(ReadOnly(), "pqc", "PQC")


@pytest.mark.parametrize("inline", [False, True])
def test_label_write_swaps_only_its_own_dimension(inline):
    pce = FakePCE(dimensions=("role", "app", "env", "loc", "pqc", "owner"))
    pce.inline_label_keys = inline
    href = pce.workload("web01", "10.0.0.5", {"role": "web", "app": "shop", "env": "prod",
                                              "loc": "fra", "owner": "team-a", "pqc": "classical"})
    before = pce.labels_of(href)
    labels = pce_api.load_labels(pce)
    new = pce.label("pqc", "hybrid")
    labels[new] = ("pqc", "hybrid")
    old, others = pce_api.set_workload_label(pce, href, "pqc", new, labels)
    assert old == "classical" and len(others) == 5
    after = pce.labels_of(href)
    assert after.pop("pqc") == "hybrid" and before.pop("pqc") == "classical"
    assert after == before                              # every other dimension untouched
    assert len([w for w in pce.writes if w[0] == "PUT"]) == 1
    assert len(pce.writes[-1][2]["labels"]) == 6        # the full label set was sent


def test_label_write_adds_the_label_when_the_workload_has_none():
    pce = FakePCE(dimensions=("role", "app", "env", "loc", "pqc"))
    href = pce.workload("web01", "10.0.0.5", {"env": "prod"})
    new = pce.label("pqc", "pq")
    old, others = pce_api.set_workload_label(pce, href, "pqc", new, pce_api.load_labels(pce))
    assert old is None and pce.labels_of(href) == {"env": "prod", "pqc": "pq"}


def test_label_write_detects_a_lost_label():
    pce = FakePCE(dimensions=("role", "app", "env", "loc", "pqc"))
    href = pce.workload("web01", "10.0.0.5", {"env": "prod", "app": "shop"})
    pce.lose_label_on_put = True
    with pytest.raises(pce_api.LabelIntegrityError):
        pce_api.set_workload_label(pce, href, "pqc", pce.label("pqc", "pq"), pce_api.load_labels(pce))


def test_label_write_refuses_core_dimensions_and_unidentified_labels():
    pce = FakePCE()
    href = pce.workload("web01", "10.0.0.5", {"env": "prod"})
    with pytest.raises(pce_api.PCEError):
        pce_api.set_workload_label(pce, href, "env", pce.label("env", "dev"), pce_api.load_labels(pce))
    with pytest.raises(pce_api.PCEError, match="cannot identify"):
        pce_api.set_workload_label(pce, href, "pqc", "/orgs/1/labels/999", {})
    assert pce.writes == []


# -- state ---------------------------------------------------------------------

def test_state_keeps_the_latest_finding_per_service_and_source(tmp_path):
    data = state.load(str(tmp_path / "missing.json"))
    probe_f = normalize.from_probe_report({"results": [
        {"target_ip": "10.0.0.5", "target_port": 443, "status": "open", "protocol": "tls",
         "kex_status": "hybrid"}]})[0]
    state.record(data, "/w/1", "web01", probe_f, 1000)
    ingest_f = [dict(probe_f[0], source="ingest", kex_status="classical")]
    state.record(data, "/w/1", "web01", ingest_f, 2000)
    services = data["workloads"]["/w/1"]["services"]
    assert sorted(services) == ["tcp/443/ingest", "tcp/443/probe"]
    assert aggregate.workload_status(services.values()) == "classical"
    state.record(data, "/w/1", "web01", [dict(ingest_f[0], kex_status="hybrid")], 3000)
    assert aggregate.workload_status(services.values()) == "hybrid"

    path = str(tmp_path / "state.json")
    state.save(path, data)
    assert state.load(path) == data
    assert state.drop_closed(data, "/w/1", ["tcp/443"]) == 2 and services == {}


def test_findings_expire_after_the_ttl(tmp_path):
    data = state.load(str(tmp_path / "none"))
    f = normalize.from_probe_report({"results": [
        {"target_ip": "10.0.0.5", "target_port": 443, "status": "open", "protocol": "tls",
         "kex_status": "hybrid"}]})[0]
    state.record(data, "/w/1", "web01", f, 0)
    assert state.expire(data, 29 * 86400, 30) == 0
    assert state.expire(data, 31 * 86400, 30) == 1
    assert data["workloads"] == {}


def test_corrupt_state_starts_empty(tmp_path):
    path = tmp_path / "state.json"
    path.write_text("{not json")
    assert state.load(str(path))["workloads"] == {}
    path.write_text('{"version": 99, "workloads": {}}')
    assert state.load(str(path))["last_run"] is None


# -- run log -------------------------------------------------------------------

def test_run_log_keeps_the_newest_files_and_serves_the_latest(tmp_path):
    from pqc_scout import runlog
    for n in range(runlog.KEEP + 2):
        log = runlog.RunLog()
        log.say("run %d", n)
        log.detail("target %d", n)
        assert log.save(str(tmp_path), started=1000000 + n * 60)
    names = sorted(os.listdir(str(tmp_path)))
    assert len(names) == runlog.KEEP and names[0] == "run-19700112T134840Z.log"    # the third run
    latest = runlog.latest(str(tmp_path))
    assert latest["name"] == names[-1]
    assert "run %d\n" % (runlog.KEEP + 1) in latest["text"] and "  target" in latest["text"]
    assert runlog.latest(str(tmp_path / "missing")) == {"name": "", "text": ""}


def test_run_log_caps_the_detail_lines_and_says_so(tmp_path, monkeypatch):
    from pqc_scout import runlog
    monkeypatch.setattr(runlog, "MAX_LINES", 3)
    log = runlog.RunLog()
    log.say("start")
    for n in range(5):
        log.detail("target %d", n)
    log.say("end")                      # a summary line is never dropped
    text = log.text()
    assert text.count("target") == 2 and "end" in text
    assert "(3 more detail lines left out" in text


def test_build_targets_explains_every_workload_for_the_run_log():
    plan = []
    probe.build_targets(_workloads(), [22, 443, 500, 4500, 8443], plan=plan)
    assert len(plan) == len(_workloads())
    assert {e["skip"] for e in plan} <= {None, "no_address", "no_port_data", "no_allowed_port",
                                         "ambiguous_address"}
    assert all(e["ports"] for e in plan if e["skip"] is None)
