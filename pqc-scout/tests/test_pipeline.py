"""pqc-scout end to end against an in-memory PCE: the acceptance criteria of the handoff.

Run from the plugin directory:  python -m pytest tests/ -q
"""

import os
import shutil
import sys

import pytest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, HERE)

import main  # noqa: E402  (the scheduler and app.run() only start under __main__)
from pqc_scout import aggregate, ingest, runlog, state  # noqa: E402
from fakes import FakePCE, FakeSniffer  # noqa: E402

FIXTURES = os.path.join(HERE, "fixtures")
DAY = 86400


@pytest.fixture
def reports(monkeypatch):
    sent = []
    monkeypatch.setattr(main.app, "report", lambda *a, **k: sent.append((a, k)))
    return sent


def cfg(tmp_path, **env):
    env = {k: str(v) for k, v in env.items()}
    env["DATA_DIR"] = str(tmp_path)
    return main.load_config(env)


def estate():
    """Two in-scope workloads carrying labels in every core dimension, one out of scope."""
    pce = FakePCE()
    web = pce.workload("web01", "10.0.0.5", {"role": "web", "app": "shop", "env": "prod", "loc": "fra"},
                       ports=((6, 443), (6, 22)))
    db = pce.workload("db01", "10.0.0.6", {"role": "db", "app": "shop", "env": "prod", "loc": "fra"},
                      ports=((6, 443),))
    dev = pce.workload("dev01", "10.0.0.7", {"role": "web", "app": "shop", "env": "dev", "loc": "fra"},
                       ports=((6, 443),))
    return pce, web, db, dev


def run(pce, c, sniffer, now=1000.0, **kw):
    return main.run_cycle(pce, c, now=now, runner=sniffer, sleep=lambda s: None, **kw)


ANSWERS = {("10.0.0.5", 443): "hybrid", ("10.0.0.5", 22): "classical", ("10.0.0.6", 443): "pq"}


def test_default_config_probes_nothing_and_writes_nothing(tmp_path, reports):
    pce, *_ = estate()
    sniffer = FakeSniffer(ANSWERS)
    c = cfg(tmp_path)
    assert c.dry_run and c.scope_text == "" and c.label_key == "pqc"
    view = run(pce, c, sniffer)
    assert sniffer.calls == [] and pce.writes == []
    assert view["scope"] == {"in_scope": 0, "total": 3}
    assert "nothing is probed" in view["run"]["probe"]["note"]
    assert view["diff"] == [] and reports == []


def test_dry_run_shows_the_diff_and_leaves_the_pce_alone(tmp_path, reports):
    pce, web, db, dev = estate()
    sniffer = FakeSniffer(ANSWERS)
    view = run(pce, cfg(tmp_path, SCOPE_LABELS="env=prod"), sniffer)
    assert pce.writes == []                                     # nothing created, nothing labelled
    assert "pqc" not in [d["key"] for d in pce.dimensions]
    planned = {d["hostname"]: (d["current"], d["observed"], d["action"]) for d in view["diff"]}
    assert planned == {"web01": (None, "classical", "set"), "db01": (None, "pq", "set")}
    assert view["run"]["writes"] == {"planned": 2, "written": 0, "failed": 0, "aborted": "",
                                     "dimension": "", "labels_created": []}
    assert view["counts"]["observed"] == {"classical-weak": 0, "classical": 1, "hybrid": 0,
                                          "pq": 1, "unknown": 0}
    # the out-of-scope workload was neither probed nor listed
    assert sorted(sniffer.probed) == ["10.0.0.5:22", "10.0.0.5:443", "10.0.0.6:443"]
    (title, body, severity, tags, data), _ = reports[0]
    assert "2 label change(s) planned (dry run)" in title and "web01: none -> classical" in body
    assert data["written"] == 0 and data["dry_run"] is True


def test_real_run_creates_the_dimension_and_labels_only_its_own(tmp_path, reports):
    pce, web, db, dev = estate()
    before = {h: pce.labels_of(h) for h in (web, db, dev)}
    c = cfg(tmp_path, SCOPE_LABELS="env=prod", DRY_RUN="false")
    view = run(pce, c, FakeSniffer(ANSWERS))

    assert "pqc" in [d["key"] for d in pce.dimensions]
    values = sorted(l["value"] for l in pce.labels.values() if l["key"] == "pqc")
    assert values == sorted(aggregate.STATUSES)                 # all five values exist
    assert pce.labels_of(web)["pqc"] == "classical"             # SSH classical + TLS hybrid
    assert pce.labels_of(db)["pqc"] == "pq"
    for href in (web, db):
        after = pce.labels_of(href)
        after.pop("pqc")
        assert after == before[href]                            # no other dimension changed
    assert pce.labels_of(dev) == before[dev]                    # out of scope: untouched
    assert all(path in (web, db) for method, path, _ in pce.writes if method == "PUT")

    assert view["run"]["writes"]["written"] == 2 and view["run"]["writes"]["dimension"] == "created"
    log = state.read_writelog(c.writelog_path)
    assert [(r["hostname"], r["old"], r["new"]) for r in log] == [("db01", None, "pq"),
                                                                  ("web01", None, "classical")]
    assert log[1]["workload"] == web and log[1]["other_labels"] == 4
    assert {f["port"] for f in log[1]["findings"]} == {22, 443}
    assert "2 label(s) written" in reports[0][0][0]


def test_second_run_with_the_same_findings_changes_nothing(tmp_path, reports):
    pce, web, db, dev = estate()
    c = cfg(tmp_path, SCOPE_LABELS="env=prod", DRY_RUN="false")
    run(pce, c, FakeSniffer(ANSWERS), now=1000.0)
    writes = len(pce.writes)
    view = run(pce, c, FakeSniffer(ANSWERS), now=1000.0 + 7 * DAY)
    assert len(pce.writes) == writes
    assert view["diff"] == [] and view["run"]["writes"]["planned"] == 0
    assert view["run"]["writes"]["dimension"] == "exists"
    assert view["counts"]["labels"]["classical"] == 1 and view["counts"]["labels"]["pq"] == 1


def test_a_changed_finding_needs_two_agreeing_runs(tmp_path, reports):
    pce, web, db, dev = estate()
    c = cfg(tmp_path, SCOPE_LABELS="env=prod", DRY_RUN="false", STABLE_RUNS=2)
    run(pce, c, FakeSniffer(ANSWERS), now=1000.0)
    assert pce.labels_of(db)["pqc"] == "pq"

    downgraded = dict(ANSWERS)
    downgraded[("10.0.0.6", 443)] = "classical"
    view = run(pce, c, FakeSniffer(downgraded), now=1000.0 + 7 * DAY)
    assert pce.labels_of(db)["pqc"] == "pq"                     # one run is not enough
    assert [(d["hostname"], d["action"], d["streak"]) for d in view["diff"]] == [("db01", "pending", 1)]

    view = run(pce, c, FakeSniffer(downgraded), now=1000.0 + 14 * DAY)
    assert pce.labels_of(db)["pqc"] == "classical"              # the second agreeing run writes
    assert view["diff"][0]["written"] and view["diff"][0]["previous"] == "pq"
    assert state.read_writelog(c.writelog_path)[-1]["old"] == "pq"


def test_one_odd_run_between_two_normal_ones_changes_nothing(tmp_path, reports):
    pce, web, db, dev = estate()
    c = cfg(tmp_path, SCOPE_LABELS="env=prod", DRY_RUN="false")
    run(pce, c, FakeSniffer(ANSWERS), now=1000.0)
    odd = dict(ANSWERS)
    odd[("10.0.0.6", 443)] = "classical-weak"
    run(pce, c, FakeSniffer(odd), now=1000.0 + 7 * DAY)
    view = run(pce, c, FakeSniffer(ANSWERS), now=1000.0 + 14 * DAY)
    assert pce.labels_of(db)["pqc"] == "pq" and view["diff"] == []
    assert len(state.read_writelog(c.writelog_path)) == 2       # only the two first labels


def test_unknown_never_replaces_a_known_label(tmp_path, reports):
    pce, web, db, dev = estate()
    c = cfg(tmp_path, SCOPE_LABELS="env=prod", DRY_RUN="false", STABLE_RUNS=1)
    run(pce, c, FakeSniffer(ANSWERS), now=1000.0)
    vague = {("10.0.0.5", 443): "unknown", ("10.0.0.5", 22): "unknown", ("10.0.0.6", 443): "unknown"}
    view = run(pce, c, FakeSniffer(vague), now=1000.0 + 7 * DAY)
    assert pce.labels_of(web)["pqc"] == "classical" and pce.labels_of(db)["pqc"] == "pq"
    assert view["diff"] == []


def test_workload_without_a_finding_keeps_its_label(tmp_path, reports):
    pce, web, db, dev = estate()
    pce.dimensions.append({"key": "pqc"})
    pce.workloads[db]["labels"].append({"href": pce.label("pqc", "hybrid")})
    silent = {("10.0.0.5", 443): "hybrid", ("10.0.0.5", 22): "hybrid"}       # db01 times out
    view = run(pce, cfg(tmp_path, SCOPE_LABELS="env=prod", DRY_RUN="false"), FakeSniffer(silent))
    assert pce.labels_of(db)["pqc"] == "hybrid"
    assert [d["hostname"] for d in view["diff"]] == ["web01"]


def test_change_cap_aborts_the_whole_write(tmp_path, reports):
    pce, web, db, dev = estate()
    c = cfg(tmp_path, SCOPE_LABELS="env=prod", DRY_RUN="false", MAX_LABEL_CHANGES=1)
    view = run(pce, c, FakeSniffer(ANSWERS))
    assert [w for w in pce.writes if w[0] == "PUT"] == []
    assert "pqc" not in pce.labels_of(web) and "pqc" not in pce.labels_of(db)
    assert "MAX_LABEL_CHANGES=1" in view["run"]["writes"]["aborted"]
    assert view["run"]["errors"] and reports[0][0][2] == "warning"
    assert state.read_writelog(c.writelog_path) == []
    # a dry run says the same thing in advance
    dry = run(estate()[0], cfg(tmp_path / "dry", SCOPE_LABELS="env=prod", MAX_LABEL_CHANGES=1),
              FakeSniffer(ANSWERS))
    assert "a real run would write nothing" in dry["run"]["warnings"][0]


def test_a_lost_label_stops_all_further_writes(tmp_path, reports):
    pce, web, db, dev = estate()
    pce.lose_label_on_put = True
    c = cfg(tmp_path, SCOPE_LABELS="env=prod", DRY_RUN="false")
    view = run(pce, c, FakeSniffer(ANSWERS))
    assert len([w for w in pce.writes if w[0] == "PUT"]) == 1   # stopped after the first
    assert "Writing stopped" in view["run"]["errors"][0]
    assert view["run"]["writes"]["written"] == 0
    assert state.read_writelog(c.writelog_path) == []


def test_core_dimension_as_label_key_is_refused(tmp_path, reports):
    pce, *_ = estate()
    sniffer = FakeSniffer(ANSWERS)
    view = run(pce, cfg(tmp_path, SCOPE_LABELS="env=prod", DRY_RUN="false", LABEL_KEY="env"), sniffer)
    assert "never writes" in view["run"]["errors"][0]
    assert sniffer.calls == [] and pce.writes == []


def test_a_closed_port_no_longer_counts(tmp_path, reports):
    pce, web, db, dev = estate()
    c = cfg(tmp_path, SCOPE_LABELS="env=prod", DRY_RUN="false", STABLE_RUNS=1)
    run(pce, c, FakeSniffer(ANSWERS), now=1000.0)
    assert pce.labels_of(web)["pqc"] == "classical"             # because of SSH
    no_ssh = dict(ANSWERS)
    no_ssh[("10.0.0.5", 22)] = "closed"
    run(pce, c, FakeSniffer(no_ssh), now=1000.0 + 7 * DAY)
    assert pce.labels_of(web)["pqc"] == "hybrid"                # TLS is what is left


def test_probe_rejected_for_its_server_name_is_retried_without_one(tmp_path, reports):
    pce, web, db, dev = estate()
    sniffer = FakeSniffer(ANSWERS)
    sniffer.needs_no_name = {("10.0.0.6", 443)}
    view = run(pce, cfg(tmp_path, SCOPE_LABELS="env=prod"), sniffer)
    assert sniffer.probed.count("10.0.0.6:443") == 2 and sniffer.probed.count("10.0.0.5:443") == 1
    assert view["run"]["probe"]["retried_without_name"] == 1
    assert view["run"]["probe"]["ports"] == {"open": 3}         # counted once, with the final answer
    assert {d["hostname"]: d["observed"] for d in view["diff"]}["db01"] == "pq"


def test_unanswered_probes_are_listed_and_label_nothing(tmp_path, reports):
    pce, web, db, dev = estate()
    view = run(pce, cfg(tmp_path, SCOPE_LABELS="env=prod", DRY_RUN="false"),
               FakeSniffer({("10.0.0.5", 443): "hybrid", ("10.0.0.5", 22): "hybrid"}))
    assert view["run"]["probe"]["unanswered"] == [
        {"hostname": "db01", "ip": "10.0.0.6", "port": 443, "status": "timeout",
         "message": "no answer (timeout)"}]
    assert "pqc" not in pce.labels_of(db) and pce.labels_of(web)["pqc"] == "hybrid"


def test_uploaded_capture_is_matched_aggregated_and_consumed(tmp_path, reports):
    pce = FakePCE()
    gh = pce.workload("git01", "20.208.89.80", {"env": "prod"})
    cf = pce.workload("edge01", "104.16.132.229", {"env": "dev"})
    c = cfg(tmp_path, SCOPE_LABELS="env=prod", DRY_RUN="false", MODE="ingest")
    with open(os.path.join(FIXTURES, "capture.jsonl"), "rb") as fh:
        stored = ingest.store_upload(c.upload_dir, "span.jsonl", fh.read(), c.max_upload)

    sniffer = FakeSniffer()
    view = run(pce, c, sniffer)
    assert sniffer.calls == []                                  # MODE=ingest: no probing
    assert pce.labels_of(gh)["pqc"] == "classical"              # 22 and 443, both classical sessions
    assert "pqc" not in pce.labels_of(cf)                       # matched, but outside the scope
    row = view["workloads"][0]
    assert row["hostname"] == "git01"
    assert sorted((s["port"], s["protocol"], s["source"]) for s in row["services"]) == \
        [(22, "SSH", "ingest"), (443, "TLS", "ingest")]
    assert [u["ip"] for u in view["unmatched"]] == ["104.20.23.154"]
    assert [o["hostname"] for o in view["out_of_scope"]] == ["edge01"]
    assert {cl["protocol"] for cl in view["clients"]} == {"TLS", "SSH"}
    assert view["run"]["ingest"]["files"] == [{"name": stored["name"], "size": stored["size"],
                                               "findings": 4, "matched": 2, "error": ""}]
    assert ingest.pending(c.upload_dir) == []                   # consumed


def test_an_address_shared_by_two_workloads_matches_neither(tmp_path, reports):
    pce = FakePCE()
    pce.workload("a", "20.208.89.80", {"env": "prod"})
    pce.workload("b", "20.208.89.80", {"env": "prod"})
    c = cfg(tmp_path, SCOPE_LABELS="*", MODE="ingest")
    shutil.copy(os.path.join(FIXTURES, "probe-report.json"), os.path.join(_mk(c.upload_dir), "1-r.json"))
    view = run(pce, c, FakeSniffer())
    assert view["workloads"] == []
    assert sum(1 for u in view["unmatched"] if "used by 2 workloads" in u["reason"]) == 2


def _mk(path):
    os.makedirs(path, exist_ok=True)
    return path


def test_listening_ports_are_read_per_workload_when_the_list_lacks_them(tmp_path, reports):
    pce, web, db, dev = estate()
    original = pce.get

    def get(path, params=None, **kwargs):
        resp = original(path, params)
        if path == "/workloads":
            for w in resp.json():
                w.pop("services", None)
        return resp

    pce.get = get
    view = run(pce, cfg(tmp_path, SCOPE_LABELS="env=prod"), FakeSniffer(ANSWERS))
    assert view["run"]["probe"]["targets"] == 3 and view["run"]["probe"]["findings"] == 3
    # the step is slow on a real PCE: the log announces it before it starts
    assert "reading the listening ports of 2 workload(s) from the PCE one by one" in \
        runlog.latest(os.path.join(str(tmp_path), "runs"))["text"]


def test_pce_failure_is_reported_and_retried_not_recorded(tmp_path, reports):
    class Down(FakePCE):
        def get(self, path, params=None, **kwargs):
            raise RuntimeError("HTTP 500")
    c = cfg(tmp_path, SCOPE_LABELS="env=prod")
    view = run(Down(), c, FakeSniffer())
    assert not view["run"]["ok"] and "GET /labels failed" in view["run"]["errors"][0]
    assert state.load(c.state_path)["last_run"] is None         # so the scheduler tries again


def test_a_restart_alone_does_not_start_a_run(tmp_path, reports):
    pce, *_ = estate()
    c = cfg(tmp_path, SCOPE_LABELS="env=prod", POLL_INTERVAL=7 * DAY)
    assert main.due(state.load(c.state_path), c, 1000.0) == "first run"
    run(pce, c, FakeSniffer(ANSWERS), now=1000.0)
    data = state.load(c.state_path)
    assert main.due(data, c, 1000.0 + DAY) is None
    assert main.due(data, c, 1000.0 + 7 * DAY) == "schedule"
    changed = cfg(tmp_path, SCOPE_LABELS="env=prod,app=shop")
    assert main.due(data, changed, 1000.0 + DAY) == "configuration changed"


def test_view_survives_a_restart(tmp_path, reports):
    pce, *_ = estate()
    c = cfg(tmp_path, SCOPE_LABELS="env=prod")
    view = run(pce, c, FakeSniffer(ANSWERS))
    assert state.load_json(c.view_path)["diff"] == view["diff"]


# -- the run log -------------------------------------------------------------

def run_log(tmp_path):
    return runlog.latest(os.path.join(str(tmp_path), "runs"))["text"]


def test_run_log_says_why_an_empty_scope_does_nothing(tmp_path, reports):
    pce, *_ = estate()
    view = run(pce, cfg(tmp_path), FakeSniffer(ANSWERS))
    text = run_log(tmp_path)
    assert view["run"]["log"].startswith("run-")
    assert "Dry run is on: this run writes nothing to the PCE" in text
    assert "3 workload(s) (3 managed, 0 unmanaged)" in text
    assert "SCOPE_LABELS is empty, so no workload is in scope" in text
    assert "or to * for every workload" in text
    assert "Run finished in" in text


def test_run_log_names_the_values_in_use_when_the_scope_matches_nothing(tmp_path, reports):
    pce, *_ = estate()
    run(pce, cfg(tmp_path, SCOPE_LABELS="env=prdo"), FakeSniffer(ANSWERS))
    text = run_log(tmp_path)
    assert "SCOPE_LABELS env=prdo matches 0 of 3 workload(s)" in text
    assert "No workload has env=prdo. Values in use for env: dev, prod" in text

    run(pce, cfg(tmp_path, SCOPE_LABELS="evn=prod"), FakeSniffer(ANSWERS), now=2000.0)
    assert "No workload has a label with key 'evn'. Label keys in use: app, env, loc, role" \
        in run_log(tmp_path)

    run(pce, cfg(tmp_path, SCOPE_LABELS="env=dev,role=db"), FakeSniffer(ANSWERS), now=3000.0)
    assert "no workload matches all of them" in run_log(tmp_path)


def test_run_log_lists_what_is_probed_what_answers_and_what_follows(tmp_path, reports):
    pce, web, db, dev = estate()
    prod = {"role": "web", "app": "shop", "env": "prod", "loc": "fra"}
    pce.workload("cam01", "10.0.0.8", prod, ports=None, managed=False)
    pce.workload("old01", "10.0.0.9", prod, ports=((6, 80),))
    run(pce, cfg(tmp_path, SCOPE_LABELS="env=prod"),
        FakeSniffer({("10.0.0.5", 443): "hybrid", ("10.0.0.5", 22): "classical"}))
    text = run_log(tmp_path)
    for line in (
        "SCOPE_LABELS env=prod matches 4 of 5 workload(s)",
        "Probe plan: 3 target(s) on 2 of 4 in-scope workload(s); not probed: 1 no port data, 1 no allowed port",
        "web01 (10.0.0.5): probe tcp/22, tcp/443",
        "cam01 (10.0.0.8, unmanaged): not probed: the PCE has no listening-port data for it. "
        "Unmanaged workloads report none. PROBE_WITHOUT_PORT_DATA=true",
        "old01 (10.0.0.9): not probed: it listens on none of PROBE_PORTS "
        "(PROBE_PORTS=22,443,500,4500,8443; it listens on tcp/80)",
        "web01 10.0.0.5 tcp/443: open, TLS, key exchange hybrid",
        "web01 10.0.0.5 tcp/22: open, SSH, key exchange classical",
        "db01 10.0.0.6 tcp/443: timeout",
        "Probe result: 3 target(s): 2 open, 1 timeout; 2 finding(s) that can be rated",
        "Decisions: 1 in-scope workload(s) have findings; 3 have none",
        "web01: observed classical (the weakest of tcp/22 SSH classical, tcp/443 TLS hybrid); pqc label is not set: "
        "would set it to classical (dry run, nothing written)",
        "Dry run: 1 label change(s) planned, nothing written",
    ):
        assert line in text, line
    assert "dev01" not in text                      # out of scope: never looked at


def test_run_log_points_at_reachability_when_no_target_answers(tmp_path, reports):
    pce, *_ = estate()
    run(pce, cfg(tmp_path, SCOPE_LABELS="*"), FakeSniffer({}))
    text = run_log(tmp_path)
    assert "Probe result: 4 target(s): 4 timeout" in text
    assert "No target answered. Probes are sent from the machine that runs Plugger" in text


def test_no_target_answering_counts_as_a_warning_of_the_run(tmp_path, reports):
    pce, *_ = estate()
    view = run(pce, cfg(tmp_path, SCOPE_LABELS="*"), FakeSniffer({}))
    warnings = view["run"]["warnings"]
    assert len(warnings) == 1 and warnings[0].startswith("No target answered.")
    text = run_log(tmp_path)
    assert text.count("No target answered.") == 1          # logged once, as a warning
    assert "Warning: No target answered." in text
    assert "0 written, 1 warning(s), 0 error(s)" in text    # and counted in the summary

    # a run where something answered has no such warning
    pce, *_ = estate()
    view = run(pce, cfg(tmp_path / "ok", SCOPE_LABELS="*"), FakeSniffer(ANSWERS))
    assert view["run"]["warnings"] == []


def test_summary_log_leaves_out_the_lines_per_workload_and_target(tmp_path, reports):
    pce, *_ = estate()
    run(pce, cfg(tmp_path, SCOPE_LABELS="env=prod", DETAILED_LOG="false"), FakeSniffer(ANSWERS))
    text = run_log(tmp_path)
    assert "Probe plan: 3 target(s)" in text and "Probe result: 3 target(s): 3 open" in text
    assert "10.0.0.5 tcp/443" not in text and "web01:" not in text


def test_a_real_run_logs_every_label_it_writes(tmp_path, reports):
    pce, web, db, dev = estate()
    run(pce, cfg(tmp_path, SCOPE_LABELS="env=prod", DRY_RUN="false"), FakeSniffer(ANSWERS))
    text = run_log(tmp_path)
    assert "Dry run is off: this run writes the pqc label" in text
    assert "Label dimension pqc: created; label values created:" in text
    assert "Wrote pqc=classical on web01 (was not set; %s)" % web in text
    assert "Wrote pqc=pq on db01 (was not set; %s)" % db in text
    assert "2 label change(s) due, 2 written" in text


def test_a_run_that_cannot_reach_the_pce_is_logged_too(tmp_path, reports):
    class Down(FakePCE):
        def get(self, path, params=None, **kwargs):
            raise RuntimeError("connection refused")
    view = run(Down(), cfg(tmp_path, SCOPE_LABELS="*"), FakeSniffer(ANSWERS))
    text = run_log(tmp_path)
    assert not view["run"]["ok"]
    assert "Error: GET /labels failed" in text and "connection refused" in text
    assert "The run did not complete. It is tried again in 10 minutes." in text


def test_the_change_cap_defaults_to_5000_and_is_all_or_nothing(tmp_path, reports):
    assert cfg(tmp_path).max_changes == 5000
    pce, web, db, dev = estate()
    at_cap = run(pce, cfg(tmp_path / "at", SCOPE_LABELS="env=prod", DRY_RUN="false",
                          MAX_LABEL_CHANGES=2), FakeSniffer(ANSWERS))
    assert at_cap["run"]["writes"]["written"] == 2               # exactly at the cap: all written

    pce, web, db, dev = estate()
    over = run(pce, cfg(tmp_path / "over", SCOPE_LABELS="env=prod", DRY_RUN="false",
                        MAX_LABEL_CHANGES=1), FakeSniffer(ANSWERS))
    assert over["run"]["writes"]["written"] == 0                 # one over: none, not the first
    assert "pqc" not in pce.labels_of(web) and "pqc" not in pce.labels_of(db)
    assert ("pqc", "hybrid") in {(l["key"], l["value"]) for l in pce.labels.values()}  # values exist
