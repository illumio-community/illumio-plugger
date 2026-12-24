#!/usr/bin/env python3
"""pqc-scout — post-quantum crypto status per workload, written to a PCE label.

A run loads the in-scope workloads, probes their TLS/SSH/IKE listeners with
quantum-sniffer, adds uploaded quantum-sniffer files, aggregates one status per
workload and writes it to the custom label dimension `pqc`. DRY_RUN is the default:
the planned label changes are shown and nothing is written.
"""

import hashlib
import ipaddress
import os
import shutil
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace

from plugger_sdk import Plugin, describe_error
from pqc_scout import aggregate, explain, ingest, normalize, probe, runlog
from pqc_scout import pce as pce_api
from pqc_scout import state as st

app = Plugin("pqc-scout")

VERSION = "0.1.4"
RETRY_AFTER_FAILURE = 600      # seconds before a run that could not reach the PCE is retried
DETAIL_PAUSE = 0.15            # pause between per-workload reads (stays under the PCE rate limit)
VIEW_ROWS = 2000


def _flag(env, name, default):
    return str(env.get(name, default)).strip().lower() in ("true", "1", "yes")


def _int(env, name, default, low=0):
    try:
        return max(low, int(str(env.get(name, default)).strip()))
    except ValueError:
        return default


def load_config(env=os.environ):
    c = SimpleNamespace()
    # Anything but an explicit "false" keeps the dry run on.
    c.dry_run = str(env.get("DRY_RUN", "true")).strip().lower() not in ("false", "0", "no")
    c.mode = {m.strip().lower() for m in str(env.get("MODE", "probe,ingest")).split(",")} \
        & {"probe", "ingest"}
    c.label_key = str(env.get("LABEL_KEY", "pqc")).strip()
    c.scope_text = str(env.get("SCOPE_LABELS", "")).strip()
    c.probe_ports = probe.parse_ports(env.get("PROBE_PORTS", "22,443,500,4500,8443"))
    c.probe_rate = _int(env, "PROBE_RATE", 10, 1)
    c.probe_timeout = _int(env, "PROBE_TIMEOUT", 5, 1)
    c.without_port_data = _flag(env, "PROBE_WITHOUT_PORT_DATA", "false")
    c.stable_runs = _int(env, "STABLE_RUNS", 2, 1)
    c.max_changes = _int(env, "MAX_LABEL_CHANGES", 5000, 0)
    c.policy = str(env.get("POLICY", "general")).strip().lower()
    c.interval = _int(env, "POLL_INTERVAL", 604800, 300)
    c.ttl_days = _int(env, "FINDING_TTL_DAYS", 30, 1)
    c.max_upload = _int(env, "MAX_UPLOAD_MB", 50, 1) * (1 << 20)
    # Anything but an explicit "false" keeps the per-workload and per-target lines.
    c.detailed_log = str(env.get("DETAILED_LOG", "true")).strip().lower() not in ("false", "0", "no")
    c.data_dir = str(env.get("DATA_DIR", "/data"))
    c.state_path = os.path.join(c.data_dir, "state.json")
    c.writelog_path = os.path.join(c.data_dir, "writelog.jsonl")
    c.upload_dir = os.path.join(c.data_dir, "uploads")
    c.view_path = os.path.join(c.data_dir, "view.json")
    c.runlog_dir = os.path.join(c.data_dir, "runs")
    c.fingerprint = hashlib.sha256(repr((
        c.dry_run, sorted(c.mode), c.label_key, c.scope_text, c.probe_ports,
        c.without_port_data, c.stable_runs, c.max_changes, c.policy)).encode()).hexdigest()[:16]
    return c


def public_config(c):
    return {"dry_run": c.dry_run, "mode": sorted(c.mode), "label_key": c.label_key,
            "scope": c.scope_text, "probe_ports": c.probe_ports, "probe_rate": c.probe_rate,
            "without_port_data": c.without_port_data, "stable_runs": c.stable_runs,
            "max_label_changes": c.max_changes, "policy": c.policy,
            "interval": c.interval, "ttl_days": c.ttl_days,
            "max_upload_mb": c.max_upload // (1 << 20)}


# ---------------------------------------------------------------------------
# Matching uploaded findings to workloads
# ---------------------------------------------------------------------------

def build_indexes(workloads):
    """{ip: [href]} and {hostname: [href]} over every workload."""
    by_ip, by_name = {}, {}
    for w in workloads:
        for ip in probe.workload_addresses(w):
            by_ip.setdefault(ip, []).append(w["href"])
        name = str(w.get("hostname") or "").strip().lower().rstrip(".")
        if name:
            by_name.setdefault(name, []).append(w["href"])
    return by_ip, by_name


def match_workload(finding, by_ip, by_name):
    """Workload for a finding: by IP, then by exact hostname. Returns (href, reason if none).

    An address or name that belongs to more than one workload matches none of them:
    a label on the wrong workload is worse than an unmatched finding.
    """
    try:
        ip = str(ipaddress.ip_address(finding["ip"]))
    except ValueError:
        ip = finding["ip"]
    owners = by_ip.get(ip, [])
    if len(owners) == 1:
        return owners[0], None
    if len(owners) > 1:
        return None, "address is used by %d workloads" % len(owners)
    for name in finding.get("names") or []:
        owners = by_name.get(str(name).strip().lower().rstrip("."), [])
        if len(owners) == 1:
            return owners[0], None
    return None, "no workload with this address or name"


# ---------------------------------------------------------------------------
# One run
# ---------------------------------------------------------------------------

def _service_rows(services):
    rows = []
    for key in sorted(services, key=lambda k: (services[k]["port"], k)):
        f = services[key]
        rows.append({"port": f["port"], "transport": f["transport"], "protocol": f["protocol"],
                     "kex_status": f["kex_status"], "auth_status": f["auth_status"],
                     "quantum_priority": f["quantum_priority"], "reason": f["reason"],
                     "detail": f.get("detail", ""), "source": f["source"],
                     "timestamp": f.get("timestamp", ""),
                     "observed_at": st.utc(f.get("observed_at"))})
    return rows


def _results_by_target(reports):
    """{(ip, port): result} over probe reports; a later result replaces an earlier one."""
    out = {}
    for report in reports:
        for r in report.get("results") or [] if isinstance(report, dict) else []:
            if isinstance(r, dict) and r.get("target_ip") and isinstance(r.get("target_port"), int):
                out[(str(r["target_ip"]), r["target_port"])] = r
    return out


def _fill_port_data(pce, workloads, sleep):
    """Listening ports are not always part of the workload list: read them per workload."""
    fetched = 0
    for w in workloads:
        if probe.listening_ports(w) is None and w.get("managed", True):
            detail = pce_api.workload_detail(pce, w["href"])
            if detail and isinstance(detail.get("services"), dict):
                w["services"] = detail["services"]
            fetched += 1
            sleep(DETAIL_PAUSE)
    return fetched


def run_cycle(pce, cfg, trigger="schedule", sources=None, now=None,
              runner=subprocess.run, sleep=time.sleep):
    """Run the pipeline once and return the dashboard view. Writes only when DRY_RUN is off."""
    now = time.time() if now is None else now
    began = time.time()
    sources = cfg.mode if sources is None else (set(sources) & cfg.mode)
    data = st.load(cfg.state_path)
    rl = runlog.RunLog(app.log, cfg.detailed_log)
    rl.say("Run started (reason: %s; sources: %s; pqc-scout %s)", trigger,
           ", ".join(sorted(sources)) or "none", VERSION)
    rl.say(explain.settings(cfg))
    rl.say(explain.dry_run(cfg))
    run = {"started": st.utc(now), "trigger": trigger, "dry_run": cfg.dry_run,
           "sources": sorted(sources), "errors": [], "warnings": [], "ok": False,
           "probe": {"targets": 0, "findings": 0, "ports": {}, "skipped": {}, "note": ""},
           "ingest": {"files": [], "findings": 0},
           "writes": {"planned": 0, "written": 0, "failed": 0, "aborted": "", "dimension": "",
                      "labels_created": []}}
    unmatched, out_of_scope, clients, rows, diff = [], [], [], [], []
    scoped, workloads = [], []

    def finish():
        run["finished"] = st.utc()
        for w in run["warnings"]:
            rl.problem("Warning: %s", w)
        for e in run["errors"]:
            rl.error("Error: %s", e)
        writes = run["writes"]
        rl.say("Run finished in %d s: %d probe target(s), %d finding(s) from probes, %d from "
               "uploads, %d label change(s) %s, %d written, %d warning(s), %d error(s)",
               time.time() - began, run["probe"]["targets"], run["probe"]["findings"],
               run["ingest"]["findings"], writes["planned"],
               "planned (dry run)" if cfg.dry_run else "due", writes["written"],
               len(run["warnings"]), len(run["errors"]))
        if run["ok"]:
            rl.say("Next scheduled run: %s (POLL_INTERVAL=%d s). Run now in the dashboard "
                   "starts one earlier.", st.utc(now + cfg.interval), cfg.interval)
        else:
            rl.say("The run did not complete. It is tried again in %d minutes.",
                   RETRY_AFTER_FAILURE // 60)
        run["log"] = rl.save(cfg.runlog_dir) or ""
        if run["ok"]:
            run["finished_ts"] = now
            data["last_run"] = run
            data["config"] = cfg.fingerprint
            st.save(cfg.state_path, data)
        view = build_view(cfg, run, rows, diff, unmatched, out_of_scope, clients,
                          len(scoped), len(workloads))
        if run["ok"]:
            st.save(cfg.view_path, view)     # the dashboard survives a restart
        return view

    try:
        scope, everything = pce_api.parse_scope(cfg.scope_text)
        pce_api.check_label_key(cfg.label_key)
    except (ValueError, pce_api.PCEError) as e:
        run["errors"].append(str(e))
        run["ok"] = True            # a configuration error: do not retry until it changes
        return finish()

    try:
        labels = pce_api.load_labels(pce)
        workloads = pce_api.load_workloads(pce)
    except pce_api.PCEError as e:
        run["errors"].append(str(e))
        return finish()

    by_href = {w["href"]: w for w in workloads}
    wl_labels = {h: pce_api.workload_labels(w, labels) for h, w in by_href.items()}
    scoped = [w for w in workloads if pce_api.in_scope(wl_labels[w["href"]], scope, everything)]
    scoped_hrefs = {w["href"] for w in scoped}
    rl.say(explain.inventory(workloads, len(labels), os.environ.get("PCE_HOST"),
                             os.environ.get("PCE_ORG_ID")))
    for line in explain.scope(cfg.scope_text, scope, everything, len(scoped), wl_labels):
        rl.say(line)
    st.forget_missing(data, set(by_href))

    fresh, closed = {}, {}
    workdir = tempfile.mkdtemp(prefix="pqc-scout-")
    try:
        # -- probe ---------------------------------------------------------
        if "probe" not in sources:
            rl.say("Probe: not part of this run (%s)", "MODE has no probe"
                   if "probe" not in cfg.mode else "only uploads were asked for")
        else:
            if not scoped:
                run["probe"]["note"] = ("SCOPE_LABELS is empty: nothing is probed"
                                        if scope is None else "no workload matches SCOPE_LABELS")
                rl.say("Probe: nothing to probe, no workload is in scope.")
            elif not cfg.probe_ports:
                run["probe"]["note"] = "PROBE_PORTS is empty: nothing is probed"
                rl.say("Probe: %s.", run["probe"]["note"])
            else:
                missing = sum(1 for w in scoped
                              if probe.listening_ports(w) is None and w.get("managed", True))
                if missing:
                    # Said before it starts: this step is silent and takes a while.
                    rl.say("Probe: reading the listening ports of %d workload(s) from the PCE one "
                           "by one (the workload list did not carry them), about %d s",
                           missing, missing * (DETAIL_PAUSE + 0.2) + 1)
                _fill_port_data(pce, scoped, sleep)
                plan = []
                targets, skipped = probe.build_targets(scoped, cfg.probe_ports,
                                                       cfg.without_port_data, plan)
                run["probe"]["targets"] = len(targets)
                run["probe"]["skipped"] = {k: v for k, v in skipped.items() if v}
                owner = {(t["ip"], t["port"]): t["href"] for t in targets}
                not_probed = ", ".join("%d %s" % (v, k.replace("_", " "))
                                       for k, v in run["probe"]["skipped"].items())
                rl.say("Probe plan: %d target(s) on %d of %d in-scope workload(s)%s",
                       len(targets), len({t["href"] for t in targets}), len(scoped),
                       "; not probed: " + not_probed if not_probed else "")
                for entry in plan:
                    rl.detail(explain.plan(entry, cfg.probe_ports))
                rl.say("Probing %d target(s), at most %d per second, %d s timeout each",
                       len(targets), cfg.probe_rate, cfg.probe_timeout)
                reports, errors = probe.run_probe(targets, cfg.probe_rate, cfg.probe_timeout,
                                                  cfg.policy, workdir, app.log, runner, sleep)
                results = _results_by_target(reports)
                # A server that insists on a server name it knows rejects the workload
                # hostname; many of those still answer a probe that sends none.
                again = [dict(t, sni=None) for t in targets if t["sni"]
                         and results.get((t["ip"], t["port"]), {}).get("status") == "error"]
                if again:
                    rl.say("Probing %d target(s) again without a server name: they answered "
                           "the first probe with an error", len(again))
                    more, more_errors = probe.run_probe(again, cfg.probe_rate, cfg.probe_timeout,
                                                        cfg.policy, workdir, app.log, runner, sleep)
                    results.update(_results_by_target(more))
                    errors += more_errors
                    run["probe"]["retried_without_name"] = len(again)
                run["warnings"] += errors[:20]
                findings, gone, run["probe"]["ports"] = normalize.from_probe_report(
                    {"results": list(results.values())})
                found = {(f["ip"], f["port"]): f for f in findings}
                for t in targets:
                    key = (t["ip"], t["port"])
                    rl.detail(explain.target_result(t, explain.name_of(by_href[t["href"]]),
                                                    results.get(key), found.get(key)))
                for f in findings:
                    href = owner.get((f["ip"], f["port"]))
                    if href:
                        fresh.setdefault(href, []).append(f)
                        run["probe"]["findings"] += 1
                for ip, port in gone:
                    href = owner.get((ip, port))
                    if href:
                        transport = "udp" if port in probe.IKE_PORTS else "tcp"
                        closed.setdefault(href, []).append("%s/%s" % (transport, port))
                run["probe"]["unanswered"] = [
                    {"hostname": by_href[owner[key]].get("hostname", ""), "ip": key[0],
                     "port": key[1], "status": str(r.get("status")),
                     "message": str(r.get("error_message") or "")[:120]}
                    for key, r in results.items()
                    if key in owner and r.get("status") not in ("open", "closed")][:200]
                counts = run["probe"]["ports"]
                rl.say("Probe result: %d target(s): %s; %d finding(s) that can be rated",
                       len(targets), ", ".join("%d %s" % (counts[k], k) for k in sorted(counts))
                       or "no result", run["probe"]["findings"])
                if targets and not counts.get("open") and not counts.get("closed"):
                    # A warning of the run: logged and counted with the others when it finishes.
                    run["warnings"].append(
                        "No target answered. Probes are sent from the machine that runs "
                        "Plugger: check that it can reach the workload addresses on "
                        "these ports (routing, firewalls, Illumio policy).")

        # -- ingest --------------------------------------------------------
        if "ingest" in sources:
            by_ip, by_name = build_indexes(workloads)
            waiting = ingest.pending(cfg.upload_dir)
            if not waiting:
                rl.say("Uploads: no file is waiting")
            for item in waiting:
                findings, seen_clients, error = ingest.load_file(item["path"], workdir, runner)
                try:
                    os.remove(item["path"])        # consumed, whatever came out of it
                except OSError:
                    pass
                matched = 0
                for f in findings:
                    href, why = match_workload(f, by_ip, by_name)
                    where = "%s %s/%d %s" % (f["ip"], f["transport"], f["port"], f["protocol"])
                    if href is None:
                        unmatched.append(dict(f, reason=why, file=item["name"]))
                        rl.detail("%s: %s: not used, %s", item["name"], where, why)
                    elif href not in scoped_hrefs:
                        out_of_scope.append(dict(f, hostname=by_href[href].get("hostname", ""),
                                                 file=item["name"]))
                        rl.detail("%s: %s: not used, workload %s is outside SCOPE_LABELS",
                                  item["name"], where, explain.name_of(by_href[href]))
                    else:
                        rl.detail("%s: %s: key exchange %s, belongs to %s", item["name"], where,
                                  f["kex_status"], explain.name_of(by_href[href]))
                        fresh.setdefault(href, []).append(f)
                        matched += 1
                for c in seen_clients:
                    owners = by_ip.get(c["ip"], [])
                    c["hostname"] = by_href[owners[0]].get("hostname", "") if len(owners) == 1 else ""
                    clients.append(c)
                run["ingest"]["files"].append({"name": item["name"], "size": item["size"],
                                               "findings": len(findings), "matched": matched,
                                               "error": error or ""})
                run["ingest"]["findings"] += len(findings)
                rl.say("Upload %s (%d bytes): %d finding(s), %d of them for workloads in scope",
                       item["name"], item["size"], len(findings), matched)
                if error:
                    run["warnings"].append("%s: %s" % (item["name"], error))
        else:
            rl.say("Uploads: not part of this run (MODE has no ingest)")
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    # -- store observations ------------------------------------------------
    for href, keys in closed.items():
        st.drop_closed(data, href, keys)
    for href, findings in fresh.items():
        st.record(data, href, by_href[href].get("hostname", ""), findings, now)
    st.expire(data, now, cfg.ttl_days)

    # -- one status per workload, and what that means for its label --------
    for w in sorted(scoped, key=lambda x: str(x.get("hostname") or x["href"]).lower()):
        href = w["href"]
        current = wl_labels[href].get(cfg.label_key)
        entry = data["workloads"].get(href)
        services = entry["services"] if entry else {}
        observed = aggregate.workload_status(services.values())
        action = "none"
        if entry:
            action, entry["candidate"], entry["streak"] = aggregate.decide(
                current, observed, entry.get("candidate"), entry.get("streak", 0),
                cfg.stable_runs, href in fresh)
        row = {"href": href, "hostname": w.get("hostname") or w.get("name") or href,
               "url": app.pce_link(href), "managed": bool(w.get("managed", True)),
               "current": current, "observed": observed, "action": action,
               "streak": entry["streak"] if entry else 0, "stable_runs": cfg.stable_runs,
               "seen_this_run": href in fresh, "services": _service_rows(services),
               "written": False}
        rows.append(row)
        if action in ("set", "change", "pending"):
            diff.append(row)

    ready = [r for r in diff if r["action"] in ("set", "change")]
    run["writes"]["planned"] = len(ready)
    over_cap = len(ready) > cfg.max_changes

    if scoped:
        silent = sum(1 for r in rows if r["action"] == "none")
        rl.say("Decisions: %d in-scope workload(s) have findings; %d have none and keep "
               "whatever %s label they have", len(rows) - silent, silent, cfg.label_key)
        for row in rows:
            line = explain.decision(row, cfg.label_key, cfg.dry_run)
            if line:
                rl.detail(line)

    # -- write ---------------------------------------------------------------
    if cfg.dry_run:
        if ready:
            rl.say("Dry run: %d label change(s) planned, nothing written. DRY_RUN=false "
                   "writes them.", len(ready))
        else:
            rl.say("Dry run: no label change is planned.")
        if over_cap:
            run["warnings"].append(
                "%d workloads would change, more than MAX_LABEL_CHANGES=%d: a real run would "
                "write nothing" % (len(ready), cfg.max_changes))
    else:
        try:
            run["writes"]["dimension"] = pce_api.ensure_dimension(
                pce, cfg.label_key, cfg.label_key.upper())
            value_hrefs, created = pce_api.ensure_labels(pce, cfg.label_key, labels)
            run["writes"]["labels_created"] = created
            rl.say("Label dimension %s: %s%s", cfg.label_key, run["writes"]["dimension"],
                   "; label values created: " + ", ".join(created) if created else "")
            if over_cap:
                run["writes"]["aborted"] = (
                    "%d workloads would change, more than MAX_LABEL_CHANGES=%d: nothing was "
                    "written" % (len(ready), cfg.max_changes))
                run["errors"].append(run["writes"]["aborted"])
            else:
                for row in ready:
                    try:
                        old, others = pce_api.set_workload_label(
                            pce, row["href"], cfg.label_key, value_hrefs[row["observed"]], labels)
                    except pce_api.LabelIntegrityError as e:
                        run["errors"].append("%s Writing stopped." % e)
                        break
                    except pce_api.PCEError as e:
                        run["writes"]["failed"] += 1
                        run["warnings"].append(str(e))
                        continue
                    entry = st.entry(data, row["href"])
                    entry["candidate"], entry["streak"] = None, 0
                    entry["last_written"] = {"value": row["observed"], "at": st.utc()}
                    st.append_writelog(cfg.writelog_path, {
                        "at": st.utc(), "run": run["started"], "workload": row["href"],
                        "hostname": row["hostname"], "dimension": cfg.label_key,
                        "old": old, "new": row["observed"], "other_labels": len(others),
                        "findings": [{k: s[k] for k in ("port", "transport", "protocol",
                                                        "kex_status", "source", "timestamp")}
                                     for s in row["services"]]})
                    rl.say("Wrote %s=%s on %s (was %s; %s)", cfg.label_key, row["observed"],
                           row["hostname"], old or "not set", row["href"])
                    row["written"], row["previous"], row["current"] = True, old, row["observed"]
                    run["writes"]["written"] += 1
        except pce_api.PCEError as e:
            run["errors"].append(str(e))

    run["ok"] = True
    view = finish()
    publish_report(cfg, run, view)
    return view


def build_view(cfg, run, rows, diff, unmatched, out_of_scope, clients, scoped_count, total):
    labels = {s: 0 for s in aggregate.STATUSES}
    labels["none"] = 0
    observed = {s: 0 for s in aggregate.STATUSES}
    for r in rows:
        labels[r["current"] if r["current"] in labels else "none"] += 1
        if r["observed"]:
            observed[r["observed"]] += 1
    with_findings = [r for r in rows if r["services"]]
    return {
        "config": public_config(cfg), "run": run,
        "scope": {"in_scope": scoped_count, "total": total},
        "counts": {"labels": labels, "observed": observed},
        "diff": [{k: r[k] for k in ("href", "hostname", "url", "current", "observed", "action",
                                    "streak", "stable_runs", "written", "services")}
                 | {"previous": r.get("previous")} for r in diff[:VIEW_ROWS]],
        "workloads": with_findings[:VIEW_ROWS],
        "workloads_total": len(with_findings),
        "unmatched": unmatched[:500], "out_of_scope": out_of_scope[:500],
        "clients": clients[:500],
    }


def publish_report(cfg, run, view):
    did_something = run["probe"]["targets"] or run["ingest"]["files"] or run["errors"]
    if not did_something:
        return
    w = run["writes"]
    if run["errors"]:
        title, severity = "PQC Scout: run finished with errors", "warning"
    elif cfg.dry_run:
        title, severity = "PQC Scout: %d label change(s) planned (dry run)" % w["planned"], "info"
    else:
        title, severity = "PQC Scout: %d label(s) written" % w["written"], "info"
    obs = view["counts"]["observed"]
    lines = ["## Observed status (in-scope workloads)"]
    lines += ["- %s: %d" % (s, obs[s]) for s in aggregate.STATUSES]
    lines += ["", "## Run",
              "- probe targets: %d, findings: %d" % (run["probe"]["targets"], run["probe"]["findings"]),
              "- uploaded files: %d, findings: %d" % (len(run["ingest"]["files"]), run["ingest"]["findings"]),
              "- unmatched findings: %d" % len(view["unmatched"])]
    changes = [d for d in view["diff"] if d["action"] in ("set", "change")]
    if changes:
        lines += ["", "## Label changes%s" % (" (planned, nothing written)" if cfg.dry_run else "")]
        lines += ["- %s: %s -> %s" % (d["hostname"],
                                      (d.get("previous") if d["written"] else d["current"]) or "none",
                                      d["observed"])
                  for d in changes[:30]]
        if len(changes) > 30:
            lines.append("- and %d more" % (len(changes) - 30))
    pending = sum(1 for d in view["diff"] if d["action"] == "pending")
    if pending:
        lines.append("- %d change(s) wait for another agreeing run" % pending)
    lines += ["", "## Problems"] + ["- %s" % e for e in run["errors"] + run["warnings"][:10]] \
        if run["errors"] or run["warnings"] else []
    app.report(title, "\n".join(lines), severity, ["pqc", "labels"],
               {"observed": obs, "planned": w["planned"], "written": w["written"],
                "dry_run": cfg.dry_run, "unmatched": len(view["unmatched"])})


# ---------------------------------------------------------------------------
# Scheduling, API, dashboard
# ---------------------------------------------------------------------------

CFG = load_config()
_run_lock = threading.Lock()
_wake = threading.Event()
_requested = []                 # [(trigger, sources)] set by the API
_view = {"config": public_config(CFG), "run": None, "scope": {"in_scope": 0, "total": 0},
         "counts": None, "diff": [], "workloads": [], "workloads_total": 0, "unmatched": [],
         "out_of_scope": [], "clients": []}
_status = {"running": False, "retry_at": 0}


def due(data, cfg, now):
    """Why a run is due now, or None. A restart alone does not start a probe run."""
    last = data.get("last_run")
    if not last:
        return "first run"
    if data.get("config") != cfg.fingerprint:
        return "configuration changed"
    if now - last.get("finished_ts", 0) >= cfg.interval:
        return "schedule"
    return None


def _run(trigger, sources=None):
    global _view
    with _run_lock:
        _status["running"] = True
        try:
            view = run_cycle(app.pce, CFG, trigger, sources)
            _status["retry_at"] = 0 if view["run"]["ok"] else time.time() + RETRY_AFTER_FAILURE
            if view["run"]["ok"] or not _view["run"]:
                _view = view
            else:
                _view = dict(_view, run=view["run"])   # keep the last good tables, show the error
        except Exception as e:  # noqa: BLE001 — the scheduler must survive any run
            app.log.exception("Run failed")
            _status["retry_at"] = time.time() + RETRY_AFTER_FAILURE
            _view = dict(_view, run={"started": st.utc(), "trigger": trigger, "ok": False,
                                     "errors": [describe_error(e)], "warnings": []})
        finally:
            _status["running"] = False


def _scheduler():
    global _view
    saved = st.load_json(CFG.view_path)
    if isinstance(saved, dict) and saved.get("run"):
        _view = dict(saved, config=public_config(CFG))
    last = st.load(CFG.state_path).get("last_run")
    if last and not due(st.load(CFG.state_path), CFG, time.time()):
        # A restart alone starts no run: say so, or the log looks as if nothing works.
        app.log.info("No run is due: the last one finished %s and the settings are unchanged. "
                     "The next is due %s. Run now in the dashboard starts one earlier.",
                     last.get("finished", "?"),
                     st.utc(last.get("finished_ts", 0) + CFG.interval))
    while True:
        if _requested:
            trigger, sources = _requested.pop(0)
            _run(trigger, sources)
            continue
        now = time.time()
        reason = due(st.load(CFG.state_path), CFG, now)
        if reason and now >= _status["retry_at"]:
            _run(reason)
            continue
        _wake.wait(timeout=30)
        _wake.clear()


@app.api("GET", "/api/state")
def api_state(request):
    return dict(_view, running=_status["running"],
                pending_uploads=[{"name": p["name"], "size": p["size"]}
                                 for p in ingest.pending(CFG.upload_dir)],
                writelog=st.read_writelog(CFG.writelog_path, 50))


@app.api("GET", "/api/writelog")
def api_writelog(request):
    return st.read_writelog(CFG.writelog_path)


@app.api("GET", "/api/runlog")
def api_runlog(request):
    return runlog.latest(CFG.runlog_dir)


@app.api("POST", "/api/run")
def api_run(request):
    sources = {"ingest"} if request.query.get("source") == "ingest" else None
    if _status["running"] or _requested:
        return {"status": "already running"}, 409
    _requested.append(("manual", sources))
    _wake.set()
    return {"status": "started"}


@app.api("POST", "/api/upload")
def api_upload(request):
    if "ingest" not in CFG.mode:
        return {"error": "MODE does not include ingest"}, 400
    try:
        stored = ingest.store_upload(CFG.upload_dir, request.query.get("filename", "upload"),
                                     request.body, CFG.max_upload)
    except ValueError as e:
        return {"error": str(e)}, 400
    app.log.info("Upload stored: %s (%d bytes, %s)", stored["name"], stored["size"], stored["type"])
    return stored


with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui", "dashboard.html")) as _fh:
    DASHBOARD_HTML = _fh.read()


@app.dashboard
def dashboard():
    return DASHBOARD_HTML


if __name__ == "__main__":
    app.max_body_bytes = CFG.max_upload
    app.log.info("pqc-scout %s", VERSION)
    app.log.info(explain.settings(CFG))
    app.log.info(explain.dry_run(CFG))
    if not CFG.scope_text:
        app.log.warning("SCOPE_LABELS is empty: no workload is in scope, so a run probes and "
                        "labels nothing. Set it to label pairs such as env=prod, or to * for "
                        "every workload.")
    if not os.access(CFG.data_dir, os.W_OK):
        app.log.error("%s is not writable by uid %d: findings, uploads and the write log "
                      "cannot be stored", CFG.data_dir, os.getuid())
    threading.Thread(target=_scheduler, daemon=True).start()
    app.run()
