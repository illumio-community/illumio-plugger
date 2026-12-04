"""
rule-hit-count — surface per-rule hit counts from the PCE's Rule Hit Count report.

The PCE only exposes rule hits through its Reports feature (no field on the rule
objects, no dedicated endpoint). This plugin drives that report over the API:

  1. check that hit counting is enabled (firewall_settings scopes + report template)
  2. request a report for the rolling LOOKBACK_DAYS window -> hit totals, last hit
  3. request one report per missing UTC day -> per-day history in SQLite (/data),
     which outlives the PCE's 90-day retention
  4. join the hits onto the active rule catalogue (rule sets, deny rules,
     enforcement boundaries) so rules that were never hit show up as unused

Read-only with respect to policy: it creates PCE *reports* (and deletes them
again by default) but never touches rules or settings.
"""

import csv
import datetime as dt
import io
import json
import os
import re
import sqlite3
import threading
import time

import requests
from plugger_sdk import Plugin

app = Plugin("rule-hit-count")

DATA_DIR = os.environ.get("DATA_DIR", "/data")
PCE_MAX_RETENTION_DAYS = 90
TEMPLATE = "rule_hit_count_report"
CSV_COLUMNS = {
    "Rule HREF": "rule_href",
    "Rule Name": "rule_name",
    "Rule Set HREF": "ruleset_href",
    "Rule Set Name": "ruleset_name",
    "Rule Hit Count": "hits",
    "Days Since Last Hit": "days_since_last_hit",
    "Last Updated Timestamp": "last_updated",
    "Last Updated By": "last_updated_by",
    "Start Date": "start_date",
    "End Date": "end_date",
}


def env_int(name, default, lo=None, hi=None):
    try:
        v = int(os.environ.get(name, str(default)))
    except ValueError:
        v = default
    if lo is not None:
        v = max(lo, v)
    if hi is not None:
        v = min(hi, v)
    return v


def env_bool(name, default="true"):
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes", "on")


# ---------------------------------------------------------------------------
# PCE client (plain requests; hrefs from the PCE are passed through unchanged)
# ---------------------------------------------------------------------------

class PCE:
    def __init__(self):
        host = os.environ["PCE_HOST"]
        port = os.environ.get("PCE_PORT", "443")
        self.org = f"/orgs/{os.environ.get('PCE_ORG_ID', '1')}"
        self.base = f"https://{host}:{port}/api/v2"
        self.s = requests.Session()
        self.s.auth = (os.environ["PCE_API_KEY"], os.environ["PCE_API_SECRET"])
        self.s.verify = not env_bool("PCE_TLS_SKIP_VERIFY", "true")
        if not self.s.verify:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        self.s.headers["Accept"] = "application/json"

    def url(self, path):
        if path.startswith("/orgs/") or path.startswith("/product_version"):
            return self.base + path
        return self.base + self.org + path

    def get(self, path, **kw):
        return self.s.get(self.url(path), timeout=kw.pop("timeout", 60), **kw)

    def post(self, path, body):
        return self.s.post(self.url(path), json=body, timeout=60)

    def delete(self, path):
        return self.s.delete(self.url(path), timeout=60)

    def get_json(self, path, **params):
        r = self.get(path, params=params or None)
        if r.status_code != 200:
            raise RuntimeError(f"GET {path} -> HTTP {r.status_code}: {r.text[:200]}")
        return r.json()


# ---------------------------------------------------------------------------
# Pure helpers (unit-tested, no PCE)
# ---------------------------------------------------------------------------

def kind_of(href):
    if "/deny_rules/" in href:
        return "deny"
    if "/enforcement_boundaries/" in href:
        return "boundary"
    if "/sec_rules/" in href:
        return "allow"
    return "other"


def parse_csv(text):
    """Rows of the Rule Hit Count CSV as dicts with normalised keys and ints.
    `days_since_last_hit` is None when the PCE reports -1 (never hit)."""
    text = text.lstrip("﻿")
    stripped = text.lstrip()
    if stripped.startswith("[") or stripped.startswith("{"):
        raise ValueError("report download is JSON, expected the CSV rule hit count report")
    reader = csv.DictReader(io.StringIO(text))
    rows = []
    for raw in reader:
        row = {}
        for col, key in CSV_COLUMNS.items():
            row[key] = (raw.get(col) or "").strip()
        if not row["rule_href"]:
            continue
        row["hits"] = _to_int(row["hits"], 0)
        days = _to_int(row["days_since_last_hit"], -1)
        row["days_since_last_hit"] = None if days < 0 else days
        row["kind"] = kind_of(row["rule_href"])
        rows.append(row)
    return rows


def _to_int(s, default):
    try:
        return int(float(s))
    except (TypeError, ValueError):
        return default


def utc_today():
    return dt.datetime.now(dt.timezone.utc).date()


def missing_days(last_day, today, backfill, retention=PCE_MAX_RETENTION_DAYS):
    """UTC days (ISO strings) still to collect, oldest first: everything after
    `last_day` up to yesterday, never more than `backfill` days per call and never
    older than the PCE retention window."""
    if backfill <= 0:
        return []
    yesterday = today - dt.timedelta(days=1)
    oldest_allowed = today - dt.timedelta(days=retention - 1)
    if last_day is None:
        start = yesterday - dt.timedelta(days=backfill - 1)
    else:
        start = dt.date.fromisoformat(last_day) + dt.timedelta(days=1)
    start = max(start, oldest_allowed)
    days = []
    d = start
    while d <= yesterday and len(days) < backfill:
        days.append(d.isoformat())
        d += dt.timedelta(days=1)
    return days


def console_url(href):
    m = re.match(r".*/orgs/\d+/(.*)", href or "")
    path = m.group(1) if m else (href or "").lstrip("/")
    for a, b in (("sec_policy/draft/", ""), ("sec_policy/active/", ""), ("sec_policy/", ""),
                 ("rule_sets/", "rulesets/"), ("enforcement_boundaries/", "boundaries/")):
        path = path.replace(a, b)
    return f"https://{app.env('PCE_HOST', 'localhost')}/#/{path}"


# ---------------------------------------------------------------------------
# Store (SQLite under /data)
# ---------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS daily (
  day TEXT NOT NULL, rule_href TEXT NOT NULL, hits INTEGER NOT NULL,
  PRIMARY KEY (day, rule_href));
CREATE TABLE IF NOT EXISTS rules (
  rule_href TEXT PRIMARY KEY, kind TEXT, ruleset_href TEXT, ruleset_name TEXT,
  position INTEGER, note TEXT, summary TEXT, enabled INTEGER,
  window_hits INTEGER, window_days INTEGER, days_since_last_hit INTEGER,
  in_report INTEGER, updated_at TEXT);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, started_at TEXT, finished_at TEXT,
  ok INTEGER, message TEXT, rules INTEGER, window_hits INTEGER, days_collected TEXT);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


class Store:
    def __init__(self, path):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.path = path
        self.lock = threading.Lock()
        with self._conn() as c:
            c.executescript(SCHEMA)

    def _conn(self):
        c = sqlite3.connect(self.path, timeout=30)
        c.row_factory = sqlite3.Row
        return c

    # meta
    def get_meta(self, key, default=None):
        with self._conn() as c:
            r = c.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return r["value"] if r else default

    def set_meta(self, key, value):
        with self.lock, self._conn() as c:
            c.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (key, str(value)))

    # daily history
    def last_day(self):
        with self._conn() as c:
            r = c.execute("SELECT MAX(day) AS d FROM daily").fetchone()
        return r["d"] if r and r["d"] else None

    def put_day(self, day, rows):
        with self.lock, self._conn() as c:
            c.execute("DELETE FROM daily WHERE day=?", (day,))
            c.executemany("INSERT INTO daily(day, rule_href, hits) VALUES (?, ?, ?)",
                          [(day, r["rule_href"], r["hits"]) for r in rows if r["hits"]])
            # a collected day with zero hits still counts as collected
            c.execute("INSERT OR REPLACE INTO meta(key, value) VALUES ('last_collected_day', MAX(?, COALESCE((SELECT value FROM meta WHERE key='last_collected_day'), '')))", (day,))

    def last_collected_day(self):
        return self.get_meta("last_collected_day") or self.last_day()

    def trend(self, days=90):
        since = (utc_today() - dt.timedelta(days=days)).isoformat()
        with self._conn() as c:
            rows = c.execute("SELECT day, SUM(hits) AS hits, COUNT(*) AS rules FROM daily WHERE day>=? GROUP BY day ORDER BY day", (since,)).fetchall()
        return [dict(r) for r in rows]

    def rule_series(self, href, days=90):
        since = (utc_today() - dt.timedelta(days=days)).isoformat()
        with self._conn() as c:
            rows = c.execute("SELECT day, hits FROM daily WHERE rule_href=? AND day>=? ORDER BY day", (href, since)).fetchall()
        return [dict(r) for r in rows]

    def collected_days(self):
        with self._conn() as c:
            r = c.execute("SELECT COUNT(DISTINCT day) AS n, MIN(day) AS first FROM daily").fetchone()
        return (r["n"] or 0, r["first"])

    # catalogue + window totals
    def replace_rules(self, rules):
        now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.lock, self._conn() as c:
            c.execute("DELETE FROM rules")
            c.executemany(
                "INSERT INTO rules VALUES (:rule_href, :kind, :ruleset_href, :ruleset_name, :position, :note, :summary, :enabled, :window_hits, :window_days, :days_since_last_hit, :in_report, :updated_at)",
                [dict(r, updated_at=now) for r in rules])

    def rules(self):
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM rules").fetchall()]

    # runs
    def add_run(self, started_at, ok, message, rules=0, window_hits=0, days=None):
        now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.lock, self._conn() as c:
            c.execute("INSERT INTO runs(started_at, finished_at, ok, message, rules, window_hits, days_collected) VALUES (?,?,?,?,?,?,?)",
                      (started_at, now, 1 if ok else 0, message, rules, window_hits, ",".join(days or [])))
            c.execute("DELETE FROM runs WHERE id NOT IN (SELECT id FROM runs ORDER BY id DESC LIMIT 50)")

    def last_runs(self, n=10):
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (n,)).fetchall()]


# ---------------------------------------------------------------------------
# Collection
# ---------------------------------------------------------------------------

def check_status(pce):
    """Is rule hit counting switched on? Both halves must be: VEN scopes in the
    active firewall settings and the report template enabled on the PCE."""
    status = {"checked_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    try:
        status["pce_version"] = pce.get_json("/product_version").get("version", "")
    except Exception as e:  # noqa
        status["pce_version"] = ""
        app.log.warning("product_version: %s", e)
    tmpl = pce.get_json(f"/report_templates/{TEMPLATE}")
    status["template_enabled"] = bool(tmpl.get("enabled"))
    fw = pce.get_json("/sec_policy/active/firewall_settings")
    scopes = fw.get("rule_hit_count_enabled_scopes") or []
    status["scopes"] = [scope_text(s) for s in scopes]
    status["scopes_enabled"] = len(scopes) > 0
    draft = pce.get_json("/sec_policy/draft/firewall_settings").get("rule_hit_count_enabled_scopes") or []
    status["draft_pending"] = bool(draft) and not scopes
    status["enabled"] = status["template_enabled"] and status["scopes_enabled"]
    return status


def scope_text(scope):
    if not scope:
        return "All workloads"
    parts = []
    for actor in scope:
        href = (actor.get("label") or {}).get("href")
        if href:
            k, v = app.resolve_label(href)
            parts.append(f"{k}={v}" if k else href.rsplit("/", 1)[-1])
        elif (actor.get("label_group") or {}).get("href"):
            parts.append("group " + actor["label_group"]["href"].rsplit("/", 1)[-1])
    return ", ".join(parts) or "All workloads"


def run_report(pce, time_range, description):
    """Create a rule hit count report, wait for it, download and parse it."""
    body = {
        "report_template": {"href": f"{pce.org}/report_templates/{TEMPLATE}"},
        "description": description,
        "report_parameters": {"report_time_range": time_range, "rule_sets": []},
        "send_by_email": False,
    }
    r = pce.post("/reports", body)
    if r.status_code not in (200, 201):
        raise RuntimeError(f"create report -> HTTP {r.status_code}: {r.text[:300]}")
    href = r.json()["href"]
    deadline = time.monotonic() + env_int("REPORT_TIMEOUT", 900, 30)
    delay = 3
    try:
        while True:
            rep = pce.get_json(href)
            st = rep.get("status", "")
            if st == "done":
                break
            if st in ("failed", "error", "cancelled", "canceled"):
                raise RuntimeError(f"report {href} ended with status {st}")
            if time.monotonic() > deadline:
                raise RuntimeError(f"report {href} not done after REPORT_TIMEOUT (status {st}, {rep.get('progress_percentage')}%)")
            time.sleep(delay)
            delay = min(delay * 1.5, 20)
        dl = pce.get(href + "/download", headers={"Accept": "*/*"}, timeout=300)
        if dl.status_code != 200:
            raise RuntimeError(f"download {href} -> HTTP {dl.status_code}")
        return parse_csv(dl.content.decode("utf-8", errors="replace"))
    finally:
        if env_bool("DELETE_PCE_REPORTS", "true"):
            try:
                d = pce.delete(href)
                if d.status_code not in (200, 204, 404):
                    app.log.info("delete report %s -> HTTP %s (leaving it on the PCE)", href, d.status_code)
            except Exception as e:  # noqa
                app.log.info("delete report %s failed: %s", href, e)


def fetch_catalogue(pce):
    """Every active allow rule, deny rule and enforcement boundary with a human
    summary, keyed by href. The report only names rules by their Note, so the
    catalogue supplies ruleset, position and a who-talks-to-whom summary."""
    names = {}
    for path, key in (("/sec_policy/active/label_groups", "name"), ("/sec_policy/active/ip_lists", "name"),
                      ("/sec_policy/active/services", "name")):
        try:
            for o in pce.get_json(path, max_results=10000):
                names[o["href"]] = o.get(key) or ""
        except Exception as e:  # noqa
            app.log.warning("catalogue %s: %s", path, e)

    def actor_text(actors):
        out = []
        for a in actors or []:
            if not isinstance(a, dict):
                continue
            if a.get("actors") == "ams":
                out.append("All workloads")
            elif a.get("label"):
                k, v = app.resolve_label(a["label"]["href"])
                out.append(f"{k}={v}" if k else a["label"]["href"].rsplit("/", 1)[-1])
            elif a.get("label_group"):
                out.append("group:" + (names.get(a["label_group"]["href"]) or "?"))
            elif a.get("ip_list"):
                out.append("iplist:" + (names.get(a["ip_list"]["href"]) or "?"))
            elif a.get("workload"):
                out.append("workload:" + ((a["workload"].get("name") or a["workload"].get("hostname") or a["workload"]["href"].rsplit("/", 1)[-1])))
            elif a.get("virtual_service"):
                out.append("vs:" + (a["virtual_service"].get("name") or "?"))
            elif a.get("virtual_server"):
                out.append("vserver")
        return ", ".join(out) or "—"

    def service_text(services):
        out = []
        for s in services or []:
            if not isinstance(s, dict):
                continue
            if s.get("href"):
                out.append(names.get(s["href"]) or s["href"].rsplit("/", 1)[-1])
            elif "port" in s:
                proto = {6: "tcp", 17: "udp", 1: "icmp"}.get(s.get("proto"), str(s.get("proto", "")))
                port = str(s["port"]) + (f"-{s['to_port']}" if s.get("to_port") else "")
                out.append(f"{port}/{proto}")
            elif s.get("proto") is not None:
                out.append({6: "tcp", 17: "udp", 1: "icmp"}.get(s.get("proto"), str(s.get("proto"))))
        return ", ".join(out) or "any"

    catalogue = {}
    for rs in pce.get_json("/sec_policy/active/rule_sets", max_results=10000, representation="rule_set_services_labels_and_names"):
        rs_name = rs.get("name") or rs["href"].rsplit("/", 1)[-1]
        for rule_key, kind in (("rules", "allow"), ("deny_rules", "deny")):
            for i, rule in enumerate(rs.get(rule_key) or [], 1):
                src = actor_text(rule.get("consumers"))
                dst = actor_text(rule.get("providers"))
                svc = service_text(rule.get("ingress_services"))
                catalogue[rule["href"]] = {
                    "rule_href": rule["href"], "kind": kind, "ruleset_href": rs["href"], "ruleset_name": rs_name,
                    "position": i, "note": (rule.get("description") or "").strip(),
                    "summary": f"{src} → {dst} : {svc}", "enabled": 1 if rule.get("enabled", True) and rs.get("enabled", True) else 0,
                }
    try:
        for b in pce.get_json("/sec_policy/active/enforcement_boundaries", max_results=10000):
            catalogue[b["href"]] = {
                "rule_href": b["href"], "kind": "boundary", "ruleset_href": "", "ruleset_name": "Enforcement boundaries",
                "position": None, "note": (b.get("name") or "").strip(),
                "summary": f"{actor_text(b.get('consumers'))} → {actor_text(b.get('providers'))} : {service_text(b.get('ingress_services'))}",
                "enabled": 1 if b.get("enabled", True) else 0,
            }
    except Exception as e:  # noqa
        app.log.warning("enforcement boundaries: %s", e)
    return catalogue


def merge(catalogue, report_rows, window_days):
    """Join the rolling-window report onto the catalogue. Rules the report does
    not mention get 0 hits; report rows for rules missing from the catalogue
    (just deleted, or a boundary we could not list) are kept with what the
    report says about them."""
    by_href = {r["rule_href"]: r for r in report_rows}
    rules = []
    for href, c in catalogue.items():
        r = by_href.pop(href, None)
        rules.append(dict(c, window_hits=r["hits"] if r else 0, window_days=window_days,
                          days_since_last_hit=r["days_since_last_hit"] if r else None, in_report=1 if r else 0))
    for href, r in by_href.items():
        rules.append({
            "rule_href": href, "kind": r["kind"], "ruleset_href": r["ruleset_href"], "ruleset_name": r["ruleset_name"] or ("Enforcement boundaries" if r["kind"] == "boundary" else ""),
            "position": None, "note": r["rule_name"], "summary": "(not in the active policy catalogue)", "enabled": 1,
            "window_hits": r["hits"], "window_days": window_days, "days_since_last_hit": r["days_since_last_hit"], "in_report": 1,
        })
    return rules


def classify(rule, unused_days):
    """unused / idle / active, from window hits and days since the last hit."""
    if not rule.get("enabled", 1):
        return "disabled"
    hits = rule.get("window_hits") or 0
    dsl = rule.get("days_since_last_hit")
    if hits == 0 and dsl is None:
        return "unused"
    if dsl is not None and dsl >= unused_days:
        return "idle"
    if hits == 0:
        return "idle"
    return "active"


def summarize(rules, unused_days):
    s = {"rules": len(rules), "unused": 0, "idle": 0, "active": 0, "disabled": 0, "window_hits": 0,
         "by_kind": {}, "rulesets": {}}
    for r in rules:
        cls = classify(r, unused_days)
        s[cls] += 1
        s["window_hits"] += r.get("window_hits") or 0
        k = s["by_kind"].setdefault(r["kind"], {"rules": 0, "hits": 0, "unused": 0})
        k["rules"] += 1
        k["hits"] += r.get("window_hits") or 0
        k["unused"] += 1 if cls == "unused" else 0
        rs = s["rulesets"].setdefault(r["ruleset_href"] or r["ruleset_name"], {"name": r["ruleset_name"], "href": r["ruleset_href"], "rules": 0, "hits": 0, "unused": 0, "idle": 0})
        rs["rules"] += 1
        rs["hits"] += r.get("window_hits") or 0
        rs["unused"] += 1 if cls == "unused" else 0
        rs["idle"] += 1 if cls == "idle" else 0
    s["rulesets"] = sorted(s["rulesets"].values(), key=lambda x: (-x["hits"], x["name"]))
    return s


store = None


def get_store():
    global store
    if store is None:
        store = Store(os.path.join(DATA_DIR, "hits.db"))
    return store


@app.poll(interval_env="POLL_INTERVAL", default=86400)
def collect(_sdk_pce):
    st = get_store()
    started = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    pce = PCE()
    lookback = env_int("LOOKBACK_DAYS", 90, 1, PCE_MAX_RETENTION_DAYS)
    unused_days = env_int("UNUSED_DAYS", 30, 1)
    app.update_state({"collecting": True})
    try:
        status = check_status(pce)
        app.update_state({"status": status})
        if not status["enabled"]:
            msg = "rule hit counting is not enabled on the PCE"
            app.log.warning("%s (template_enabled=%s scopes=%s)", msg, status["template_enabled"], status["scopes_enabled"])
            st.add_run(started, False, msg)
            maybe_report_disabled(st, status)
            return

        today = utc_today()
        days = missing_days(st.last_collected_day(), today, env_int("BACKFILL_DAYS", 7, 0, 60))
        for day in days:
            rows = run_report(pce, {"start_date": f"{day}T00:00:00Z", "end_date": f"{day}T23:59:59Z"}, f"plugger rule-hit-count {day}")
            st.put_day(day, rows)
            app.log.info("day %s: %d rules with hits, %d hits", day, sum(1 for r in rows if r["hits"]), sum(r["hits"] for r in rows))

        rows = run_report(pce, {"last_num_days": lookback}, f"plugger rule-hit-count last {lookback} days")
        catalogue = fetch_catalogue(pce)
        rules = merge(catalogue, rows, lookback)
        st.replace_rules(rules)
        summary = summarize(rules, unused_days)
        st.add_run(started, True, "ok", summary["rules"], summary["window_hits"], days)
        st.set_meta("last_success", started)
        app.update_state({"summary": summary, "last_success": started})
        app.log.info("collected: %d rules, %d hits in %dd, %d unused, %d idle, days=%s",
                     summary["rules"], summary["window_hits"], lookback, summary["unused"], summary["idle"], ",".join(days) or "-")
        maybe_report_digest(st, rules, summary, lookback, unused_days)
    except Exception as e:  # noqa
        app.log.exception("collection failed")
        st.add_run(started, False, str(e)[:500])
    finally:
        app.update_state({"collecting": False})


def maybe_report_disabled(st, status):
    if _digest_due(st, "last_disabled_report"):
        app.report("Rule hit counting is disabled on the PCE",
                   "The rule-hit-count plugin cannot collect anything until rule hit counting is enabled.\n\n"
                   f"- report template enabled: **{status['template_enabled']}**\n"
                   f"- firewall settings scopes (active): **{status['scopes_enabled']}**\n\n"
                   "See the plugin README for the two API calls that switch it on.",
                   severity="warning", tags=["policy", "rule-hit-count", "configuration"], data=status)
        st.set_meta("last_disabled_report", time.time())


def maybe_report_digest(st, rules, summary, lookback, unused_days):
    if not _digest_due(st, "last_digest"):
        return
    unused = [r for r in rules if classify(r, unused_days) == "unused"]
    idle = [r for r in rules if classify(r, unused_days) == "idle"]
    lines = [f"## Rule hit count — last {lookback} days", "",
             f"- **{summary['rules']}** active rules, **{summary['window_hits']:,}** hits",
             f"- **{len(unused)}** never hit, **{len(idle)}** idle (no hit for {unused_days}+ days), **{summary['active']}** active", ""]
    if unused:
        lines.append("### Never hit")
        by_rs = {}
        for r in unused:
            by_rs.setdefault(r["ruleset_name"], []).append(r)
        for rs_name, rs_rules in sorted(by_rs.items(), key=lambda x: -len(x[1]))[:15]:
            lines.append(f"- **{rs_name}**: {len(rs_rules)} rule(s) — " + "; ".join(
                (f"#{r['position']} " if r.get("position") else "") + r["summary"] for r in rs_rules[:3]) + (" …" if len(rs_rules) > 3 else ""))
    severity = "warning" if unused else "info"
    app.report(f"{len(unused)} rules never hit in {lookback} days", "\n".join(lines), severity=severity,
               tags=["policy", "hygiene", "rule-hit-count"],
               data={"rules": summary["rules"], "unused": len(unused), "idle": len(idle), "active": summary["active"],
                     "window_hits": summary["window_hits"], "lookback_days": lookback})
    st.set_meta("last_digest", time.time())


def _digest_due(st, key):
    interval = env_int("REPORT_INTERVAL_DAYS", 7, 0)
    if interval <= 0:
        return False
    last = float(st.get_meta(key, "0") or 0)
    return time.time() - last >= interval * 86400


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------

@app.api("GET", "/api/status")
def api_status(_req):
    st = get_store()
    n_days, first_day = st.collected_days()
    return {
        "status": app.state.get("status"),
        "collecting": app.state.get("collecting", False),
        "last_success": st.get_meta("last_success"),
        "runs": st.last_runs(10),
        "history_days": n_days, "history_first_day": first_day,
        "config": {"lookback_days": env_int("LOOKBACK_DAYS", 90, 1, PCE_MAX_RETENTION_DAYS), "unused_days": env_int("UNUSED_DAYS", 30, 1),
                   "poll_interval": env_int("POLL_INTERVAL", 86400, 1), "backfill_days": env_int("BACKFILL_DAYS", 7, 0, 60),
                   "report_interval_days": env_int("REPORT_INTERVAL_DAYS", 7, 0)},
        "pce_host": app.env("PCE_HOST", ""),
    }


@app.api("GET", "/api/rules")
def api_rules(_req):
    st = get_store()
    unused_days = env_int("UNUSED_DAYS", 30, 1)
    rules = st.rules()
    for r in rules:
        r["class"] = classify(r, unused_days)
        r["url"] = console_url(r["ruleset_href"] or r["rule_href"])
    return {"rules": rules, "summary": summarize(rules, unused_days), "updated_at": rules[0]["updated_at"] if rules else None}


@app.api("GET", "/api/trend")
def api_trend(req):
    st = get_store()
    days = _to_int(req.query.get("days", "90"), 90)
    href = req.query.get("rule")
    if href:
        return {"series": st.rule_series(href, days)}
    return {"series": st.trend(days)}


@app.api("POST", "/api/refresh")
def api_refresh(_req):
    if app.state.get("collecting"):
        return {"ok": False, "message": "collection already running"}, 409
    app.trigger_poll()
    return {"ok": True}


@app.api("GET", "/api/export.csv")
def api_export(_req):
    st = get_store()
    unused_days = env_int("UNUSED_DAYS", 30, 1)
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["rule_href", "kind", "ruleset", "position", "class", "window_hits", "window_days", "days_since_last_hit", "enabled", "summary", "note"])
    for r in sorted(st.rules(), key=lambda x: (x["ruleset_name"], x["position"] or 0)):
        w.writerow([r["rule_href"], r["kind"], r["ruleset_name"], r["position"] or "", classify(r, unused_days), r["window_hits"],
                    r["window_days"], "" if r["days_since_last_hit"] is None else r["days_since_last_hit"], r["enabled"], r["summary"], r["note"]])
    return out.getvalue()


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

DASHBOARD = r"""<!DOCTYPE html>
<html lang="en" class="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rule Hit Count</title>
<script src="https://cdn.tailwindcss.com"></script>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
<link rel="stylesheet" href="/brand/style.css" onerror="this.remove()">
<script>
tailwind.config = { darkMode: 'class', theme: { extend: { colors: { dark: { 900: '#11111b', 800: '#1e1e2e', 700: '#313244' } } } } };
</script>
<style>
.chip { display:inline-block; padding:1px 8px; border-radius:9999px; font-size:11px; font-weight:600; border:1px solid transparent; white-space:nowrap; }
.c-unused { background:rgba(243,139,168,.15); color:#f38ba8; border-color:rgba(243,139,168,.3); }
.c-idle { background:rgba(249,226,175,.15); color:#f9e2af; border-color:rgba(249,226,175,.3); }
.c-active { background:rgba(166,227,161,.15); color:#a6e3a1; border-color:rgba(166,227,161,.3); }
.c-disabled { background:rgba(147,153,178,.15); color:#9399b2; border-color:rgba(147,153,178,.3); }
.c-allow { background:rgba(137,180,250,.15); color:#89b4fa; border-color:rgba(137,180,250,.3); }
.c-deny { background:rgba(250,179,135,.15); color:#fab387; border-color:rgba(250,179,135,.3); }
.c-boundary { background:rgba(203,166,247,.15); color:#cba6f7; border-color:rgba(203,166,247,.3); }
html:not(.dark) .c-unused { color:#b91c1c; } html:not(.dark) .c-idle { color:#a16207; } html:not(.dark) .c-active { color:#15803d; }
html:not(.dark) .c-disabled { color:#4b5563; } html:not(.dark) .c-allow { color:#1d4ed8; } html:not(.dark) .c-deny { color:#c2410c; } html:not(.dark) .c-boundary { color:#7e22ce; }
.pill { font-size:12px; padding:4px 12px; border-radius:9999px; border:1px solid #45475a; color:#a6adc8; cursor:pointer; }
.pill.on { background:rgba(137,180,250,.2); color:#89b4fa; border-color:rgba(137,180,250,.4); }
html:not(.dark) .pill { border-color:#d1d5db; color:#4b5563; } html:not(.dark) .pill.on { color:#1d4ed8; }
th { cursor:pointer; user-select:none; white-space:nowrap; }
th.sorted::after { content:' ▾'; opacity:.6; } th.sorted.asc::after { content:' ▴'; }
.bar { height:6px; border-radius:3px; background:#89b4fa; }
tr.sel { outline:1px solid rgba(137,180,250,.5); }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
</style>
</head>
<body class="bg-dark-900 text-gray-200 min-h-screen">
<div class="max-w-7xl mx-auto px-4 py-6">
  <div class="flex flex-wrap items-center justify-between gap-3 mb-5">
    <div>
      <h1 class="text-2xl font-bold text-white">Rule Hit Count</h1>
      <p class="text-sm text-gray-400" id="subtitle">Loading…</p>
    </div>
    <div class="flex items-center gap-2">
      <a href="api/export.csv" class="pill">Export CSV</a>
      <button class="pill" id="refresh" onclick="refresh()">Collect now</button>
    </div>
  </div>

  <div id="banner" class="hidden mb-5"></div>

  <div class="grid grid-cols-2 md:grid-cols-6 gap-3 mb-5" id="cards"></div>

  <div class="grid lg:grid-cols-3 gap-4 mb-5">
    <div class="lg:col-span-2 bg-dark-800 rounded-xl border border-gray-700 p-4">
      <div class="flex items-center justify-between mb-2">
        <h2 class="text-sm font-semibold text-white">Hits per day <span class="text-gray-500 font-normal" id="trend-sub"></span></h2>
      </div>
      <canvas id="trend" height="90"></canvas>
    </div>
    <div class="bg-dark-800 rounded-xl border border-gray-700 p-4 overflow-auto max-h-72">
      <h2 class="text-sm font-semibold text-white mb-2">Rule sets by hits</h2>
      <table class="w-full text-xs"><tbody id="rulesets"></tbody></table>
    </div>
  </div>

  <div class="bg-dark-800 rounded-xl border border-gray-700 p-4">
    <div class="flex flex-wrap items-center gap-2 mb-3">
      <input id="q" placeholder="Search rule set, labels, services, note…" class="bg-dark-700 text-sm rounded-lg px-3 py-1.5 w-72 border border-gray-700 focus:outline-none">
      <span class="text-gray-600">|</span>
      <span class="pill on" data-g="class" data-v="">All</span>
      <span class="pill" data-g="class" data-v="unused">Never hit</span>
      <span class="pill" data-g="class" data-v="idle">Idle</span>
      <span class="pill" data-g="class" data-v="active">Active</span>
      <span class="pill" data-g="class" data-v="disabled">Disabled</span>
      <span class="text-gray-600">|</span>
      <span class="pill on" data-g="kind" data-v="">Any kind</span>
      <span class="pill" data-g="kind" data-v="allow">Allow</span>
      <span class="pill" data-g="kind" data-v="deny">Deny</span>
      <span class="pill" data-g="kind" data-v="boundary">Boundary</span>
      <span class="ml-auto text-xs text-gray-500" id="count"></span>
    </div>
    <div class="overflow-x-auto">
      <table class="w-full text-sm">
        <thead class="text-xs text-gray-400 border-b border-gray-700">
          <tr>
            <th class="text-left py-2 pr-3" data-k="ruleset_name">Rule set</th>
            <th class="text-right py-2 pr-3" data-k="position">#</th>
            <th class="text-left py-2 pr-3" data-k="kind">Kind</th>
            <th class="text-left py-2 pr-3" data-k="summary">Rule</th>
            <th class="text-right py-2 pr-3 sorted" data-k="window_hits">Hits</th>
            <th class="text-right py-2 pr-3" data-k="days_since_last_hit">Last hit</th>
            <th class="text-left py-2" data-k="class">Status</th>
          </tr>
        </thead>
        <tbody id="rows"></tbody>
      </table>
    </div>
    <div id="detail" class="hidden mt-4 border-t border-gray-700 pt-4">
      <div class="flex items-center justify-between mb-2">
        <div class="text-sm" id="detail-title"></div>
        <button class="pill" onclick="closeDetail()">Close</button>
      </div>
      <canvas id="rule-trend" height="70"></canvas>
    </div>
  </div>

  <footer class="mt-6 text-xs text-gray-500 flex flex-wrap gap-4">
    <span>Up <span data-plugger-uptime></span></span>
    <span id="foot"></span>
  </footer>
</div>

<script>
var STATUS = null, RULES = [], SUMMARY = null, filters = {class: '', kind: ''}, sortKey = 'window_hits', sortDir = -1, selected = null;
var trendChart = null, ruleChart = null;

function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]; }); }
function chip(cls, text) { return '<span class="chip c-' + cls + '">' + esc(text) + '</span>'; }
function fmt(n) { return (n == null ? '—' : Number(n).toLocaleString()); }
function lastHit(r) {
  if (r.days_since_last_hit == null) return r.in_report ? 'never' : 'never';
  if (r.days_since_last_hit === 0) return 'today';
  return r.days_since_last_hit + 'd ago';
}
function ago(iso) { if (!iso) return 'never'; var s = (Date.now() - new Date(iso).getTime()) / 1000; if (s < 90) return 'just now'; if (s < 5400) return Math.round(s / 60) + ' min ago'; if (s < 172800) return Math.round(s / 3600) + ' h ago'; return Math.round(s / 86400) + ' d ago'; }

async function load() {
  var st = await (await fetch('api/status')).json();
  STATUS = st;
  var rs = await (await fetch('api/rules')).json();
  RULES = rs.rules; SUMMARY = rs.summary;
  renderBanner(); renderCards(); renderRulesets(); renderTable();
  var tr = await (await fetch('api/trend?days=90')).json();
  renderTrend(tr.series);
  var cfg = st.config;
  document.getElementById('subtitle').textContent = 'Hits over the last ' + cfg.lookback_days + ' days, per-day history kept locally. Unused = never hit; idle = no hit for ' + cfg.unused_days + '+ days.';
  document.getElementById('foot').textContent = 'Last collection ' + ago(st.last_success) + (st.collecting ? ' · collecting…' : '') + ' · history ' + st.history_days + ' day(s)' + (st.history_first_day ? ' since ' + st.history_first_day : '');
  document.getElementById('refresh').textContent = st.collecting ? 'Collecting…' : 'Collect now';
}

function renderBanner() {
  var b = document.getElementById('banner'), s = STATUS.status;
  if (!s) { b.className = 'mb-5 bg-dark-800 border border-gray-700 rounded-xl p-4 text-sm text-gray-300'; b.textContent = 'First collection has not finished yet.'; return; }
  if (s.enabled) {
    b.className = 'hidden'; return;
  }
  var host = STATUS.pce_host || 'PCE_HOST';
  b.className = 'mb-5 bg-dark-800 border border-yellow-500/40 rounded-xl p-4 text-sm';
  b.innerHTML = '<div class="font-semibold text-yellow-300 mb-1">Rule hit counting is not enabled on this PCE' + (s.pce_version ? ' (' + esc(s.pce_version) + ')' : '') + '</div>' +
    '<div class="text-gray-300 mb-2">Two switches, both API-only (there is no UI toggle). Template enabled: <b>' + s.template_enabled + '</b> · VEN scopes in active firewall settings: <b>' + s.scopes_enabled + '</b>' + (s.draft_pending ? ' <span class="text-yellow-300">(scopes set in draft — provision to activate)</span>' : '') + '.</div>' +
    '<ol class="list-decimal ml-5 space-y-1 text-gray-300">' +
    '<li>Tell the VENs to count (all workloads shown; use label scopes to narrow):<br><code class="mono text-xs">PUT https://' + esc(host) + '/api/v2/orgs/ORG/sec_policy/draft/firewall_settings  {"rule_hit_count_enabled_scopes":[[]]}</code></li>' +
    '<li>Provision the firewall settings:<br><code class="mono text-xs">POST https://' + esc(host) + '/api/v2/orgs/ORG/sec_policy  {"update_description":"Enable rule hit count","change_subset":{"firewall_settings":[{"href":"/orgs/ORG/sec_policy/draft/firewall_settings"}]}}</code></li>' +
    '<li>Enable the report on the PCE:<br><code class="mono text-xs">PUT https://' + esc(host) + '/api/v2/orgs/ORG/report_templates/rule_hit_count_report  {"enabled":true}</code></li></ol>' +
    '<div class="text-gray-400 mt-2">Needs VEN 23.2.30+ and PCE 23.5.10+ (SaaS 24.2+). This plugin is read-only and will not flip these for you. Press “Collect now” after enabling.</div>';
}

function card(label, value, cls) { return '<div class="bg-dark-800 rounded-xl border border-gray-700 p-3"><div class="text-xs text-gray-400">' + esc(label) + '</div><div class="text-xl font-bold ' + (cls || 'text-white') + '">' + value + '</div></div>'; }
function renderCards() {
  var s = SUMMARY || {rules: 0, unused: 0, idle: 0, active: 0, disabled: 0, window_hits: 0};
  document.getElementById('cards').innerHTML =
    card('Active rules', fmt(s.rules)) + card('Hits in window', fmt(s.window_hits), 'text-blue-400') +
    card('Never hit', fmt(s.unused), s.unused ? 'text-red-400' : 'text-white') + card('Idle', fmt(s.idle), s.idle ? 'text-yellow-400' : 'text-white') +
    card('Active', fmt(s.active), 'text-green-400') + card('Disabled', fmt(s.disabled), 'text-gray-400');
}
function renderRulesets() {
  var rows = (SUMMARY && SUMMARY.rulesets) || [], max = rows.length ? Math.max.apply(null, rows.map(function (r) { return r.hits; })) || 1 : 1;
  document.getElementById('rulesets').innerHTML = rows.map(function (r) {
    return '<tr class="border-b border-gray-700/50 cursor-pointer hover:bg-dark-700/30" onclick="searchFor(' + JSON.stringify(r.name).replace(/"/g, '&quot;') + ')">' +
      '<td class="py-1 pr-2 text-gray-300 truncate max-w-[12rem]" title="' + esc(r.name) + '">' + esc(r.name) + '</td>' +
      '<td class="py-1 pr-2 w-24"><div class="bar" style="width:' + Math.max(2, Math.round(100 * r.hits / max)) + '%"></div></td>' +
      '<td class="py-1 pr-2 text-right text-gray-300">' + fmt(r.hits) + '</td>' +
      '<td class="py-1 text-right text-gray-500">' + r.rules + ' rules' + (r.unused ? ', <span class="text-red-400">' + r.unused + ' never</span>' : '') + '</td></tr>';
  }).join('') || '<tr><td class="text-gray-500 py-2">No data yet</td></tr>';
}
function searchFor(name) { document.getElementById('q').value = name; renderTable(); }

function matches(r) {
  if (filters.class && r.class !== filters.class) return false;
  if (filters.kind && r.kind !== filters.kind) return false;
  var q = document.getElementById('q').value.trim().toLowerCase();
  if (!q) return true;
  return (r.ruleset_name + ' ' + r.summary + ' ' + r.note + ' ' + r.kind + ' ' + r.rule_href).toLowerCase().indexOf(q) >= 0;
}
function renderTable() {
  var rows = RULES.filter(matches);
  rows.sort(function (a, b) {
    var x = a[sortKey], y = b[sortKey];
    if (sortKey === 'days_since_last_hit') { x = x == null ? 1e9 : x; y = y == null ? 1e9 : y; }
    if (x == null) x = ''; if (y == null) y = '';
    if (typeof x === 'string') { x = x.toLowerCase(); y = String(y).toLowerCase(); }
    return (x < y ? -1 : x > y ? 1 : 0) * sortDir || (a.ruleset_name + a.position).localeCompare(b.ruleset_name + b.position);
  });
  document.getElementById('count').textContent = rows.length + ' of ' + RULES.length + ' rules';
  document.getElementById('rows').innerHTML = rows.slice(0, 1000).map(function (r) {
    return '<tr class="border-b border-gray-700/50 hover:bg-dark-700/30 cursor-pointer' + (selected === r.rule_href ? ' sel' : '') + '" onclick="showRule(' + JSON.stringify(r.rule_href).replace(/"/g, '&quot;') + ')">' +
      '<td class="py-1.5 pr-3 text-gray-300"><a href="' + esc(r.url) + '" target="_blank" class="text-blue-400 hover:underline" onclick="event.stopPropagation()">' + esc(r.ruleset_name) + '</a></td>' +
      '<td class="py-1.5 pr-3 text-right text-gray-500">' + (r.position || '') + '</td>' +
      '<td class="py-1.5 pr-3">' + chip(r.kind, r.kind) + '</td>' +
      '<td class="py-1.5 pr-3 text-gray-300"><div class="truncate max-w-xl" title="' + esc(r.summary) + '">' + esc(r.summary) + '</div>' + (r.note ? '<div class="text-xs text-gray-500 truncate max-w-xl">' + esc(r.note) + '</div>' : '') + '</td>' +
      '<td class="py-1.5 pr-3 text-right text-white">' + fmt(r.window_hits) + '</td>' +
      '<td class="py-1.5 pr-3 text-right text-gray-400">' + lastHit(r) + '</td>' +
      '<td class="py-1.5">' + chip(r.class, r.class === 'unused' ? 'never hit' : r.class) + '</td></tr>';
  }).join('') || '<tr><td colspan="7" class="py-6 text-center text-gray-500">' + (RULES.length ? 'No rules match.' : 'No data yet — the first collection runs at start-up and takes a few minutes.') + '</td></tr>';
}

function renderTrend(series) {
  var ctx = document.getElementById('trend');
  document.getElementById('trend-sub').textContent = series.length ? '· ' + series.length + ' day(s) collected' : '· per-day history builds up one day per collection';
  if (trendChart) trendChart.destroy();
  trendChart = new Chart(ctx, { type: 'bar', data: { labels: series.map(function (p) { return p.day; }), datasets: [{ label: 'hits', data: series.map(function (p) { return p.hits; }), backgroundColor: 'rgba(137,180,250,.6)' }] },
    options: { plugins: { legend: { display: false } }, scales: { x: { ticks: { color: '#9399b2', maxTicksLimit: 12 }, grid: { display: false } }, y: { ticks: { color: '#9399b2' }, grid: { color: 'rgba(147,153,178,.15)' } } } } });
}
async function showRule(href) {
  selected = href; renderTable();
  var r = RULES.find(function (x) { return x.rule_href === href; }); if (!r) return;
  var d = document.getElementById('detail'); d.classList.remove('hidden');
  document.getElementById('detail-title').innerHTML = '<span class="text-white font-semibold">' + esc(r.ruleset_name) + (r.position ? ' #' + r.position : '') + '</span> ' + chip(r.kind, r.kind) + ' ' + chip(r.class, r.class === 'unused' ? 'never hit' : r.class) +
    '<div class="text-gray-300 mt-1">' + esc(r.summary) + '</div><div class="text-xs text-gray-500 mono mt-1">' + esc(r.rule_href) + ' · <a class="text-blue-400 hover:underline" target="_blank" href="' + esc(r.url) + '">open in PCE</a></div>';
  var s = await (await fetch('api/trend?days=90&rule=' + encodeURIComponent(href))).json();
  if (ruleChart) ruleChart.destroy();
  ruleChart = new Chart(document.getElementById('rule-trend'), { type: 'bar', data: { labels: s.series.map(function (p) { return p.day; }), datasets: [{ label: 'hits', data: s.series.map(function (p) { return p.hits; }), backgroundColor: 'rgba(166,227,161,.6)' }] },
    options: { plugins: { legend: { display: false } }, scales: { x: { ticks: { color: '#9399b2', maxTicksLimit: 12 }, grid: { display: false } }, y: { ticks: { color: '#9399b2' }, grid: { color: 'rgba(147,153,178,.15)' } } } } });
  if (!s.series.length) document.getElementById('detail-title').innerHTML += '<div class="text-xs text-gray-500 mt-1">No per-day hits recorded for this rule yet.</div>';
  d.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}
function closeDetail() { selected = null; document.getElementById('detail').classList.add('hidden'); renderTable(); }

async function refresh() {
  var r = await fetch('api/refresh', { method: 'POST' });
  document.getElementById('refresh').textContent = r.ok ? 'Collecting…' : 'Already running';
  setTimeout(load, 15000);
}

document.querySelectorAll('.pill[data-g]').forEach(function (p) {
  p.addEventListener('click', function () {
    filters[p.dataset.g] = p.dataset.v;
    document.querySelectorAll('.pill[data-g="' + p.dataset.g + '"]').forEach(function (x) { x.classList.toggle('on', x === p); });
    renderTable();
  });
});
document.querySelectorAll('th[data-k]').forEach(function (th) {
  th.addEventListener('click', function () {
    var k = th.dataset.k;
    if (sortKey === k) sortDir = -sortDir; else { sortKey = k; sortDir = (k === 'window_hits' || k === 'days_since_last_hit') ? -1 : 1; }
    document.querySelectorAll('th[data-k]').forEach(function (x) { x.classList.toggle('sorted', x === th); x.classList.toggle('asc', x === th && sortDir === 1); });
    renderTable();
  });
});
document.getElementById('q').addEventListener('input', renderTable);
load();
setInterval(load, 60000);
</script>
</body>
</html>
"""


@app.dashboard
def dashboard():
    return DASHBOARD


if __name__ == "__main__":
    get_store()
    app.run()
