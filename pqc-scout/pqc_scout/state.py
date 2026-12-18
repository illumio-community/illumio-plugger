"""Persistent state: the latest finding per service, stability counters, the write log.

Layout of state.json:
    {"version": 1,
     "config": "<fingerprint of the settings the last run used>",
     "last_run": {...summary...},
     "workloads": {href: {"hostname", "services": {"tcp/443/probe": finding + "observed_at"},
                          "candidate", "streak", "last_written": {"value", "at"}}}}
"""

import json
import os
import time

from .normalize import service_key

VERSION = 1


def _empty():
    return {"version": VERSION, "config": "", "last_run": None, "workloads": {}}


def load(path):
    try:
        with open(path) as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return _empty()
    if not isinstance(data, dict) or data.get("version") != VERSION \
            or not isinstance(data.get("workloads"), dict):
        return _empty()
    return data


def load_json(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def save(path, state):
    """Write atomically: a crash mid-write must not lose the stability counters."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(state, fh)
    os.replace(tmp, path)


def entry(state, href, hostname=""):
    w = state["workloads"].setdefault(
        href, {"hostname": hostname, "services": {}, "candidate": None, "streak": 0,
               "last_written": None})
    if hostname:
        w["hostname"] = hostname
    return w


def record(state, href, hostname, findings, now):
    """Store findings as the latest observation of each service of a workload."""
    w = entry(state, href, hostname)
    for f in findings:
        stored = dict(f)
        stored["observed_at"] = now
        w["services"][service_key(f)] = stored


def drop_closed(state, href, keys):
    """Forget services a probe found closed: they no longer speak for the workload."""
    w = state["workloads"].get(href)
    if not w:
        return 0
    prefixes = tuple(k + "/" for k in keys)          # "tcp/443" drops every source's entry
    gone = [k for k in w["services"] if k.startswith(prefixes)]
    for k in gone:
        del w["services"][k]
    return len(gone)


def expire(state, now, ttl_days):
    """Drop findings not observed again within the TTL, and workloads left with nothing."""
    cutoff = now - ttl_days * 86400
    dropped = 0
    for href in list(state["workloads"]):
        w = state["workloads"][href]
        for key in [k for k, f in w["services"].items() if f.get("observed_at", 0) < cutoff]:
            del w["services"][key]
            dropped += 1
        if not w["services"] and not w.get("last_written"):
            del state["workloads"][href]
    return dropped


def forget_missing(state, known_hrefs):
    """Drop workloads that no longer exist in the PCE."""
    for href in [h for h in state["workloads"] if h not in known_hrefs]:
        del state["workloads"][href]


# -- write log ---------------------------------------------------------------

def append_writelog(path, record_):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "a") as fh:
        fh.write(json.dumps(record_) + "\n")


def read_writelog(path, limit=None):
    try:
        with open(path) as fh:
            lines = fh.readlines()
    except OSError:
        return []
    out = []
    for line in lines[-limit:] if limit else lines:
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


def utc(ts=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts if ts is not None else time.time()))
