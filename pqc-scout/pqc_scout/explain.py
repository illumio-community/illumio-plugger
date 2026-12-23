"""Wording of the run log: plain functions from run data to lines a person can read."""

from .probe import IKE_PORTS

SKIP_REASONS = {
    "no_address": "not probed: it has no usable address",
    "no_port_data": "not probed: the PCE has no listening-port data for it",
    "no_allowed_port": "not probed: it listens on none of PROBE_PORTS",
    "ambiguous_address": "not probed: another in-scope workload has the same address, "
                         "so an answer could not be told apart",
}


def name_of(workload):
    return str(workload.get("hostname") or workload.get("name") or workload.get("href") or "?")


def _ports(pairs):
    return ", ".join("%s/%d" % (transport, port) for transport, port in pairs)


def settings(cfg):
    return ("Settings: DRY_RUN=%s MODE=%s SCOPE_LABELS=%r LABEL_KEY=%s PROBE_PORTS=%s "
            "PROBE_RATE=%d PROBE_TIMEOUT=%d PROBE_WITHOUT_PORT_DATA=%s STABLE_RUNS=%d "
            "MAX_LABEL_CHANGES=%d POLICY=%s"
            % (str(cfg.dry_run).lower(), ",".join(sorted(cfg.mode)) or "(none)", cfg.scope_text,
               cfg.label_key, ",".join(str(p) for p in cfg.probe_ports) or "(none)",
               cfg.probe_rate, cfg.probe_timeout, str(cfg.without_port_data).lower(),
               cfg.stable_runs, cfg.max_changes, cfg.policy))


def dry_run(cfg):
    if cfg.dry_run:
        return ("Dry run is on: this run writes nothing to the PCE. It only shows which "
                "%s labels it would set." % cfg.label_key)
    return ("Dry run is off: this run writes the %s label to workloads in scope."
            % cfg.label_key)


def inventory(workloads, label_count, host, org):
    managed = sum(1 for w in workloads if w.get("managed", True))
    return ("PCE %s, org %s: %d workload(s) (%d managed, %d unmanaged), %d label(s)"
            % (host or "?", org or "?", len(workloads), managed, len(workloads) - managed,
               label_count))


def scope(text, wanted, everything, scoped_count, wl_labels):
    """Lines saying what SCOPE_LABELS selected, and what to change when it selected nothing.

    wanted is the parsed scope ({key: {values}}, None when empty), wl_labels is
    {href: {key: value}} over every workload.
    """
    total = len(wl_labels)
    if wanted is None:
        return ["Scope: SCOPE_LABELS is empty, so no workload is in scope: nothing is probed "
                "and nothing is labelled. Set SCOPE_LABELS to label pairs such as env=prod, "
                "or to * for every workload."]
    if everything:
        return ["Scope: SCOPE_LABELS is *: all %d workload(s) are in scope." % total]
    lines = ["Scope: SCOPE_LABELS %s matches %d of %d workload(s)." % (text, scoped_count, total)]
    if scoped_count:
        return lines
    every_pair_matches = True
    for key in sorted(wanted):
        in_use = sorted({str(l[key]) for l in wl_labels.values() if l.get(key) is not None})
        if any(l.get(key) in wanted[key] for l in wl_labels.values()):
            continue
        every_pair_matches = False
        asked = " or ".join("%s=%s" % (key, v) for v in sorted(wanted[key]))
        if in_use:
            more = " (and %d more)" % (len(in_use) - 15) if len(in_use) > 15 else ""
            lines.append("  No workload has %s. Values in use for %s: %s%s"
                         % (asked, key, ", ".join(in_use[:15]), more))
        else:
            keys = sorted({k for l in wl_labels.values() for k in l})
            lines.append("  No workload has a label with key %r. Label keys in use: %s"
                         % (key, ", ".join(keys) or "none"))
    if every_pair_matches:
        lines.append("  Each pair matches some workload, but no workload matches all of them: "
                     "pairs with different keys must all be on the same workload.")
    return lines


def plan(entry, allow_ports):
    """One line for a workload in the probe plan."""
    w = entry["workload"]
    who = "%s (%s%s)" % (name_of(w), entry["ip"] or "no address",
                         "" if w.get("managed", True) else ", unmanaged")
    if entry["skip"] is None:
        return "%s: probe %s" % (who, _ports((("udp" if p in IKE_PORTS else "tcp"), p)
                                              for p in entry["ports"]))
    line = "%s: %s" % (who, SKIP_REASONS[entry["skip"]])
    if entry["skip"] == "no_port_data":
        line += (". Unmanaged workloads report none" if not w.get("managed", True) else "")
        line += ". PROBE_WITHOUT_PORT_DATA=true probes such workloads on every port in PROBE_PORTS"
    elif entry["skip"] == "no_allowed_port":
        shown = entry["listening"][:12]
        more = " and %d more" % (len(entry["listening"]) - 12) if len(entry["listening"]) > 12 else ""
        line += " (PROBE_PORTS=%s; it listens on %s%s)" % (
            ",".join(str(p) for p in allow_ports), _ports(shown) or "nothing", more)
    return line


def target_result(target, hostname, result, finding):
    """One line for a probed target: what came back."""
    where = "%s %s %s/%d" % (hostname, target["ip"], target["transport"], target["port"])
    if result is None:
        return "%s: no result (the probe run for it failed, see the warnings)" % where
    status = str(result.get("status") or "error")
    if finding is not None:
        detail = " (%s)" % finding["detail"] if finding.get("detail") else ""
        return "%s: open, %s, key exchange %s%s" % (where, finding["protocol"],
                                                    finding["kex_status"], detail)
    if status == "open":
        return "%s: open, but no TLS, SSH or IKE answer that can be rated" % where
    if status == "closed":
        return "%s: closed" % where
    message = str(result.get("error_message") or "").strip()[:120]
    return "%s: %s%s" % (where, status, " (%s)" % message if message and message != status else "")


def decision(row, label_key, is_dry_run):
    """One line for an in-scope workload with findings; None when there is nothing to say."""
    action = row["action"]
    if action == "none":
        return None
    based = ", ".join("%s/%s %s %s" % (s["transport"], s["port"], s["protocol"], s["kex_status"])
                      for s in row["services"])
    if len(row["services"]) > 1:
        based = "the weakest of " + based
    seen = "%s: observed %s (%s); %s label is %s" % (
        row["hostname"], row["observed"], based or "no service", label_key, row["current"] or "not set")
    if action == "keep":
        if row["observed"] != row["current"]:
            return seen + ": kept, unknown never replaces a known value"
        return seen + ": nothing to do"
    if action == "pending":
        return seen + (": the change to %s waits for another agreeing run (%d of %d)"
                       % (row["observed"], row["streak"], row["stable_runs"]))
    verb = {"set": "set", "change": "change"}[action]
    if is_dry_run:
        return seen + ": would %s it to %s (dry run, nothing written)" % (verb, row["observed"])
    return seen + ": to be %s to %s" % ("set" if action == "set" else "changed", row["observed"])
