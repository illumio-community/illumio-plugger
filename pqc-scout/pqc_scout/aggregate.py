"""Worst-of ranking per workload and the stability rule for label changes."""

# Label values are quantum-sniffer's kex_status values, unchanged. Lower rank = worse.
RANK = {"classical-weak": 1, "classical": 2, "hybrid": 3, "pq": 4}
UNKNOWN = "unknown"
STATUSES = tuple(RANK) + (UNKNOWN,)


def worst(statuses):
    """Worst ranked status; "unknown" only when nothing ranked was seen; None for no input."""
    seen_unknown = False
    best = None
    for s in statuses:
        if s in RANK:
            if best is None or RANK[s] < RANK[best]:
                best = s
        elif s == UNKNOWN:
            seen_unknown = True
    if best is not None:
        return best
    return UNKNOWN if seen_unknown else None


def workload_status(findings):
    """One status for a workload from its server-side findings (key exchange only)."""
    return worst(f.get("kex_status") for f in findings if f.get("side", "server") == "server")


def decide(current, observed, candidate, streak, stable_runs, fresh):
    """What to do with a workload's label this run.

    current    label value on the workload now (None = no label in the dimension)
    observed   status aggregated from its findings (None = no finding)
    candidate  value earlier runs were counting towards, with `streak` agreeing runs
    fresh      True when this run saw the workload (a run without new data for it
               neither confirms nor contradicts, so it does not count)

    Returns (action, candidate, streak). Actions:
      none     no finding: the workload keeps whatever label it has
      keep     the label already says what was observed, or unknown would replace a known value
      set      first label for this workload: written at once
      change   an existing value changes: STABLE_RUNS consecutive runs agreed
      pending  an existing value would change, but not enough runs agree yet
    """
    if observed is None:
        return "none", candidate, streak
    if observed == current:
        return "keep", None, 0
    if observed == UNKNOWN and current in RANK:
        return "keep", None, 0          # unknown never replaces a known value
    if current is None or current == UNKNOWN:
        return "set", None, 0
    if candidate != observed:
        candidate, streak = observed, 0
    if fresh:
        streak += 1
    if streak >= max(1, stable_runs):
        return "change", candidate, streak
    return "pending", candidate, streak
