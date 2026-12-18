"""PCE access: workloads, the label dimension, and the one write this plugin makes.

`pce` is the illumio SDK client (or anything with get/post/put returning a response
with status_code and json()). The SDK raises on HTTP errors; both styles are handled.
"""

from .aggregate import STATUSES

CORE_DIMENSIONS = ("role", "app", "env", "loc")


class PCEError(Exception):
    pass


class LabelIntegrityError(PCEError):
    """A workload's other labels did not survive a write. Nothing further is written."""


def _call(fn, *args, **kwargs):
    """Run a PCE call. Returns (status_code, json or None); (None, error text) if it raised."""
    try:
        resp = fn(*args, **kwargs)
    except Exception as e:  # noqa: BLE001 — the SDK wraps every HTTP error
        cause = getattr(e, "__cause__", None)
        text = str(cause or e)
        return None, "%s%s" % (type(e).__name__, ": " + text[:300] if text else "")
    code = getattr(resp, "status_code", 500)
    try:
        data = resp.json() if getattr(resp, "content", b"x") else None
    except ValueError:
        data = None
    return code, data


def _collection(pce, path, params=None):
    """A full collection; uses the SDK's async collection call where there is one."""
    fetch = getattr(pce, "get_collection", None) or pce.get
    code, data = _call(fetch, path, params=params or {})
    if code is None or code >= 400 or not isinstance(data, list):
        raise PCEError("GET %s failed: %s" % (path, data if code is None else "HTTP %s" % code))
    return data


def load_labels(pce):
    """{href: (key, value)} for every label."""
    return {l["href"]: (l.get("key"), l.get("value"))
            for l in _collection(pce, "/labels", {"max_results": 100000}) if l.get("href")}


def load_workloads(pce):
    return [w for w in _collection(pce, "/workloads") if w.get("href") and not w.get("deleted")]


def workload_detail(pce, href):
    code, data = _call(pce.get, href)
    return data if code == 200 and isinstance(data, dict) else None


def workload_labels(workload, labels):
    """{key: value} of a workload; labels the index cannot resolve are left out."""
    out = {}
    for ref in workload.get("labels") or []:
        if not isinstance(ref, dict):
            continue
        key, value = ref.get("key"), ref.get("value")
        if not key:
            key, value = labels.get(ref.get("href"), (None, None))
        if key:
            out[key] = value
    return out


def parse_scope(text):
    """'env=prod,app=payments' -> {'env': {'prod'}, 'app': {'payments'}}; '*' -> {} with
    all=True; empty -> None (nothing in scope). Returns (scope, all)."""
    text = str(text or "").strip()
    if not text:
        return None, False
    if text == "*":
        return {}, True
    scope = {}
    for part in text.split(","):
        key, sep, value = part.partition("=")
        key, value = key.strip(), value.strip()
        if not sep or not key or not value:
            raise ValueError("SCOPE_LABELS: %r is not key=value" % part.strip())
        scope.setdefault(key, set()).add(value)
    return scope, False


def in_scope(wl_labels, scope, everything):
    """AND across keys, OR within a key."""
    if everything:
        return True
    if not scope:
        return False
    return all(wl_labels.get(key) in values for key, values in scope.items())


def check_label_key(key):
    if not key or key in CORE_DIMENSIONS:
        raise PCEError("LABEL_KEY %r is not allowed: this plugin never writes to %s"
                       % (key, ", ".join(CORE_DIMENSIONS)))


def ensure_dimension(pce, key, display_name):
    """Make sure the custom label dimension exists. Returns 'exists' or 'created'."""
    check_label_key(key)
    code, data = _call(pce.get, "/label_dimensions", params={"max_results": 1000})
    if code is None or code >= 400 or not isinstance(data, list):
        raise PCEError("cannot read label dimensions (%s) — the PCE needs custom label "
                       "dimensions (Core 22.5 or later) and the API key needs access to them"
                       % (data if code is None else "HTTP %s" % code))
    if any(d.get("key") == key for d in data):
        return "exists"
    code, data = _call(pce.post, "/label_dimensions", json={"key": key, "display_name": display_name})
    if code is None or code >= 400:
        raise PCEError("cannot create label dimension %r (%s) — the API key needs the right "
                       "to create label dimensions" % (key, data if code is None else "HTTP %s" % code))
    return "created"


def ensure_labels(pce, key, labels):
    """Make sure a label exists for every status. Returns ({value: href}, created values).

    `labels` is the {href: (key, value)} index and is extended with what gets created.
    """
    hrefs = {value: href for href, (k, value) in labels.items() if k == key}
    created = []
    for value in STATUSES:
        if value in hrefs:
            continue
        code, data = _call(pce.post, "/labels", json={"key": key, "value": value})
        if code is None or code >= 400 or not isinstance(data, dict) or not data.get("href"):
            raise PCEError("cannot create label %s=%s (%s)"
                           % (key, value, data if code is None else "HTTP %s" % code))
        hrefs[value] = data["href"]
        labels[data["href"]] = (key, value)
        created.append(value)
    return hrefs, created


def _label_hrefs(workload):
    return [r["href"] for r in workload.get("labels") or [] if isinstance(r, dict) and r.get("href")]


def set_workload_label(pce, href, key, new_href, labels):
    """Set the workload's label in dimension `key` to `new_href`, leaving all others alone.

    A workload update replaces the whole label list, so the list is read fresh, sent
    back complete with only this dimension's entry swapped, and read again afterwards.
    Returns (old value, other label hrefs). Raises LabelIntegrityError if any other
    label changed, PCEError if the write did not happen.
    """
    check_label_key(key)
    before = workload_detail(pce, href)
    if before is None:
        raise PCEError("workload %s could not be read" % href)
    old_value, others = None, []
    for ref in before.get("labels") or []:
        if not isinstance(ref, dict) or not ref.get("href"):
            continue
        ref_key = ref.get("key") or labels.get(ref["href"], (None, None))[0]
        if ref_key is None:
            raise PCEError("workload %s carries a label this run cannot identify (%s) — "
                           "not written" % (href, ref["href"]))
        if ref_key == key:
            old_value = ref.get("value") or labels.get(ref["href"], (None, None))[1]
        else:
            others.append(ref["href"])

    payload = {"labels": [{"href": h} for h in others] + [{"href": new_href}]}
    code, data = _call(pce.put, href, json=payload)
    if code is None or code >= 400:
        raise PCEError("label update of %s refused (%s)" % (href, data if code is None else "HTTP %s" % code))

    after = workload_detail(pce, href)
    if after is None:
        raise LabelIntegrityError("workload %s could not be read back after the write" % href)
    got = _label_hrefs(after)
    if sorted(h for h in got if h != new_href) != sorted(others) or new_href not in got:
        raise LabelIntegrityError(
            "workload %s: labels after the write differ from what was sent (expected other "
            "labels %s, found %s)" % (href, sorted(others), sorted(got)))
    return old_value, others
