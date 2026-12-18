"""One finding record shape for quantum-sniffer probe reports and capture logs.

A finding describes one service (the listener side of a handshake):

    {"ip", "port", "transport", "protocol", "kex_status", "auth_status",
     "quantum_priority", "reason", "source", "timestamp", "side", "names", "detail"}

kex_status is one of classical-weak, classical, hybrid, pq, unknown. Events that
quantum-sniffer marks N/A (cleartext layer 7) carry no crypto status and are ignored.
"""

from .aggregate import RANK, UNKNOWN, worst

_PQ_LABEL = {"Yes": "pq", "Hybrid": "hybrid", "No": "classical"}
_FAMILIES = ("TLS", "SSH", "IKE")


def _clean_status(value):
    return value if value in RANK or value == UNKNOWN else None


def _from_pq_label(label):
    """quantum-sniffer's post_quantum_secure ("Yes", "Hybrid", "No ...") as a status."""
    return _PQ_LABEL.get(str(label or "").split(" ")[0], UNKNOWN)


def _family(protocol, event_type="", tls_version=None):
    p = str(protocol or "").upper()
    if p.startswith("SSH"):
        return "SSH"
    if p.startswith("IKE") or p.startswith("IPSEC"):
        return "IKE"
    if "TLS" in p or p in ("DOT", "HTTPS") or tls_version or str(event_type).startswith("TLS"):
        return "TLS"
    return p or "UNKNOWN"


def _port(value):
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 < port < 65536 else None


def service_key(finding):
    """Key of a stored finding: one per service and source.

    A probe shows what a listener can negotiate, a capture what its sessions did
    negotiate (a client that offers nothing post-quantum gets a classical session
    from a hybrid-capable server). Both are kept; the worst one counts.
    """
    return "%s/%s/%s" % (finding["transport"], finding["port"], finding["source"])


def _finding(ip, port, family, kex, auth, priority, reason, source, timestamp, names=(), detail=""):
    return {
        "ip": str(ip),
        "port": port,
        "transport": "udp" if family == "IKE" else "tcp",
        "protocol": family,
        "kex_status": kex,
        "auth_status": _clean_status(auth) or UNKNOWN,
        "quantum_priority": str(priority or UNKNOWN)[:20],
        "reason": str(reason or "")[:300],
        "source": source,
        "timestamp": str(timestamp or "")[:40],
        "side": "server",
        "names": [str(n)[:253] for n in names if n][:5],
        "detail": str(detail or "")[:200],
    }


def from_probe_report(report, source="probe"):
    """A quantum-sniffer --output-json report -> (findings, closed, counts).

    closed lists (ip, port) the probe found closed: a service that is gone, so a
    finding stored for it earlier must stop counting. counts is per port status.
    """
    findings, closed, counts = [], [], {}
    results = report.get("results") if isinstance(report, dict) else None
    for r in results if isinstance(results, list) else []:
        if not isinstance(r, dict):
            continue
        status = str(r.get("status") or "error")
        counts[status] = counts.get(status, 0) + 1
        ip, port = r.get("target_ip"), _port(r.get("target_port"))
        if not ip or port is None:
            continue
        if status == "closed":
            closed.append((str(ip), port))
            continue
        if status != "open" or r.get("post_quantum_secure") == "N/A":
            continue
        family = _family(r.get("protocol"), tls_version=r.get("tls_version"))
        if family not in _FAMILIES:
            continue
        kex = _clean_status(r.get("kex_status")) or _from_pq_label(r.get("post_quantum_secure"))
        detail = ", ".join(str(x) for x in (r.get("tls_version"), r.get("key_exchange_group")
                                            or r.get("ssh_kex_negotiated"), r.get("cipher_suite")) if x)
        findings.append(_finding(ip, port, family, kex, r.get("auth_status"),
                                 r.get("quantum_priority"), r.get("quantum_priority_reason"),
                                 source, r.get("timestamp"), [r.get("server_name")], detail))
    return findings, closed, counts


def _server_of(ev):
    """(ip, port) of the listener in the session an event belongs to."""
    if ev.get("server_ip"):
        return ev.get("server_ip"), ev.get("server_port")
    if ev.get("direction") == "inbound":
        return ev.get("src_ip"), ev.get("src_port")
    return ev.get("dst_ip"), ev.get("dst_port")


def _client_of(ev):
    if ev.get("direction") == "inbound":
        return ev.get("dst_ip")
    return ev.get("src_ip")


def from_capture_events(events, source="ingest"):
    """quantum-sniffer capture events (JSONL lines) -> (server findings, client findings).

    Events of one listener are merged into one finding: the worst key exchange it
    negotiated and the worst authentication key it showed. What a client offered
    (ClientHello, the client's SSH KEXINIT, an IKE initiator) is not negotiated and
    never counts for the listener; it is returned separately, for display only.
    """
    servers, clients = {}, {}
    for ev in events:
        if not isinstance(ev, dict):
            continue
        if ev.get("post_quantum_secure") == "N/A" and not ev.get("event_role"):
            continue                                    # cleartext layer-7 event
        etype = str(ev.get("type") or "")
        family = _family(ev.get("protocol"), etype, ev.get("tls_version"))
        if family not in _FAMILIES:
            continue
        ip, port = _server_of(ev)
        port = _port(port)
        if not ip or port is None:
            continue

        offered = ("ClientHello" in etype
                   or (family == "IKE" and ev.get("ike_role") == "initiator")
                   or (etype == "SSH KEX Init" and not ev.get("ssh_kex_negotiated")))
        if offered:
            if ev.get("direction") != "inbound" and _client_of(ev):
                key = (str(_client_of(ev)), family)
                c = clients.setdefault(key, {"ip": key[0], "protocol": family, "handshakes": 0,
                                             "offers_pq": False, "servers": []})
                c["handshakes"] += 1
                if ev.get("post_quantum_secure") in ("Yes", "Hybrid"):
                    c["offers_pq"] = True
                target = "%s:%s" % (ip, port)
                if target not in c["servers"] and len(c["servers"]) < 5:
                    c["servers"].append(target)
            continue

        key = (str(ip), port, family)
        s = servers.setdefault(key, {"kex": [], "auth": [], "names": [], "ts": "",
                                     "priority": None, "reason": "", "detail": []})
        kex = _clean_status(ev.get("kex_status"))
        if not kex and ev.get("post_quantum_secure") and etype.startswith("TLS ServerHello"):
            kex = _from_pq_label(ev.get("post_quantum_secure"))
        if kex:
            s["kex"].append(kex)
            # keep the explanation that belongs to the worst key exchange seen
            if worst(s["kex"]) == kex and ev.get("quantum_priority_reason"):
                s["priority"] = ev.get("quantum_priority")
                s["reason"] = ev.get("quantum_priority_reason")
        if ev.get("cert_side") != "client":
            auth = _clean_status(ev.get("auth_status"))
            if auth and auth != UNKNOWN:
                s["auth"].append(auth)
            if ev.get("server_name") and ev["server_name"] not in s["names"]:
                s["names"].append(ev["server_name"])
        for d in (ev.get("tls_version"), ev.get("kex_group"), ev.get("ssh_kex_negotiated")):
            if d and d not in s["detail"]:
                s["detail"].append(d)
        ts = str(ev.get("timestamp") or "")
        if ts > s["ts"]:
            s["ts"] = ts

    findings = []
    for (ip, port, family), s in servers.items():
        kex = worst(s["kex"])
        if kex is None:
            continue                                    # nothing negotiated was observed
        findings.append(_finding(ip, port, family, kex, worst(s["auth"]), s["priority"],
                                 s["reason"], source, s["ts"], s["names"],
                                 ", ".join(str(d) for d in s["detail"][:4])))
    return findings, list(clients.values())
