"""Probe list from PCE workloads, and the quantum-sniffer probe subprocess.

quantum-sniffer is run as a separate program (python -m quantum_sniffer) and only its
JSON report is read: the plugin never imports it.
"""

import ipaddress
import json
import os
import re
import subprocess
import sys
import time

IKE_PORTS = frozenset((500, 4500))        # probed over UDP; every other port over TCP
_HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,62})(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,62}))*$")
QS = [sys.executable, "-m", "quantum_sniffer"]


def parse_ports(text):
    ports = []
    for part in str(text or "").split(","):
        part = part.strip()
        if part.isdigit() and 0 < int(part) < 65536 and int(part) not in ports:
            ports.append(int(part))
    return ports


def workload_addresses(workload):
    """Usable interface addresses of a workload, IPv4 first."""
    v4, v6 = [], []
    candidates = [i.get("address") for i in workload.get("interfaces") or [] if isinstance(i, dict)]
    candidates.append(workload.get("public_ip"))
    for raw in candidates:
        try:
            addr = ipaddress.ip_address(str(raw))
        except ValueError:
            continue
        if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast:
            continue
        text = str(addr)
        target = v4 if addr.version == 4 else v6
        if text not in target:
            target.append(text)
    return v4 + v6


def listening_ports(workload):
    """{(transport, port)} the workload reports as listening, or None without port data."""
    services = workload.get("services")
    entries = services.get("open_service_ports") if isinstance(services, dict) else None
    if not isinstance(entries, list):
        return None
    ports = set()
    for e in entries:
        if not isinstance(e, dict):
            continue
        transport = {6: "tcp", 17: "udp"}.get(e.get("protocol"))
        if transport and isinstance(e.get("port"), int):
            ports.add((transport, e["port"]))
    return ports


def sni_for(workload):
    """The workload hostname, when it can be sent as a TLS server name."""
    name = str(workload.get("hostname") or "").strip().rstrip(".")
    if not name or name.isdigit() or not _HOSTNAME.match(name):
        return None
    try:
        ipaddress.ip_address(name)
        return None
    except ValueError:
        return name


def build_targets(workloads, allow_ports, without_port_data=False, plan=None):
    """Probe targets for in-scope workloads: one per listening port in the allowlist.

    Returns (targets, skipped). A target is {href, ip, port, transport, sni}. A workload
    is probed on its first usable address. Two workloads sharing that address cannot be
    told apart from a probe result, so neither is probed.

    plan, if given, is a list that receives one entry per workload for the run log:
    {workload, ip, ports, skip, listening}. skip is the reason it is not probed, or None.
    """
    skipped = {"no_address": 0, "no_port_data": 0, "no_allowed_port": 0, "ambiguous_address": 0}
    per_workload, owners = [], {}
    entries = {}

    def note(w, ip, ports, skip, listening=None):
        entries[id(w)] = {"workload": w, "ip": ip, "ports": ports, "skip": skip,
                          "listening": sorted(listening or [], key=lambda x: (x[1], x[0]))}

    for w in workloads:
        addrs = workload_addresses(w)
        if not addrs:
            skipped["no_address"] += 1
            note(w, "", [], "no_address")
            continue
        listening = listening_ports(w)
        if listening is None or (not listening and not w.get("managed", True)):
            if not without_port_data:
                skipped["no_port_data"] += 1
                note(w, addrs[0], [], "no_port_data")
                continue
            ports = list(allow_ports)
        else:
            ports = [p for p in allow_ports
                     if (("udp" if p in IKE_PORTS else "tcp"), p) in listening]
        if not ports:
            skipped["no_allowed_port"] += 1
            note(w, addrs[0], [], "no_allowed_port", listening)
            continue
        owners.setdefault(addrs[0], []).append(w.get("href"))
        per_workload.append((w, addrs[0], ports))

    targets = []
    for w, ip, ports in per_workload:
        if len(owners[ip]) > 1:
            skipped["ambiguous_address"] += 1
            note(w, ip, [], "ambiguous_address")
            continue
        sni = sni_for(w)
        note(w, ip, ports, None)
        for port in ports:
            targets.append({"href": w.get("href"), "ip": ip, "port": port,
                            "transport": "udp" if port in IKE_PORTS else "tcp", "sni": sni})
    if plan is not None:
        plan.extend(entries[id(w)] for w in workloads)
    return targets, skipped


def probe_list_lines(targets):
    """Lines for quantum-sniffer --probe-list: 'address:port [server-name]'."""
    lines = []
    for t in targets:
        host = "[%s]" % t["ip"] if ":" in t["ip"] else t["ip"]
        line = "%s:%d" % (host, t["port"])
        if t.get("sni") and t["transport"] == "tcp":
            line += " " + t["sni"]
        lines.append(line)
    return lines


def run_probe(targets, rate, timeout, policy, workdir, log=None,
              runner=subprocess.run, sleep=time.sleep, clock=time.monotonic):
    """Probe the targets, at most `rate` per second. Returns (reports, errors).

    quantum-sniffer has no rate limit of its own: the list is cut into chunks of
    `rate` targets and one chunk is started per second.
    """
    rate = max(1, int(rate))
    reports, errors = [], []
    os.makedirs(workdir, exist_ok=True)
    for n, start in enumerate(range(0, len(targets), rate)):
        chunk = targets[start:start + rate]
        list_path = os.path.join(workdir, "targets-%d.txt" % n)
        out_path = os.path.join(workdir, "probe-%d.json" % n)
        with open(list_path, "w") as fh:
            fh.write("\n".join(probe_list_lines(chunk)) + "\n")
        cmd = QS + ["--probe-list", list_path, "--output-json", out_path,
                    "--timeout", str(timeout), "--workers", str(min(rate, 10))]
        if policy in ("general", "cnsa2"):
            cmd += ["--policy", policy]
        began = clock()
        try:
            # a policy makes the probe test each post-quantum group: allow several handshakes each
            proc = runner(cmd, capture_output=True, text=True,
                          timeout=60 + len(chunk) * float(timeout) * 12)
            if os.path.exists(out_path):
                with open(out_path) as fh:
                    reports.append(json.load(fh))
            else:
                tail = (getattr(proc, "stderr", "") or "").strip().splitlines()[-1:]
                errors.append("probe chunk %d wrote no report%s"
                              % (n, ": " + tail[0][:200] if tail else ""))
        except subprocess.TimeoutExpired:
            errors.append("probe chunk %d timed out" % n)
        except (OSError, ValueError) as e:
            errors.append("probe chunk %d failed: %s" % (n, e))
        finally:
            for path in (list_path, out_path):
                try:
                    os.remove(path)
                except OSError:
                    pass
        if log and n and n % 20 == 0:
            log.info("Probed %d of %d targets", start + len(chunk), len(targets))
        wait = 1.0 - (clock() - began)
        if wait > 0 and start + rate < len(targets):
            sleep(wait)
    return reports, errors
