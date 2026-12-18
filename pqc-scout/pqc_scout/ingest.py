"""Intake of quantum-sniffer files captured elsewhere: capture JSONL, probe JSON, pcap.

Uploads are untrusted. They are size-limited, type-checked by content, stored under a
sanitized name and never executed. pcap files are parsed by quantum-sniffer in a
subprocess; JSON is read line by line with the standard library.
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import time

from . import normalize

_PCAP_MAGIC = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
MAX_PENDING = 20
MAX_EVENTS = 500000
MAX_LINE = 1 << 20
PCAP_TIMEOUT = 900
QS = [sys.executable, "-m", "quantum_sniffer"]


def sniff_type(head):
    """Type of an upload from its first bytes: pcap, pcapng, json, or None."""
    if head[:4] in _PCAP_MAGIC:
        return "pcap"
    if head[:4] == _PCAPNG_MAGIC:
        return "pcapng"
    if head.lstrip()[:1] == b"{" and b"\x00" not in head:
        return "json"
    return None


def safe_name(name):
    base = os.path.basename(str(name or "").replace("\\", "/"))
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base).lstrip(".")[:80]
    return base or "upload"


def pending(directory):
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return []
    out = []
    for n in names:
        path = os.path.join(directory, n)
        if os.path.isfile(path) and not n.endswith(".part"):
            out.append({"name": n, "size": os.path.getsize(path), "path": path})
    return out


def store_upload(directory, filename, body, max_bytes):
    """Validate and store one upload for the next run. Raises ValueError when refused."""
    if not body:
        raise ValueError("empty upload")
    if len(body) > max_bytes:
        raise ValueError("file is larger than the %d MB limit" % (max_bytes // (1 << 20)))
    kind = sniff_type(body[:4096])
    if kind is None:
        raise ValueError("not a pcap, pcapng or quantum-sniffer JSON/JSONL file")
    os.makedirs(directory, exist_ok=True)
    if len(pending(directory)) >= MAX_PENDING:
        raise ValueError("%d files are already waiting for the next run" % MAX_PENDING)
    name = "%d-%s" % (int(time.time() * 1000), safe_name(filename))
    path = os.path.join(directory, name)
    with open(path + ".part", "wb") as fh:
        fh.write(body)
    os.replace(path + ".part", path)
    return {"name": name, "size": len(body), "type": kind,
            "sha256": hashlib.sha256(body).hexdigest()}


def _read_json(path):
    """A capture JSONL log or a probe JSON report -> (findings, clients)."""
    with open(path, "rb") as fh:
        head = fh.read(4096)
    if b'"results"' in head and b'"metadata"' in head:
        with open(path) as fh:
            findings, _closed, _counts = normalize.from_probe_report(json.load(fh), "ingest")
        return findings, []
    events = []
    with open(path, "r", errors="replace") as fh:
        for line in fh:
            if len(line) > MAX_LINE or len(events) >= MAX_EVENTS:
                continue
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                events.append(json.loads(line))
            except ValueError:
                continue
    return normalize.from_capture_events(events, "ingest")


def load_file(path, workdir, runner=subprocess.run):
    """Findings from one stored upload. Returns (findings, clients, error)."""
    try:
        with open(path, "rb") as fh:
            kind = sniff_type(fh.read(4096))
        if kind == "json":
            findings, clients = _read_json(path)
            return findings, clients, None
        if kind in ("pcap", "pcapng"):
            os.makedirs(workdir, exist_ok=True)
            base = os.path.join(workdir, "replay")
            try:
                runner(QS + ["-o", base, "-r", path, "-q"], capture_output=True, text=True,
                       timeout=PCAP_TIMEOUT, cwd=workdir)
                if not os.path.exists(base + ".jsonl"):
                    return [], [], "quantum-sniffer could not read the capture"
                findings, clients = _read_json(base + ".jsonl")
                return findings, clients, None
            finally:
                for ext in (".jsonl", ".csv"):
                    try:
                        os.remove(base + ext)
                    except OSError:
                        pass
        return [], [], "unsupported file type"
    except subprocess.TimeoutExpired:
        return [], [], "capture replay timed out"
    except (OSError, ValueError) as e:
        return [], [], "could not be read: %s" % e
