"""A small in-memory PCE and a fake quantum-sniffer for the pqc-scout tests."""

import copy
import json

ORG = "/orgs/1"


class Resp:
    def __init__(self, status_code, data=None):
        self.status_code = status_code
        self._data = data
        self.content = b"" if data is None else b"x"

    def json(self):
        return self._data


class FakePCE:
    """Behaves like the PCE where it matters here: a workload PUT replaces the whole
    label list, and a label can only be created in a dimension that exists."""

    def __init__(self, dimensions=("role", "app", "env", "loc")):
        self.dimensions = [{"key": k} for k in dimensions]
        self.labels = {}
        self.workloads = {}
        self.writes = []                 # (method, path, body)
        self.lose_label_on_put = False   # simulate a write that drops another label
        self.inline_label_keys = False   # newer PCEs return key/value inside workload labels
        self._n = 0

    # -- setup helpers --
    def label(self, key, value):
        for href, l in self.labels.items():
            if (l["key"], l["value"]) == (key, value):
                return href
        self._n += 1
        href = "%s/labels/%d" % (ORG, self._n)
        self.labels[href] = {"href": href, "key": key, "value": value}
        return href

    def workload(self, name, ip, labels=None, ports=((6, 443),), managed=True):
        self._n += 1
        href = "%s/workloads/%d" % (ORG, self._n)
        w = {"href": href, "hostname": name, "managed": managed,
             "interfaces": [{"name": "eth0", "address": ip}],
             "labels": [{"href": self.label(k, v)} for k, v in (labels or {}).items()]}
        if ports is not None:
            w["services"] = {"open_service_ports": [{"protocol": p, "port": n} for p, n in ports]}
        self.workloads[href] = w
        return href

    def labels_of(self, href):
        return {self.labels[r["href"]]["key"]: self.labels[r["href"]]["value"]
                for r in self.workloads[href]["labels"]}

    # -- API --
    def _workload_out(self, w):
        out = copy.deepcopy(w)
        if self.inline_label_keys:
            out["labels"] = [dict(self.labels[r["href"]]) for r in out["labels"]]
        return out

    def get(self, path, params=None, **kwargs):
        if path == "/labels":
            return Resp(200, [dict(l) for l in self.labels.values()])
        if path == "/workloads":
            return Resp(200, [self._workload_out(w) for w in self.workloads.values()])
        if path == "/label_dimensions":
            return Resp(200, copy.deepcopy(self.dimensions))
        if path in self.workloads:
            return Resp(200, self._workload_out(self.workloads[path]))
        return Resp(404)

    def post(self, path, json=None, **kwargs):
        self.writes.append(("POST", path, json))
        if path == "/label_dimensions":
            self.dimensions.append({"key": json["key"], "display_name": json.get("display_name")})
            return Resp(201, {"href": "%s/label_dimensions/x" % ORG, "key": json["key"]})
        if path == "/labels":
            if json["key"] not in [d["key"] for d in self.dimensions]:
                return Resp(406)
            href = self.label(json["key"], json["value"])
            return Resp(201, dict(self.labels[href]))
        return Resp(404)

    def put(self, path, json=None, **kwargs):
        self.writes.append(("PUT", path, json))
        if path not in self.workloads:
            return Resp(404)
        refs = [{"href": r["href"]} for r in json["labels"]]
        if self.lose_label_on_put:
            refs = refs[1:]
        self.workloads[path]["labels"] = refs
        return Resp(204)


class FakeSniffer:
    """Stands in for `python -m quantum_sniffer`: answers probe lists from a table."""

    def __init__(self, answers=None):
        self.answers = answers or {}     # {(ip, port): kex_status | "closed" | "timeout"}
        self.calls = []
        self.probed = []                 # "ip:port" of every target it was asked to probe
        self.needs_no_name = set()       # {(ip, port)} that reject a probe carrying a server name
        self.capture_events = []         # written as JSONL when asked to replay a pcap

    def __call__(self, cmd, **kwargs):
        self.calls.append(cmd)
        if "--probe-list" in cmd:
            targets = open(cmd[cmd.index("--probe-list") + 1]).read().split("\n")
            results = []
            for line in filter(None, targets):
                host, _, port = line.split()[0].rpartition(":")
                ip, port = host.strip("[]"), int(port)
                self.probed.append("%s:%d" % (ip, port))
                answer = self.answers.get((ip, port), "timeout")
                if (ip, port) in self.needs_no_name and len(line.split()) > 1:
                    answer = "error"
                r = {"target_ip": ip, "target_port": port, "status": "open",
                     "protocol": "ssh" if port == 22 else "ikev2" if port in (500, 4500) else "tls",
                     "timestamp": "2026-12-18T08:00:00"}
                if answer in ("closed", "timeout", "error"):
                    r["status"] = answer
                    if answer != "closed":
                        r["error_message"] = "no answer (%s)" % answer
                else:
                    r.update({"kex_status": answer, "auth_status": "classical",
                              "quantum_priority": "medium", "quantum_priority_reason": "test",
                              "post_quantum_secure": "No", "tls_version": "TLS 1.3"})
                results.append(r)
            with open(cmd[cmd.index("--output-json") + 1], "w") as fh:
                json.dump({"metadata": {}, "summary": {}, "results": results}, fh)
        elif "-r" in cmd:
            with open(cmd[cmd.index("-o") + 1] + ".jsonl", "w") as fh:
                for ev in self.capture_events:
                    fh.write(json.dumps(ev) + "\n")

        class Done:
            returncode = 0
            stderr = ""
        return Done()
