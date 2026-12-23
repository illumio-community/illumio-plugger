"""The run log: what a run looked at and what it did, in words.

Every line goes to the plugin log (`plugger logs pqc-scout`) and into one text file
per run under DATA_DIR/runs. The file is there because a plugin restart creates a new
container and the container log starts empty: the file survives, and the dashboard
offers it as a download.
"""

import os
import re
import time

KEEP = 10                # run log files kept
MAX_LINES = 100000       # lines per run; detail beyond that is left out
_NAME = re.compile(r"^run-\d{8}T\d{6}Z\.log$")


class RunLog:
    def __init__(self, log=None, detailed=True, clock=time.time):
        self._log = log
        self._clock = clock
        self.detailed = detailed
        self.lines = []          # (unix time, text)
        self.left_out = 0

    def _add(self, text, level):
        self.lines.append((self._clock(), text))
        if self._log is not None:
            getattr(self._log, level)("%s", text)

    def say(self, text, *args):
        """A line every run log has."""
        self._add(text % args if args else text, "info")

    def problem(self, text, *args):
        self._add(text % args if args else text, "warning")

    def error(self, text, *args):
        self._add(text % args if args else text, "error")

    def detail(self, text, *args):
        """One line per workload or probe target: only in a detailed log, and capped."""
        if not self.detailed:
            return
        if len(self.lines) >= MAX_LINES:
            self.left_out += 1
            return
        self._add("  " + (text % args if args else text), "info")

    def text(self):
        out = ["%s  %s" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)), line)
               for ts, line in self.lines]
        if self.left_out:
            out.append("(%d more detail lines left out: the log is capped at %d lines)"
                       % (self.left_out, MAX_LINES))
        return "\n".join(out) + "\n"

    def save(self, directory, started=None):
        """Write the log as run-<UTC time>.log and drop all but the newest KEEP files."""
        if started is None:
            started = self.lines[0][0] if self.lines else self._clock()
        name = "run-%s.log" % time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(started))
        try:
            os.makedirs(directory, exist_ok=True)
            tmp = os.path.join(directory, name + ".tmp")
            with open(tmp, "w") as fh:
                fh.write(self.text())
            os.replace(tmp, os.path.join(directory, name))
            for old in _names(directory)[:-KEEP]:
                os.remove(os.path.join(directory, old))
        except OSError:
            return None
        return name


def _names(directory):
    try:
        return sorted(n for n in os.listdir(directory) if _NAME.match(n))
    except OSError:
        return []


def latest(directory):
    """{"name", "text"} of the newest run log; both empty when there is none."""
    names = _names(directory)
    if not names:
        return {"name": "", "text": ""}
    try:
        with open(os.path.join(directory, names[-1])) as fh:
            return {"name": names[-1], "text": fh.read()}
    except OSError:
        return {"name": "", "text": ""}
