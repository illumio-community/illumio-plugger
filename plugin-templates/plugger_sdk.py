"""
Plugger Python SDK — eliminates boilerplate for Illumio PCE plugins.

Usage:
    from plugger_sdk import Plugin

    app = Plugin("my-plugin")

    @app.poll(interval_env="POLL_INTERVAL", default=3600)
    def work(pce):
        app.state["data"] = pce.get("/workloads").json()

    @app.api("GET", "/api/data")
    def get_data(request):
        return app.state

    app.run()

Uptime: app.started_at, app.uptime_seconds and app.uptime ("3h 14m") are
available in code, /healthz reports started_at and uptime_seconds, and any
dashboard element with a data-plugger-uptime attribute shows a live uptime,
e.g. <footer>Up <span data-plugger-uptime></span></footer>.

Errors: describe_error(e) renders an exception with its cause chain (the illumio
SDK raises IllumioApiException with an empty message; the real error is on
__cause__). app.retry(fn, attempts=3, delay=5, what="traffic query") retries a
transient PCE call with backoff and logs each failure that way.

Uploads: set app.max_body_bytes to cap request bodies; a larger request gets a
413 before its body is read.

Env vars injected by plugger:
    PCE_HOST, PCE_PORT, PCE_ORG_ID, PCE_API_KEY, PCE_API_SECRET
    PLUGGER_PLUGIN_NAME, PLUGGER_URL, PLUGGER_WEBHOOK_TOKEN
Not injected by plugger, read if the plugin declares it in plugin.yaml:
    PCE_TLS_SKIP_VERIFY (default "true"): "false" enables certificate verification
"""

import json
import logging
import os
import re
import signal
import threading
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

# ---------------------------------------------------------------------------
# Dark/light theme (shared across every plugin dashboard)
# ---------------------------------------------------------------------------
#
# Spliced in right after <head> of any full-HTML dashboard response. It mirrors
# the plugger management shell (internal/dashboard/templates/layout.html): the
# same localStorage key ('plugger-theme'), the same 3-state light/auto/dark
# semantics (absent => dark, to match the shell), and the same html:not(.dark)
# override tokens. Plugin pages render same-origin under /plugins/{name}/ui/, so
# the shell's toggle and the plugin page share one theme preference for free.
#
# The toggle is a self-contained floating control (no Tailwind/framework
# dependency) and all logic lives inside one IIFE, so it never collides with a
# plugin's own globals. Light-mode *appearance* is best-effort: it remaps the
# standard Catppuccin utility classes; a plugin that hardcodes hex in inline
# styles keeps the toggle but may need per-plugin tuning later.
_THEME_SNIPPET = r"""<style data-plugger-theme>
html:not(.dark) body { background:#f9fafb; color:#1f2937; }
html:not(.dark) .bg-dark-900 { background:#f9fafb; }
html:not(.dark) .bg-dark-800 { background:#ffffff; border-color:#e5e7eb; }
html:not(.dark) .bg-dark-700 { background:#f3f4f6; }
html:not(.dark) .bg-dark-700\/50, html:not(.dark) .bg-dark-700\/30, html:not(.dark) .bg-dark-700\/20 { background:#f3f4f680; }
html:not(.dark) .border-gray-700 { border-color:#e5e7eb; }
html:not(.dark) .border-gray-700\/50, html:not(.dark) .border-gray-700\/30 { border-color:#e5e7eb80; }
html:not(.dark) .text-gray-200 { color:#1f2937; }
html:not(.dark) .text-gray-300 { color:#374151; }
html:not(.dark) .text-gray-400 { color:#6b7280; }
html:not(.dark) .text-gray-500 { color:#9ca3af; }
html:not(.dark) .text-white { color:#111827; }
html:not(.dark) code { background:#e5e7eb; color:#374151; }
#plugger-theme-toggle { position:fixed; top:12px; right:12px; z-index:2147483000;
  display:flex; gap:2px; padding:3px; border-radius:9999px;
  background:rgba(49,50,68,0.85); border:1px solid rgba(255,255,255,0.08);
  box-shadow:0 2px 8px rgba(0,0,0,0.3); -webkit-backdrop-filter:blur(6px); backdrop-filter:blur(6px);
  font-family:system-ui,-apple-system,sans-serif; line-height:1; }
html:not(.dark) #plugger-theme-toggle { background:rgba(255,255,255,0.9); border-color:#e5e7eb; box-shadow:0 2px 8px rgba(0,0,0,0.12); }
#plugger-theme-toggle button { all:unset; cursor:pointer; width:26px; height:26px;
  display:flex; align-items:center; justify-content:center; border-radius:9999px;
  font-size:14px; color:#9399b2; transition:background .15s, color .15s; }
#plugger-theme-toggle button:hover { color:#cdd6f4; }
html:not(.dark) #plugger-theme-toggle button { color:#6b7280; }
html:not(.dark) #plugger-theme-toggle button:hover { color:#111827; }
#plugger-theme-toggle button[aria-pressed="true"] { background:#89b4fa; color:#11111b; }
</style>
<script data-plugger-theme>
(function(){
  var KEY='plugger-theme', ORDER=['light','auto','dark'];
  function systemDark(){ return window.matchMedia('(prefers-color-scheme: dark)').matches; }
  function read(){ try { return localStorage.getItem(KEY); } catch(e){ return null; } }
  function resolve(mode){ return mode==='dark' ? true : mode==='light' ? false : systemDark(); }
  function current(){ var s=read(); return (s==='light'||s==='auto'||s==='dark') ? s : 'dark'; }
  // Initial paint (synchronous, before body renders) — absent preference => dark, like the shell.
  document.documentElement.classList.toggle('dark', resolve(current()));
  function updateButtons(mode){
    var wrap=document.getElementById('plugger-theme-toggle'); if(!wrap) return;
    var btns=wrap.querySelectorAll('button');
    for(var i=0;i<btns.length;i++){ btns[i].setAttribute('aria-pressed', String(ORDER[i]===mode)); }
  }
  function setTheme(mode){
    try { localStorage.setItem(KEY, mode); } catch(e){}
    document.documentElement.classList.toggle('dark', resolve(mode));
    updateButtons(mode);
  }
  function build(){
    if(document.getElementById('plugger-theme-toggle') || !document.body) return;
    var cur=current(), wrap=document.createElement('div'); wrap.id='plugger-theme-toggle';
    var glyph={light:'☀', auto:'◐', dark:'☾'}, name={light:'Light', auto:'System', dark:'Dark'};
    ORDER.forEach(function(m){
      var b=document.createElement('button');
      b.textContent=glyph[m]; b.title=name[m]+' mode'; b.setAttribute('aria-label', name[m]+' mode');
      b.setAttribute('aria-pressed', String(m===cur));
      b.addEventListener('click', function(){ setTheme(m); });
      wrap.appendChild(b);
    });
    document.body.appendChild(wrap);
  }
  if(document.readyState==='loading') document.addEventListener('DOMContentLoaded', build); else build();
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', function(){
    var s=read(); if(s==='auto' || !s){ document.documentElement.classList.toggle('dark', systemDark()); }
  });
})();
</script>
"""


# ---------------------------------------------------------------------------
# Plugin uptime (shown by any element with a data-plugger-uptime attribute)
# ---------------------------------------------------------------------------
#
# Injected with the theme snippet. The meta tag carries the uptime in seconds
# at render time; the script adds the time since page load, so the display does
# not depend on the browser's clock matching the container's. Place
# <span data-plugger-uptime></span> anywhere in a dashboard to show it.
_UPTIME_SCRIPT = r"""<script data-plugger-uptime-script>
(function(){
  var meta=document.querySelector('meta[name="plugger-uptime"]');
  if(!meta) return;
  var base=parseInt(meta.getAttribute('content'),10)||0, since=meta.getAttribute('data-started-at'), loaded=Date.now();
  function fmt(s){
    s=Math.max(0,Math.floor(s));
    var d=Math.floor(s/86400), h=Math.floor(s%86400/3600), m=Math.floor(s%3600/60);
    if(d) return d+'d '+h+'h '+m+'m';
    if(h) return h+'h '+m+'m';
    if(m) return m+'m';
    return s+'s';
  }
  function tick(){
    var text=fmt(base+(Date.now()-loaded)/1000);
    document.querySelectorAll('[data-plugger-uptime]').forEach(function(el){
      el.textContent=text;
      if(since) el.title='Up since '+since;
    });
  }
  function start(){ tick(); setInterval(tick, 15000); }
  if(document.readyState==='loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
</script>
"""


def format_uptime(seconds):
    """Format seconds as '45s', '14m', '3h 14m' or '2d 3h 14m'."""
    s = max(0, int(seconds))
    d, rem = divmod(s, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    if d:
        return f"{d}d {h}h {m}m"
    if h:
        return f"{h}h {m}m"
    if m:
        return f"{m}m"
    return f"{s}s"


def describe_error(exc):
    """Describe an exception, following the cause chain until there is a message.

    The illumio SDK re-raises failures as ``IllumioApiException`` with no args,
    so ``str(e)`` is empty and the real error is only on ``e.__cause__``.
    Returns e.g. "IllumioApiException <- HTTPError: 429 Too Many Requests".
    """
    parts = []
    seen = set()
    cur = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        msg = str(cur).strip()
        name = type(cur).__name__
        parts.append(f"{name}: {msg}" if msg else name)
        cur = cur.__cause__ or (None if cur.__suppress_context__ else cur.__context__)
    return " <- ".join(parts)


def _inject_theme(html, uptime_seconds=None, started_at=None):
    """Splice the theme snippet (and, when uptime_seconds is given, the uptime
    meta tag and script) in after <head>. Returns html unchanged when it is not
    a full HTML document or the snippet is already present."""
    if not isinstance(html, str) or "data-plugger-theme" in html:
        return html
    m = re.search(r"<head[^>]*>", html, re.IGNORECASE)
    if not m:
        return html
    extra = ""
    if uptime_seconds is not None:
        extra = (f'<meta name="plugger-uptime" content="{int(uptime_seconds)}" '
                 f'data-started-at="{started_at or ""}">\n' + _UPTIME_SCRIPT)
    return html[:m.end()] + "\n" + extra + _THEME_SNIPPET + html[m.end():]


# ---------------------------------------------------------------------------
# Request wrapper
# ---------------------------------------------------------------------------

class Request:
    __slots__ = ("method", "path", "query", "body", "_json")

    def __init__(self, method, path, query, body):
        self.method = method
        self.path = path
        self.query = query
        self.body = body
        self._json = None

    @property
    def json(self):
        if self._json is None:
            try:
                self._json = json.loads(self.body) if self.body else {}
            except (json.JSONDecodeError, TypeError):
                self._json = {}
        return self._json


# ---------------------------------------------------------------------------
# Plugin class
# ---------------------------------------------------------------------------

class Plugin:
    def __init__(self, name, inject_theme=True):
        self.name = name
        self._inject_theme = inject_theme
        self._log = None
        self._pce = None
        self._labels = None
        self._label_href_map = None
        self._state = {}
        self._lock = threading.Lock()
        self._poll_fn = None
        self._poll_interval = 3600
        self._routes = {}
        self._dashboard_fn = None
        self._poll_event = threading.Event()
        self.max_body_bytes = None  # set to cap request bodies (413 above it); None = no cap
        self._started_monotonic = time.monotonic()
        self._started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self._setup_logging()

    # -- Uptime --

    @property
    def started_at(self):
        """UTC start time of this plugin process, ISO 8601 (e.g. 2026-10-29T15:04:05Z)."""
        return self._started_at

    @property
    def uptime_seconds(self):
        """Whole seconds since the plugin started."""
        return int(time.monotonic() - self._started_monotonic)

    @property
    def uptime(self):
        """Human-readable uptime, e.g. '3h 14m'."""
        return format_uptime(self.uptime_seconds)

    def _health(self):
        return {
            "status": "healthy",
            "plugin": self.name,
            "state_keys": list(self._state.keys()),
            "started_at": self.started_at,
            "uptime_seconds": self.uptime_seconds,
        }

    def _render_dashboard_html(self, html):
        if not self._inject_theme:
            return html
        return _inject_theme(html, self.uptime_seconds, self.started_at)

    # -- Logging --

    def _setup_logging(self):
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S",
        )
        self._log = logging.getLogger(self.name)

    @property
    def log(self):
        return self._log

    # -- Environment --

    def env(self, name, default=""):
        return os.environ.get(name, default)

    # -- Resilience --

    def retry(self, fn, attempts=3, delay=5, what="operation", exceptions=(Exception,)):
        """Call fn() up to `attempts` times with exponential backoff (delay, 2x, 4x...).

        Each failure is logged with its full cause chain (see describe_error);
        the last failure is re-raised. Use for PCE calls that fail transiently,
        e.g. async traffic queries rejected while another one is running.
        """
        last = None
        for attempt in range(1, attempts + 1):
            try:
                return fn()
            except exceptions as e:
                last = e
                if attempt == attempts:
                    break
                wait = delay * (2 ** (attempt - 1))
                self._log.warning("%s failed (attempt %d/%d): %s — retrying in %ds",
                                  what, attempt, attempts, describe_error(e), wait)
                time.sleep(wait)
        raise last

    # -- PCE --

    @property
    def pce(self):
        if self._pce is None:
            from illumio import PolicyComputeEngine
            pce = PolicyComputeEngine(
                url=os.environ["PCE_HOST"],
                port=os.environ.get("PCE_PORT", "8443"),
                org_id=os.environ.get("PCE_ORG_ID", "1"),
            )
            pce.set_credentials(
                username=os.environ["PCE_API_KEY"],
                password=os.environ["PCE_API_SECRET"],
            )
            skip = os.environ.get("PCE_TLS_SKIP_VERIFY", "true").lower() in ("true", "1", "yes")
            pce.set_tls_settings(verify=not skip)
            if skip:
                # Operator asked for it: say so once instead of urllib3 warning on every request.
                try:
                    import urllib3
                    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
                except Exception:
                    pass
                self._log.info("PCE TLS certificate verification disabled (PCE_TLS_SKIP_VERIFY=true)")
            self._pce = pce
            self._log.info("Connected to PCE: %s", pce.base_url)
        return self._pce

    # -- Labels --

    @property
    def labels(self):
        if self._labels is None:
            self._fetch_labels()
        return self._labels

    def _fetch_labels(self):
        self._labels = {}
        self._label_href_map = {}
        try:
            resp = self.pce.get("/labels")
            if resp.status_code == 200:
                for lbl in resp.json():
                    href = lbl.get("href", "")
                    key = lbl.get("key", "")
                    value = lbl.get("value", "")
                    if href:
                        self._labels[href] = {"key": key, "value": value}
                        self._label_href_map[(key, value)] = href
                self._log.info("Loaded %d labels", len(self._labels))
        except Exception as e:
            self._log.warning("Failed to fetch labels: %s", e)

    def resolve_label(self, href):
        labels = self.labels
        if href in labels:
            c = labels[href]
            return c["key"], c["value"]
        return None, None

    def resolve_workload_labels(self, workload):
        result = {}
        for lbl in workload.get("labels", []):
            if isinstance(lbl, dict):
                href = lbl.get("href", "")
                if href:
                    key, val = self.resolve_label(href)
                    if key:
                        result[key] = val
                elif lbl.get("key") and lbl.get("value"):
                    result[lbl["key"]] = lbl["value"]
        return result

    def ensure_label(self, key, value):
        if self._label_href_map is None:
            self._fetch_labels()
        existing = self._label_href_map.get((key, value))
        if existing:
            return existing
        try:
            resp = self.pce.post("/labels", json={"key": key, "value": value})
            if resp.status_code in (200, 201):
                href = resp.json().get("href", "")
                if href:
                    self._label_href_map[(key, value)] = href
                    self._labels[href] = {"key": key, "value": value}
                return href
        except Exception as e:
            self._log.warning("Failed to create label %s:%s — %s", key, value, e)
        return ""

    def pce_link(self, href):
        pce_host = os.environ.get("PCE_HOST", "localhost")
        m = re.match(r'.*/orgs/\d+/(.*)', href)
        path = m.group(1) if m else href.lstrip('/')
        path = path.replace('sec_policy/draft/', '').replace('sec_policy/active/', '')
        return f"https://{pce_host}/#/{path}"

    # -- State --

    @property
    def state(self):
        return self._state

    @state.setter
    def state(self, value):
        with self._lock:
            self._state = value

    def update_state(self, updates):
        with self._lock:
            self._state.update(updates)

    # -- Reporting --

    def report(self, title, body="", severity="info", tags=None, data=None):
        plugger_url = os.environ.get("PLUGGER_URL", "")
        if not plugger_url:
            return
        token = os.environ.get("PLUGGER_WEBHOOK_TOKEN", "")
        plugin_name = os.environ.get("PLUGGER_PLUGIN_NAME", self.name)

        def _send():
            try:
                import requests as req_lib
                req_lib.post(
                    f"{plugger_url}/api/reports/publish",
                    headers={"Authorization": f"Bearer {token}"},
                    json={
                        "plugin": plugin_name,
                        "title": title,
                        "severity": severity,
                        "body": body,
                        "tags": tags or [],
                        "data": data or {},
                    },
                    timeout=5,
                )
            except Exception:
                pass

        threading.Thread(target=_send, daemon=True).start()

    # -- Decorators --

    def poll(self, interval_env="POLL_INTERVAL", default=3600):
        def decorator(fn):
            self._poll_fn = fn
            self._poll_interval = max(1, int(os.environ.get(interval_env, str(default))))
            return fn
        return decorator

    def api(self, method, path):
        def decorator(fn):
            key = f"{method.upper()} {path}"
            self._routes[key] = fn
            return fn
        return decorator

    def dashboard(self, fn):
        self._dashboard_fn = fn
        return fn

    # -- Poll control --

    def trigger_poll(self):
        self._poll_event.set()

    # -- Run --

    def run(self, port=None):
        if port is None:
            port = int(os.environ.get("HTTP_PORT", "8080"))

        self._log.info("Starting %s...", self.name)

        # Register built-in routes
        plugin = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self._handle("GET")

            def do_POST(self):
                self._handle("POST")

            def do_PUT(self):
                self._handle("PUT")

            def do_DELETE(self):
                self._handle("DELETE")

            def do_OPTIONS(self):
                self._send(200, "")

            def _handle(self, method):
                parsed = urlparse(self.path)
                path = parsed.path.rstrip("/") or "/"
                query = {k: v[-1] for k, v in parse_qs(parsed.query).items()}

                # Built-in: healthz
                if path == "/healthz":
                    self._send_json(200, plugin._health())
                    return

                # Built-in: dashboard
                if path == "/" and method == "GET":
                    if plugin._dashboard_fn:
                        html = plugin._render_dashboard_html(plugin._dashboard_fn())
                        self._send(200, html, "text/html; charset=utf-8")
                    else:
                        self._send_json(200, plugin._state)
                    return

                # User-defined routes
                key = f"{method} {path}"
                handler = plugin._routes.get(key)
                if handler is None:
                    self._send(404, json.dumps({"error": "Not found"}))
                    return

                body = b""
                content_length = int(self.headers.get("Content-Length", 0))
                limit = plugin.max_body_bytes
                if limit is not None and content_length > limit:
                    # Refuse before reading: the body would otherwise be buffered whole.
                    self.close_connection = True
                    self._send_json(413, {"error": "Request body too large", "max_bytes": limit})
                    return
                if content_length > 0:
                    body = self.rfile.read(content_length)

                req = Request(method, path, query, body)
                try:
                    result = handler(req)
                    if isinstance(result, tuple):
                        data, code = result
                    else:
                        data, code = result, 200

                    if isinstance(data, dict) or isinstance(data, list):
                        self._send_json(code, data)
                    elif isinstance(data, str):
                        self._send(code, data, "text/html; charset=utf-8")
                    else:
                        self._send_json(code, data)
                except Exception as e:
                    plugin._log.exception("API error: %s %s", method, path)
                    self._send_json(500, {"error": str(e)})

            def _send_json(self, code, data):
                body = json.dumps(data, indent=2, default=str).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
                self.end_headers()
                self.wfile.write(body)

            def _send(self, code, body, content_type="application/json"):
                if isinstance(body, str):
                    body = body.encode()
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt, *args):
                pass

        # Poller thread (initial poll + recurring)
        if self._poll_fn:
            def _poller():
                try:
                    self._poll_fn(self.pce)
                except Exception:
                    self._log.exception("Initial poll failed")
                while True:
                    self._poll_event.wait(timeout=self._poll_interval)
                    self._poll_event.clear()
                    try:
                        self._fetch_labels()
                        self._poll_fn(self.pce)
                    except Exception:
                        self._log.exception("Poll cycle failed")

            threading.Thread(target=_poller, daemon=True).start()

        # HTTP server
        server = HTTPServer(("0.0.0.0", port), Handler)
        self._log.info("Dashboard on http://0.0.0.0:%d", port)

        def shutdown(signum, frame):
            self._log.info("Shutting down...")
            threading.Thread(target=server.shutdown, daemon=True).start()

        signal.signal(signal.SIGTERM, shutdown)
        signal.signal(signal.SIGINT, shutdown)
        server.serve_forever()
        self._log.info("%s stopped.", self.name)
