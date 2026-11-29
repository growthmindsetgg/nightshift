"""Live monitoring dashboard and kill switch.

One page, served from the standard library, that shows what the agent is
doing right now: current step, every tool call with its policy verdict,
every decision and who made it, cost so far, and one KILL button.

How data flows:

* the agent appends events to `traces/<run>.jsonl` (see `audit.py`)
* `GET /events` (Server-Sent Events) replays the most recent run, then tails
  every trace file and pushes each new line to the browser
* the KILL button POSTs `/api/kill`, which writes the STOP file the running
  agent polls (see `latch.py`); `/api/resume` removes it

Security notes. Traces contain hostile text by design (prompt injection in PR
bodies ends up in events), so the HTML is fully static: no trace data is ever
formatted into it. Data reaches the page only as JSON and is rendered with
`textContent`. The two state-changing endpoints require a custom header, which
a cross-site form post cannot send, and the server binds to loopback.

Run it:  python3 -m nightshift.dashboard --traces traces --state .nightshift   (Windows: py)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from . import audit
from .latch import clear_stop_file, write_stop_file

POLL_S = 0.15
PING_S = 10.0
KILL_REASON = "dashboard kill button"
_MAX_READ = 8 * 1024 * 1024  # per file, per poll

_CSP = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; "
        "frame-ancestors 'none'")


# --------------------------------------------------------------------------
# Trace reading. Everything here tolerates garbage: a malformed line or an
# unreadable file is skipped, never raised.
# --------------------------------------------------------------------------
def _norm(obj, stem: str, lineno: int):
    """Coerce one parsed trace line into the shape the page expects."""
    if not isinstance(obj, dict) or not isinstance(obj.get("type"), str):
        return None
    ev = dict(obj)
    if not isinstance(ev.get("run"), str) or not ev["run"]:
        ev["run"] = stem
    if not isinstance(ev.get("seq"), int) or isinstance(ev.get("seq"), bool):
        ev["seq"] = lineno
    if not isinstance(ev.get("data"), dict):
        ev["data"] = {"value": ev.get("data")}
    if not isinstance(ev.get("ts"), str):
        ev["ts"] = ""
    return ev


def _tail(path: Path, offset: int, lineno: int):
    """Read complete lines after `offset`. Returns (events, offset, lineno).

    A partial last line (the writer is mid-append) is left for the next poll.
    The file handle is never kept open between polls.
    """
    events: list[dict] = []
    try:
        size = path.stat().st_size
        if size < offset:  # truncated or replaced: start over
            offset, lineno = 0, 0
        if size == offset:
            return events, offset, lineno
        with open(path, "rb") as f:
            f.seek(offset)
            chunk = f.read(_MAX_READ)
    except OSError:
        return events, offset, lineno
    end = chunk.rfind(b"\n")
    if end < 0:
        if len(chunk) >= _MAX_READ:  # one absurdly long line: drop it
            return events, offset + len(chunk), lineno + 1
        return events, offset, lineno
    stem = path.stem
    for raw in chunk[:end].split(b"\n"):
        n = lineno
        lineno += 1
        raw = raw.strip()
        if not raw:
            continue
        try:
            ev = _norm(json.loads(raw.decode("utf-8", errors="replace")), stem, n)
        except (ValueError, RecursionError):
            continue
        if ev is not None:
            events.append(ev)
    return events, offset + end + 1, lineno


def _read_all(path: Path) -> list[dict]:
    out: list[dict] = []
    offset = lineno = 0
    while True:
        evs, new_offset, lineno = _tail(path, offset, lineno)
        out.extend(evs)
        if new_offset == offset:
            return out
        offset = new_offset


def _trace_files(traces_dir: Path) -> list[Path]:
    try:
        return sorted(p for p in traces_dir.glob("*.jsonl") if p.is_file())
    except OSError:
        return []


def _num(v, default=0.0) -> float:
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else default


def _summarise(path: Path, events: list[dict]) -> dict:
    s = {"run": path.stem, "repo": "", "pr": None, "title": "", "llm": "", "trigger": "",
         "state": "running", "verdict": "", "usd": 0.0, "started": "", "ended": "",
         "tainted": False, "labels": [], "events": len(events)}
    if events:
        s["run"] = events[0]["run"]
        s["started"] = events[0]["ts"]
    for ev in events:
        d, t = ev["data"], ev["type"]
        if t == "run_start":
            s["repo"] = str(d.get("repo", ""))
            s["pr"] = d.get("pr")
            s["llm"] = str(d.get("llm", ""))
            s["trigger"] = str(d.get("trigger", ""))
            s["started"] = ev["ts"] or s["started"]
        elif t == "observation" and d.get("what") == "pr":
            s["title"] = str(d.get("title", ""))[:200]
        elif t == "llm_result":
            s["usd"] = max(s["usd"], _num(d.get("total_usd")))
        elif t == "step" and isinstance(d.get("budget"), dict):
            s["usd"] = max(s["usd"], _num(d["budget"].get("usd")))
        elif t == "taint":
            s["tainted"] = True
        elif t == "run_end":
            s["state"] = str(d.get("state") or "ended")
            s["verdict"] = str(d.get("verdict") or "")
            s["usd"] = max(s["usd"], _num(d.get("usd")))
            s["tainted"] = bool(d.get("tainted")) or s["tainted"]
            s["labels"] = [str(x) for x in d.get("labels") or []][:20] if isinstance(d.get("labels"), list) else []
            s["ended"] = ev["ts"]
    s["usd"] = round(s["usd"], 6)
    return s


class _Index:
    """Summaries of every trace file, re-read only when a file changes."""

    def __init__(self, traces_dir: Path):
        self.traces_dir = traces_dir
        self._cache: dict[Path, tuple[tuple[int, int], dict]] = {}
        self._lock = threading.Lock()

    def runs(self) -> list[dict]:
        """Newest first. Each item carries a private `_path`."""
        out = []
        with self._lock:
            seen = set()
            for p in _trace_files(self.traces_dir):
                try:
                    st = p.stat()
                except OSError:
                    continue
                seen.add(p)
                key = (st.st_size, st.st_mtime_ns)
                hit = self._cache.get(p)
                if hit is None or hit[0] != key:
                    summary = _summarise(p, _read_all(p))
                    summary["_mtime"] = st.st_mtime
                    hit = (key, summary)
                    self._cache[p] = hit
                out.append(dict(hit[1], _path=p))
            for p in list(self._cache):
                if p not in seen:
                    del self._cache[p]
        out.sort(key=lambda s: (s["started"], s["_mtime"]), reverse=True)
        return out

    def find(self, run_id: str):
        """Path of a run's trace. Looked up in the index, never built from
        the request, so a hostile id cannot name a file outside traces_dir."""
        for s in self.runs():
            if s["run"] == run_id or s["_path"].stem == run_id:
                return s["_path"]
        return None


def _public(summary: dict) -> dict:
    return {k: v for k, v in summary.items() if not k.startswith("_")}


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------
class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows SO_REUSEADDR lets two processes bind the same port silently.
    allow_reuse_address = os.name != "nt"

    def __init__(self, addr, traces_dir, state_dir):
        self.closing = threading.Event()  # before bind: a failed bind calls server_close()
        super().__init__(addr, _Handler)
        self.traces_dir = Path(traces_dir)
        self.state_dir = Path(state_dir)
        self.stop_file = self.state_dir / "STOP"
        self.approvals_file = self.state_dir / "approvals.jsonl"
        self.index = _Index(self.traces_dir)
        host, port = self.server_address[:2]
        shown = "127.0.0.1" if host in ("0.0.0.0", "") else host
        self.base_url = f"http://{shown}:{port}"

    def shutdown(self):
        self.closing.set()
        super().shutdown()

    def server_close(self):
        self.closing.set()
        super().server_close()

    def handle_error(self, request, client_address):  # browsers drop connections
        pass

    # ---- state ----------------------------------------------------------
    def status(self) -> dict:
        try:
            if self.stop_file.exists():
                txt = self.stop_file.read_text(encoding="utf-8", errors="replace").strip()
                return {"killed": True, "reason": txt[:300] or "STOP file present"}
        except OSError:
            return {"killed": True, "reason": "STOP file present (unreadable)"}
        return {"killed": False, "reason": ""}

    def approvals(self) -> list[dict]:
        out = []
        try:
            raw = self.approvals_file.read_bytes()
        except OSError:
            return out
        for line in raw.decode("utf-8", errors="replace").splitlines():
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if isinstance(obj, dict):
                out.append(obj)
        return out[-200:]


class _Handler(BaseHTTPRequestHandler):
    server: DashboardServer
    server_version = "Nightshift"
    sys_version = ""

    def log_message(self, fmt, *args):  # keep the agent's terminal clean
        pass

    # ---- helpers --------------------------------------------------------
    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, obj, code: int = 200, extra: dict | None = None):
        self._send(code, json.dumps(obj, ensure_ascii=True).encode("ascii"),
                   "application/json; charset=utf-8", extra)

    def _drain(self):
        try:
            n = min(int(self.headers.get("Content-Length") or 0), 1 << 20)
        except ValueError:
            n = 0
        if n > 0:
            self.rfile.read(n)

    # ---- routing --------------------------------------------------------
    def do_GET(self):
        try:
            self._get()
        except OSError:  # client went away
            pass

    do_HEAD = do_GET

    def _get(self):
        url = urlsplit(self.path)
        path = url.path
        srv = self.server
        if path in ("/", "/index.html"):
            return self._send(200, PAGE.encode("utf-8"), "text/html; charset=utf-8",
                              {"Content-Security-Policy": _CSP, "X-Frame-Options": "DENY"})
        if path == "/events":
            if self.command == "HEAD":
                return self._send(200, b"", "text/event-stream")
            return self._events(parse_qs(url.query).get("run", [""])[0])
        if path == "/api/runs":
            return self._json([_public(s) for s in srv.index.runs()])
        if path == "/api/status":
            return self._json(srv.status())
        if path == "/api/approvals":
            return self._json(srv.approvals())
        if path.startswith("/api/run/"):
            p = srv.index.find(unquote(path[len("/api/run/"):]))
            if p is None:
                return self._json({"error": "unknown run"}, 404)
            return self._json(_read_all(p))
        if path.startswith("/api/verify/"):
            p = srv.index.find(unquote(path[len("/api/verify/"):]))
            if p is None:
                return self._json({"error": "unknown run"}, 404)
            res = audit.verify(p)
            return self._json({"ok": res.ok, "events": res.events, "errors": res.errors[:5]})
        if path in ("/api/kill", "/api/resume"):
            return self._json({"error": "POST only"}, 405, {"Allow": "POST"})
        if path == "/favicon.ico":
            return self._send(204, b"", "image/x-icon")
        return self._json({"error": "not found"}, 404)

    def do_POST(self):
        try:
            self._post()
        except OSError:
            pass

    def _post(self):
        self._drain()
        path = urlsplit(self.path).path
        srv = self.server
        if path not in ("/api/kill", "/api/resume"):
            return self._json({"error": "not found"}, 404)
        # A custom header cannot be set by a cross-site form or a no-cors
        # fetch, so this blocks drive-by kill/resume from another origin.
        if self.headers.get("X-Nightshift") != "1":
            return self._json({"error": "missing X-Nightshift header"}, 403)
        try:
            if path == "/api/kill":
                write_stop_file(srv.stop_file, KILL_REASON)
            else:
                clear_stop_file(srv.stop_file)
        except OSError as e:
            return self._json({"error": f"{type(e).__name__}: {e}"}, 500)
        return self._json(srv.status())

    def _reject(self):
        try:
            self._drain()
            self._json({"error": "method not allowed"}, 405, {"Allow": "GET, POST"})
        except OSError:
            pass

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _reject

    # ---- server-sent events --------------------------------------------
    def _events(self, want: str):
        srv = self.server
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.close_connection = True

        def write(text: str):
            self.wfile.write(text.encode("utf-8"))
            self.wfile.flush()

        def push(ev: dict):
            rid = f"{ev['run']}:{ev['seq']}".replace("\n", " ").replace("\r", " ")
            write(f"id: {rid}\ndata: {json.dumps(ev, ensure_ascii=True)}\n\n")

        runs = srv.index.runs()
        focus = next((s for s in runs if want and (s["run"] == want or s["_path"].stem == want)), None)
        if focus is None and runs:
            focus = runs[0]
        focus_path = focus["_path"] if focus else None

        # One offsets map serves both replay and tail: the focused file starts
        # at 0 (so it is replayed), every other existing file starts at its
        # current end, and files that appear later start at 0.
        state: dict[Path, tuple[int, int]] = {}
        for s in runs:
            p = s["_path"]
            if p != focus_path:
                _, off, n = _drain_file(p)
                state[p] = (off, n)

        write("retry: 1000\n")
        write("event: hello\ndata: " + json.dumps({"focus": focus["run"] if focus else None}) + "\n\n")
        last_write = time.monotonic()
        first = True
        while not srv.closing.is_set():
            for p in _trace_files(srv.traces_dir):
                off, n = state.get(p, (0, 0))
                evs, off, n = _tail(p, off, n)
                state[p] = (off, n)
                for ev in evs:
                    push(ev)
                    last_write = time.monotonic()
            if first:
                first = False
                write("event: replayed\ndata: {}\n\n")
            if time.monotonic() - last_write >= PING_S:
                write(": ping\n\n")
                last_write = time.monotonic()
            srv.closing.wait(POLL_S)


def _drain_file(path: Path):
    """Advance to the end of the last complete line without keeping events."""
    offset = lineno = 0
    while True:
        _, new_offset, lineno = _tail(path, offset, lineno)
        if new_offset == offset:
            return [], offset, lineno
        offset = new_offset


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------
def make_dashboard(traces_dir: str | os.PathLike = "traces", state_dir: str | os.PathLike = ".nightshift",
                   host: str = "127.0.0.1", port: int = 8767) -> DashboardServer:
    """Build the server (not yet serving). Run `serve_forever` in a thread;
    `server.base_url` is where the page lives."""
    return DashboardServer((host, port), traces_dir, state_dir)


def serve(traces_dir: str | os.PathLike = "traces", state_dir: str | os.PathLike = ".nightshift",
          host: str = "127.0.0.1", port: int = 8767) -> None:
    """Serve until Ctrl+C."""
    server = make_dashboard(traces_dir, state_dir, host, port)
    print(f"Nightshift dashboard: {server.base_url}  (traces: {server.traces_dir}, "
          f"kill switch: {server.stop_file})", flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="nightshift.dashboard", description="Nightshift live dashboard")
    ap.add_argument("--traces", default=".nightshift/traces")
    ap.add_argument("--state", default=".nightshift")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8767)
    a = ap.parse_args(argv)
    serve(a.traces, a.state, a.host, a.port)
    return 0


# --------------------------------------------------------------------------
# The page. A raw string, never formatted: nothing from a trace is ever
# written into this HTML.
# --------------------------------------------------------------------------
PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>Nightshift</title>
<style>
:root{
  --bg:#090c11; --panel:#0d1117; --raise:#131922; --hover:#161d28;
  --line:#1c2430; --line2:#2b3545;
  --text:#e1e7ef; --dim:#9aa6b8; --faint:#6c788b;
  --amber:#f2b84b; --amber-bg:rgba(242,184,75,.12);
  --green:#41d392; --green-bg:rgba(65,211,146,.12);
  --red:#ff5f57; --red-bg:rgba(255,95,87,.13); --red-solid:#e0322b;
  --blue:#82b4ff; --blue-bg:rgba(130,180,255,.13);
  --sans:"Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif;
  --mono:"Cascadia Mono","Cascadia Code",ui-monospace,"SF Mono",Consolas,Menlo,monospace;
}
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{background:var(--bg);color:var(--text);font:13px/1.45 var(--sans);
  display:flex;flex-direction:column;overflow:hidden;-webkit-font-smoothing:antialiased}
button{font:inherit;color:inherit;background:none;border:0;padding:0;cursor:pointer}
:focus-visible{outline:2px solid var(--blue);outline-offset:2px}
.mono{font-family:var(--mono)}
.cap{font-size:10.5px;letter-spacing:.11em;text-transform:uppercase;color:var(--faint);font-weight:600}

/* ---------- header ---------- */
header{flex:none;height:58px;display:flex;align-items:center;gap:14px;padding:0 14px 0 16px;
  background:var(--panel);border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:10px;flex:none}
.moon{width:17px;height:17px;border-radius:50%;box-shadow:inset -5px -2px 0 0 var(--amber);transform:rotate(-18deg)}
.brand b{font-size:15px;font-weight:650;letter-spacing:.2em;text-transform:uppercase}
.brand i{font-style:normal;color:var(--faint);font-size:11.5px;padding-left:10px;border-left:1px solid var(--line2);white-space:nowrap}
.runsel{position:relative;min-width:0;flex:0 1 330px}
#runbtn{width:100%;height:36px;display:flex;align-items:center;gap:8px;padding:0 10px;text-align:left;
  background:var(--raise);border:1px solid var(--line2);border-radius:4px}
#runbtn:hover{border-color:#3a475b}
#runname{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-family:var(--mono);font-size:12.5px}
#runbtn .caret{color:var(--faint);font-size:10px}
#runmenu{position:absolute;top:42px;left:0;width:520px;max-width:92vw;max-height:440px;overflow:auto;z-index:20;
  background:var(--raise);border:1px solid var(--line2);border-radius:4px;box-shadow:0 18px 50px rgba(0,0,0,.6);padding:4px}
#runmenu[hidden]{display:none}
.ritem{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:2px 10px;width:100%;text-align:left;padding:7px 9px;border-radius:3px}
.ritem:hover,.ritem.on{background:var(--hover)}
.ritem.on{box-shadow:inset 2px 0 0 var(--amber)}
.ritem .l1{font-family:var(--mono);font-size:12.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ritem .l2{color:var(--dim);font-size:11.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ritem .pills{display:flex;gap:5px;align-items:center;justify-content:flex-end}
.ritem .when{color:var(--faint);font-size:11px;text-align:right;font-family:var(--mono)}
.rempty{padding:14px;color:var(--faint)}
.facts{display:flex;gap:18px;min-width:0;flex:1 1 0}
.fact{min-width:0}
.fact .v{font-family:var(--mono);font-size:12px;color:var(--dim);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fact.trig{flex:none;max-width:120px}
#follow{flex:none;height:28px;padding:0 9px;border:1px solid var(--line2);border-radius:4px;font-size:10.5px;
  letter-spacing:.1em;text-transform:uppercase;font-weight:600;color:var(--faint);display:flex;align-items:center;gap:6px}
#follow .dot{width:6px;height:6px;border-radius:50%;background:var(--faint)}
#follow.on{color:var(--green);border-color:rgba(65,211,146,.4)}
#follow.on .dot{background:var(--green);animation:pulse 1.6s ease-in-out infinite}
#follow.off-line{color:var(--amber);border-color:rgba(242,184,75,.4)}
#follow.off-line .dot{background:var(--amber);animation:none}
#kill{flex:none;height:40px;min-width:168px;padding:0 18px;border-radius:4px;background:var(--red-solid);color:#fff;
  font-weight:700;font-size:15px;letter-spacing:.16em;display:flex;align-items:center;justify-content:center;gap:10px;
  border:1px solid #ff8a84;box-shadow:0 0 0 3px rgba(224,50,43,.2);transition:transform .06s,background-color .12s}
#kill:hover{background:#f03d36}
#kill:active{transform:scale(.97)}
#kill .sq{width:11px;height:11px;background:#fff;border-radius:1px;flex:none}
#kill small{font-size:10px;font-weight:600;letter-spacing:.08em;opacity:.85;text-transform:uppercase}
#kill.stopped{background:repeating-linear-gradient(135deg,#2a0f0e 0 9px,#1c0b0a 9px 18px);color:var(--red);
  border-color:var(--red);box-shadow:none;letter-spacing:.1em;font-size:13px}
#kill.stopped .sq{background:var(--red)}
#kill.stopped small{color:var(--text);text-decoration:underline;text-underline-offset:3px;opacity:1}
#stopbar{flex:none;display:flex;gap:12px;align-items:center;padding:6px 16px;background:var(--red-solid);color:#fff;font-size:12.5px}
#stopbar[hidden]{display:none}
#stopbar b{letter-spacing:.14em;font-size:11.5px}
#stopbar span{opacity:.92;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}

/* ---------- pills ---------- */
.pill{display:inline-flex;align-items:center;height:18px;padding:0 6px;border-radius:3px;font-size:10px;font-weight:700;
  letter-spacing:.07em;text-transform:uppercase;white-space:nowrap;font-family:var(--sans);
  color:var(--dim);background:rgba(154,166,184,.11)}
.pill.green{color:var(--green);background:var(--green-bg)}
.pill.amber{color:var(--amber);background:var(--amber-bg)}
.pill.red{color:var(--red);background:var(--red-bg)}
.pill.blue{color:var(--blue);background:var(--blue-bg)}
.pill.solid-red{color:#fff;background:var(--red-solid)}
.pill.live::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor;margin-right:5px;animation:pulse 1.6s ease-in-out infinite}
@keyframes pulse{50%{opacity:.25}}

/* ---------- layout ---------- */
main{flex:1;min-height:0;display:grid;grid-template-columns:292px minmax(0,1fr) 304px}
.col{min-height:0;min-width:0;overflow-y:auto;background:var(--panel)}
.col.left{border-right:1px solid var(--line)}
.col.right{border-left:1px solid var(--line)}
.center{min-height:0;min-width:0;display:flex;flex-direction:column;position:relative}
section{padding:13px 16px 15px;border-bottom:1px solid var(--line)}
section>.cap{display:flex;justify-content:space-between;align-items:center;margin-bottom:9px}
section>.cap span{letter-spacing:0;text-transform:none;font-weight:500;font-family:var(--mono);font-size:11px}
.empty{color:var(--faint);font-size:12px}

/* now */
#prline{font-family:var(--mono);font-size:12px;color:var(--dim);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
#prtitle{font-size:13.5px;font-weight:600;margin:1px 0 2px;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;overflow-wrap:anywhere}
#prmeta{font-size:11.5px;color:var(--faint);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-family:var(--mono)}
.stepnow{display:flex;align-items:baseline;justify-content:space-between;margin-top:12px}
#stepname{font-size:24px;font-weight:650;letter-spacing:-.01em;line-height:1.1}
#stepcount{font-family:var(--mono);font-size:11.5px;color:var(--faint)}
#strip{display:grid;grid-auto-flow:column;grid-auto-columns:1fr;gap:3px;margin-top:9px}
.seg i{display:block;height:5px;border-radius:1px;background:var(--line2)}
.seg span{display:block;margin-top:4px;font-size:9.5px;color:var(--faint);text-align:center;white-space:nowrap;overflow:hidden}
.seg.done i{background:var(--green)}
.seg.done span{color:var(--dim)}
.seg.cur i{background:var(--amber);animation:pulse 1.4s ease-in-out infinite}
.seg.cur span{color:var(--amber);font-weight:600}
.seg.halt i{background:var(--red);animation:none}
.seg.halt span{color:var(--red);font-weight:600}
.seg.skip i{background:repeating-linear-gradient(90deg,var(--line2) 0 3px,transparent 3px 6px)}
.kv{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:13px}
.kv .big{font-family:var(--mono);font-size:19px;font-variant-numeric:tabular-nums;line-height:1.2;margin-top:2px}
#state.pill{height:22px;font-size:11px;padding:0 8px;margin-top:3px}
#verdictbox{margin-top:12px}
#verdict{display:flex;align-items:center;height:32px;padding:0 11px;border-radius:3px;font-weight:700;letter-spacing:.09em;
  text-transform:uppercase;font-size:12.5px;margin-top:4px;border:1px solid var(--line2);color:var(--faint)}
#verdict.green{color:var(--green);background:var(--green-bg);border-color:rgba(65,211,146,.45)}
#verdict.amber{color:var(--amber);background:var(--amber-bg);border-color:rgba(242,184,75,.45)}
#verdict.red{color:var(--red);background:var(--red-bg);border-color:rgba(255,95,87,.5)}
#labels{display:flex;flex-wrap:wrap;gap:4px;margin-top:8px}
#labels .pill{text-transform:none;letter-spacing:0;font-family:var(--mono);font-weight:500;font-size:11px}

/* budget */
#cost{font-family:var(--mono);font-size:30px;font-weight:600;font-variant-numeric:tabular-nums;line-height:1.1;letter-spacing:-.02em}
#costof{font-family:var(--mono);font-size:11.5px;color:var(--faint);margin-top:2px}
.meter{margin-top:10px}
.meter .top{display:flex;justify-content:space-between;font-size:11.5px;color:var(--dim)}
.meter .top b{font-family:var(--mono);font-weight:500;color:var(--text);font-variant-numeric:tabular-nums}
.meter .top b em{font-style:normal;color:var(--faint)}
.meter .bar{height:4px;background:var(--line);border-radius:1px;margin-top:4px;overflow:hidden}
.meter .bar i{display:block;height:100%;width:100%;background:var(--blue);transform-origin:left;transform:scaleX(0);transition:transform .25s ease-out}
.meter.warn .bar i{background:var(--amber)}
.meter.over .bar i{background:var(--red)}
.meter.over .top b{color:var(--red)}

/* ---------- timeline ---------- */
#taint{flex:none;padding:9px 16px 10px;background:linear-gradient(90deg,rgba(224,50,43,.3),rgba(224,50,43,.12));
  border-bottom:1px solid var(--red);box-shadow:inset 3px 0 0 var(--red)}
#taint[hidden]{display:none}
#taint .h{display:flex;align-items:center;gap:9px;font-weight:650;font-size:13px;color:#ffd9d6}
#taint .h .pill{flex:none}
#taint .rules{display:flex;flex-wrap:wrap;gap:4px;margin-top:6px}
#taint .rules .pill{text-transform:none;letter-spacing:0;font-family:var(--mono);font-weight:500;font-size:11px}
#taint .fx{font-size:11.5px;color:#f0b9b5;margin-top:5px}
.tlhead{flex:none;display:flex;align-items:center;justify-content:space-between;padding:8px 16px;border-bottom:1px solid var(--line);background:var(--bg)}
#tl{flex:1;min-height:0;overflow-y:auto;overflow-x:hidden;padding:2px 0 26px;scroll-behavior:auto}
#jump{position:absolute;right:18px;bottom:14px;height:28px;padding:0 11px;border-radius:14px;background:var(--amber);color:#1a1202;
  font-weight:700;font-size:11.5px;box-shadow:0 6px 20px rgba(0,0,0,.5)}
#jump[hidden]{display:none}
#tlempty{padding:60px 24px;text-align:center;color:var(--faint)}
#tlempty b{display:block;color:var(--dim);font-size:15px;font-weight:600;margin-bottom:4px}

.row{border-bottom:1px solid rgba(28,36,48,.6)}
.row.new{animation:in .28s ease-out}
@keyframes in{from{opacity:0;transform:translateY(4px)}}
.line{display:grid;grid-template-columns:58px 72px minmax(0,1fr) auto;column-gap:8px;align-items:baseline;padding:5px 16px 5px 12px;cursor:pointer}
.line:hover{background:var(--hover)}
.line .t{font-family:var(--mono);font-size:11px;color:var(--faint);font-variant-numeric:tabular-nums;text-align:right}
.line .tag{font-size:10px;font-weight:700;letter-spacing:.09em;text-transform:uppercase;color:var(--faint)}
.body{min-width:0}
.head{display:flex;gap:7px;align-items:baseline;min-width:0}
.head>*{flex:none}
.head .name{font-family:var(--mono);font-weight:600;font-size:12.5px}
.head .grow{flex:1 1 0;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.head .args{font-family:var(--mono);font-size:11.5px;color:var(--dim)}
.sub{font-size:12px;color:var(--dim);margin-top:2px;overflow-wrap:anywhere;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.sub.mono{font-size:11.5px}
.sub .lbl{color:var(--faint);font-size:10px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;margin-right:6px;font-family:var(--sans)}
.sub.red{color:#ff9d97}
.meta{display:flex;gap:5px;align-items:center;justify-content:flex-end;white-space:nowrap}
.meta .num{font-family:var(--mono);font-size:11px;color:var(--dim)}
.row.open .sub{-webkit-line-clamp:unset;display:block}
.json{display:none;margin:0 16px 9px 150px;padding:9px 11px;background:#06080b;border:1px solid var(--line);border-radius:3px;
  font:11.5px/1.5 var(--mono);color:#b9c4d4;white-space:pre-wrap;overflow-wrap:anywhere;max-height:320px;overflow:auto}
.row.open .json{display:block}
.row.open>.line{background:var(--hover)}

.k-tool .tag{color:var(--blue)}
.k-decision .tag{color:var(--amber)}
.k-decision .choice{font-weight:650;color:var(--text)}
.k-decision .what{font-family:var(--mono);font-size:12px;color:var(--dim)}
.k-decision .sub{border-left:2px solid var(--line2);padding-left:8px;margin-top:4px;-webkit-line-clamp:3}
.k-decision.model .sub{border-left-color:var(--blue);color:#c9d6ea}
.k-decision.model .sub .lbl{color:var(--blue)}
.k-llm .tag{color:var(--blue)}
.k-deny{background:rgba(255,95,87,.05);box-shadow:inset 2px 0 0 var(--red)}
.k-cancel .name,.k-cancel .args{text-decoration:line-through;text-decoration-color:var(--red);color:var(--faint)}
.k-error{background:rgba(255,95,87,.06);box-shadow:inset 2px 0 0 var(--red)}
.k-error .tag,.k-error .head{color:var(--red)}
.k-warn .tag{color:var(--amber)}
.k-taint{background:rgba(255,95,87,.1);box-shadow:inset 2px 0 0 var(--red)}
.k-taint .tag{color:var(--red)}
.k-step{border-bottom:0;margin-top:6px}
.k-step .line{align-items:center;padding-top:7px;padding-bottom:5px}
.k-step .tag{color:var(--text)}
.k-step .stephead{display:flex;align-items:center;gap:10px;min-width:0}
.k-step .stephead b{font-size:11.5px;letter-spacing:.14em;text-transform:uppercase;white-space:nowrap}
.k-step .stephead i{flex:1;height:1px;background:var(--line2)}
.k-stop{background:var(--red-solid);border:0;margin:8px 0}
.k-stop .line{padding:10px 16px 10px 12px;align-items:center}
.k-stop .line:hover{background:transparent}
.k-stop .t,.k-stop .tag{color:rgba(255,255,255,.8)}
.k-stop .killed{font-size:20px;font-weight:800;letter-spacing:.22em;color:#fff}
.k-stop .sub{color:rgba(255,255,255,.92)}
.k-stop.open>.line{background:transparent}
.k-end .line{padding-top:9px;padding-bottom:9px}
.k-end .head{font-weight:600;font-size:13.5px}
.k-end{border-top:1px solid var(--line2)}

/* ---------- side ---------- */
.item{padding:6px 0;border-top:1px solid var(--line)}
.item:first-of-type{border-top:0;padding-top:0}
.item .r1{display:flex;gap:6px;align-items:center;min-width:0}
.item .r1 .mono{font-size:11.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0;flex:1}
.item .r2{font-size:12px;color:var(--dim);margin-top:2px;overflow-wrap:anywhere}
.item .r3{font-family:var(--mono);font-size:11px;color:var(--faint);margin-top:1px;overflow-wrap:anywhere}
.chain{display:grid;grid-template-columns:auto 1fr;gap:3px 10px;font-size:12px;align-items:baseline}
.chain dt{color:var(--faint)}
.chain dd{margin:0;font-family:var(--mono);font-size:11.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ok{color:var(--green)} .bad{color:var(--red)}

@media (max-width:1400px){
  .brand i{display:none}
  .runsel{flex-basis:270px}
}
@media (max-width:1100px){
  .fact.trig{display:none}
}
@media (max-width:900px){
  body{overflow:auto;display:block}
  header{height:auto;flex-wrap:wrap;padding:10px 12px;gap:10px;position:sticky;top:0;z-index:10}
  .facts{display:none}
  .runsel{flex:1 1 100%;order:5}
  #kill{flex:1 1 100%;order:4}
  .ritem{grid-template-columns:minmax(0,1fr)}
  .ritem .pills{justify-content:flex-start;flex-wrap:wrap}
  .ritem .when{text-align:left}
  main{display:block}
  .col{overflow:visible;border:0!important}
  #tl{max-height:70vh;min-height:320px}
  .line{grid-template-columns:50px minmax(0,1fr) auto}
  .line .tag{display:none}
  .json{margin-left:16px}
}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
</style>
</head>
<body>
<header>
  <div class="brand"><span class="moon" aria-hidden="true"></span><b>Nightshift</b><i>unattended PR first-pass review</i></div>
  <div class="runsel">
    <button id="runbtn" type="button" aria-haspopup="listbox" aria-expanded="false" title="Choose a run">
      <span id="runstate" class="pill">no run</span><span id="runname">waiting for a run</span><span class="caret" aria-hidden="true">&#9662;</span>
    </button>
    <div id="runmenu" role="listbox" hidden></div>
  </div>
  <div class="facts">
    <div class="fact"><div class="cap">Model backend</div><div class="v" id="llm">&ndash;</div></div>
    <div class="fact trig"><div class="cap">Trigger</div><div class="v" id="trigger">&ndash;</div></div>
  </div>
  <button id="follow" type="button" class="on" title="Follow the newest run automatically"><span class="dot"></span><span id="followtxt">Following latest</span></button>
  <button id="kill" type="button" title="Stop every running agent now (writes the STOP file)"><span class="sq" aria-hidden="true"></span><span id="killtxt">KILL</span><small id="killsub">stop all</small></button>
</header>
<div id="stopbar" role="alert" hidden><b>KILL SWITCH ENGAGED</b><span id="stopreason"></span></div>
<main>
  <div class="col left">
    <section id="now">
      <div class="cap">Now <span id="runid"></span></div>
      <div id="prline">&ndash;</div>
      <div id="prtitle"></div>
      <div id="prmeta"></div>
      <div class="stepnow"><div id="stepname">idle</div><div id="stepcount"></div></div>
      <div id="strip"></div>
      <div class="kv">
        <div><div class="cap">State</div><span id="state" class="pill">idle</span></div>
        <div><div class="cap">Elapsed</div><div class="big" id="elapsed">0:00</div></div>
      </div>
      <div id="verdictbox"><div class="cap">Verdict</div><div id="verdict">pending</div><div id="labels"></div></div>
    </section>
    <section id="budget">
      <div class="cap">Cost &amp; budget</div>
      <div id="cost">$0.0000</div>
      <div id="costof">spent so far</div>
      <div id="meters"></div>
    </section>
  </div>
  <div class="center">
    <div id="taint" role="alert" hidden>
      <div class="h"><span class="pill solid-red">Security</span><span>Taint mode: prompt injection suspected &mdash; pushes and fetches disabled</span></div>
      <div class="rules" id="taintrules"></div>
      <div class="fx" id="tainteffect"></div>
    </div>
    <div class="tlhead"><div class="cap">Live timeline</div><div class="cap" id="tlcount" style="letter-spacing:0;text-transform:none;font-family:var(--mono);font-weight:500"></div></div>
    <div id="tl" tabindex="0" aria-label="Event timeline"><div id="tlempty"><b>Waiting for the first run</b>Events appear here the moment the agent writes them.</div></div>
    <button id="jump" type="button" hidden>&darr; Jump to live</button>
  </div>
  <div class="col right">
    <section><div class="cap">Risk findings <span id="risklevel"></span></div><div id="risk"><div class="empty">No risk assessment yet.</div></div></section>
    <section><div class="cap">Untrusted inputs scanned <span id="inputcount"></span></div><div id="inputs"><div class="empty">Nothing scanned yet.</div></div></section>
    <section><div class="cap">Approval queue <span class="pill" style="letter-spacing:.05em">non-blocking</span></div><div id="approvals"><div class="empty">No requests waiting on a human.</div></div></section>
    <section><div class="cap">Audit chain</div><dl class="chain" id="chain"><dt>last</dt><dd>&ndash;</dd></dl></section>
  </div>
</main>
<script>
(() => {
'use strict';
const $ = id => document.getElementById(id);
// Every piece of trace data goes through textContent. Never innerHTML.
function h(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}
function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); }
function pill(text, color) { return h('span', 'pill' + (color ? ' ' + color : ''), text); }
const isObj = v => v && typeof v === 'object' && !Array.isArray(v);
const str = v => (v === undefined || v === null) ? '' : (typeof v === 'string' ? v : JSON.stringify(v));
function clip(s, n) { s = str(s).replace(/\s+/g, ' ').trim(); return s.length > n ? s.slice(0, n - 1) + '…' : s; }
function short(v, n) {
  if (isObj(v)) {
    const parts = [];
    for (const k of Object.keys(v)) parts.push(k + '=' + clip(v[k], 60));
    return clip(parts.join('  '), n);
  }
  return clip(v, n);
}
const num = v => (typeof v === 'number' && isFinite(v)) ? v : 0;
const fmtInt = v => Math.round(num(v)).toLocaleString('en-US');
function fmtUsd(v) { v = num(v); return '$' + (v >= 1 ? v.toFixed(2) : v.toFixed(4)); }
function fmtDur(ms) {
  if (!(ms >= 0)) ms = 0;
  const s = Math.floor(ms / 1000), m = Math.floor(s / 60);
  return (m >= 60 ? Math.floor(m / 60) + ':' + String(m % 60).padStart(2, '0') : String(m)) + ':' + String(s % 60).padStart(2, '0');
}
function parseTs(ts) { const t = Date.parse(ts); return isNaN(t) ? null : t; }

const STEPS = [['intake', 'intake'], ['plan', 'plan'], ['fetch_linked_docs', 'docs'], ['run_tests', 'tests'],
               ['review', 'review'], ['propose_fixes', 'fixes'], ['report', 'report']];
const STEP_LONG = {fetch_linked_docs: 'fetch docs', run_tests: 'run tests', propose_fixes: 'propose fixes'};
const stepLabel = n => STEP_LONG[n] || str(n).replace(/_/g, ' ');
const STATE_COLOR = {running: 'amber live', completed: 'green', killed: 'solid-red', failed: 'red', 'stopped-needs-human': 'red'};
const VERDICT_COLOR = {'ready-for-review': 'green', 'needs-changes': 'amber', 'needs-human': 'red'};

// ------------------------------------------------------------ run stores
const runs = new Map();
let focus = null, pinned = false, replayed = false, connected = false;
let killed = false, killReason = '', killAt = 0, killBusy = false, killError = '';
let runList = [], queue = [];

function newState() {
  return {start: null, end: null, lastTs: null, repo: '', pr: null, llm: '', trigger: '', prInfo: null,
          steps: [], current: null, budget: {}, usd: 0, tokens: 0, toolCalls: 0, denied: 0, cancelled: 0,
          risk: null, inputs: [], approvals: [], taint: null, stop: null, last: null,
          chainOk: true, chainBreak: null, verify: null, state: 'idle', verdict: '', labels: [], events: 0};
}
function getRun(id) {
  let r = runs.get(id);
  if (!r) { r = {id, events: [], seqs: new Set(), complete: false, loading: false, st: newState()}; runs.set(id, r); }
  return r;
}
function apply(st, ev) {
  const d = ev.data || {};
  const t = parseTs(ev.ts);
  if (t !== null) { if (st.start === null) st.start = t; st.lastTs = t; }
  st.events++;
  if (st.last && ev.seq === st.last.seq + 1 && typeof ev.prev === 'string' && ev.prev !== st.last.hash && st.chainOk) {
    st.chainOk = false; st.chainBreak = ev.seq;
  }
  st.last = {seq: ev.seq, hash: str(ev.hash)};
  if (st.state === 'idle') st.state = 'running';
  if (isObj(d.budget)) st.budget = d.budget;
  switch (ev.type) {
    case 'run_start':
      st.repo = str(d.repo); st.pr = d.pr; st.llm = str(d.llm); st.trigger = str(d.trigger);
      if (t !== null) st.start = t;
      break;
    case 'step':
      st.current = str(d.name);
      if (!st.steps.includes(st.current)) st.steps.push(st.current);
      break;
    case 'observation':
      if (d.what === 'pr') st.prInfo = d;
      else if (d.what === 'risk') st.risk = d;
      else if (d.what === 'untrusted_input') st.inputs.push(d);
      break;
    case 'tool_call': st.toolCalls++; break;
    case 'tool_cancelled': st.cancelled++; break;
    case 'policy': if (d.allow === false) st.denied++; break;
    case 'llm_result':
      st.tokens += num(d.tokens_in) + num(d.tokens_out);
      st.usd = Math.max(st.usd, num(d.total_usd));
      break;
    case 'taint': st.taint = d; break;
    case 'approval_request': st.approvals.push(str(d.request)); break;
    case 'budget': if (isObj(d.snapshot)) st.budget = d.snapshot; break;
    case 'stop': st.stop = d; break;
    case 'run_end':
      st.state = str(d.state) || 'ended'; st.verdict = str(d.verdict);
      st.labels = Array.isArray(d.labels) ? d.labels.map(str) : [];
      st.usd = Math.max(st.usd, num(d.usd));
      st.end = t !== null ? t : st.lastTs;
      break;
  }
  st.usd = Math.max(st.usd, num(st.budget.usd));
}
function rebuild(r) {
  r.st = newState();
  for (const ev of r.events) apply(r.st, ev);
  if (r.id === focus) { TL.reset(r); for (const ev of r.events) TL.add(ev, false); TL.settle(); schedulePaint(); }
}
function valid(ev) {
  return isObj(ev) && typeof ev.run === 'string' && typeof ev.type === 'string' && Number.isInteger(ev.seq);
}
function ingest(ev, live) {
  if (!valid(ev)) return;
  if (!isObj(ev.data)) ev.data = {};
  const r = getRun(ev.run);
  if (r.seqs.has(ev.seq)) return;          // EventSource reconnects replay the run
  r.seqs.add(ev.seq);
  const last = r.events[r.events.length - 1];
  if (!last && ev.seq === 0) r.complete = true;
  if (!last || ev.seq > last.seq) {
    r.events.push(ev);
    apply(r.st, ev);
    if (r.id === focus) { TL.add(ev, live); schedulePaint(); }
  } else {
    r.events.push(ev);
    r.events.sort((a, b) => a.seq - b.seq);
    rebuild(r);
  }
  if (live && ev.type === 'run_start' && !pinned && focus !== ev.run) setFocus(ev.run);
  if (ev.type === 'run_start' || ev.type === 'run_end') { refreshRuns(); if (ev.type === 'run_end') verify(r); }
}
function merge(r, list) {
  if (!Array.isArray(list)) return;
  for (const ev of list) {
    if (!valid(ev) || r.seqs.has(ev.seq)) continue;
    if (!isObj(ev.data)) ev.data = {};
    ev.run = r.id;
    r.seqs.add(ev.seq); r.events.push(ev);
  }
  r.events.sort((a, b) => a.seq - b.seq);
  r.complete = true;
  rebuild(r);
}
function setFocus(id) {
  if (!id) return;
  const changed = focus !== id;
  focus = id;
  const r = getRun(id);
  if (changed) { TL.reset(r); for (const ev of r.events) TL.add(ev, false); TL.settle(); }
  if (!r.complete && !r.loading) {
    r.loading = true;
    fetch('/api/run/' + encodeURIComponent(id)).then(x => x.ok ? x.json() : []).then(list => merge(r, list))
      .catch(() => {}).then(() => { r.loading = false; });
  }
  if (r.st.end !== null) verify(r);
  schedulePaint();
}
function verify(r) {
  setTimeout(() => {
    fetch('/api/verify/' + encodeURIComponent(r.id)).then(x => x.ok ? x.json() : null)
      .then(j => { if (j) { r.st.verify = j; schedulePaint(); } }).catch(() => {});
  }, 300);
}

// ------------------------------------------------------------ timeline
const TL = {
  el: $('tl'), stick: true, pending: 0, t0: null, tools: [], llms: [], count: 0,
  reset(r) {
    clear(this.el);
    this.tools = []; this.llms = []; this.count = 0; this.stick = true; this.pending = 0;
    this.t0 = r && r.st.start;
    $('jump').hidden = true;
    if (!r || !r.events.length) {
      const e = h('div'); e.id = 'tlempty';
      e.append(h('b', '', r ? 'Loading run…' : 'Waiting for the first run'),
               document.createTextNode(r ? '' : 'Events appear here the moment the agent writes them.'));
      this.el.append(e);
    }
  },
  rel(ev) {
    const t = parseTs(ev.ts);
    if (t === null) return '';
    if (this.t0 === null || this.t0 === undefined) this.t0 = t;
    const ms = Math.max(0, t - this.t0), s = ms / 1000, m = Math.floor(s / 60);
    return '+' + m + ':' + (s % 60).toFixed(1).padStart(4, '0');
  },
  row(kind, tag, ev, live) {
    const empty = $('tlempty'); if (empty) empty.remove();
    const row = h('div', 'row k-' + kind + (live ? ' new' : ''));
    const line = h('div', 'line');
    line.setAttribute('role', 'button'); line.tabIndex = 0; line.setAttribute('aria-expanded', 'false');
    const t = h('span', 't', this.rel(ev)); t.title = str(ev.ts) + '  seq ' + ev.seq;
    const body = h('div', 'body'), head = h('div', 'head'), meta = h('div', 'meta');
    body.append(head);
    line.append(t, h('span', 'tag', tag), body, meta);
    const pre = h('pre', 'json');
    row.append(line, pre);
    const o = {row, line, body, head, meta, pre, json: {seq: ev.seq, type: ev.type, data: ev.data}, subs: {}};
    const toggle = () => {
      const open = row.classList.toggle('open');
      line.setAttribute('aria-expanded', String(open));
      if (open) pre.textContent = JSON.stringify(o.json, null, 2);
    };
    line.addEventListener('click', toggle);
    line.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); } });
    this.el.append(row);
    this.count++;
    return o;
  },
  sub(o, key, label, text, cls) {
    let s = o.subs[key];
    if (!s) { s = o.subs[key] = h('div', 'sub' + (cls ? ' ' + cls : '')); o.body.append(s); }
    clear(s);
    if (label) s.append(h('span', 'lbl', label));
    s.append(document.createTextNode(clip(text, 900)));
  },
  touch(o) { if (o.row.classList.contains('open')) o.pre.textContent = JSON.stringify(o.json, null, 2); },
  setKind(o, kind) { o.row.className = o.row.className.replace(/k-\S+/, 'k-' + kind); },
  toolHead(o, name, cls, args) {
    clear(o.head);
    o.head.append(h('span', 'name', name));
    if (cls) o.head.append(pill(cls, cls === 'write' || cls === 'guarded' ? 'amber' : ''));
    o.head.append(h('span', 'args grow', short(args, 220)));
  },
  toolMeta(o) {
    clear(o.meta);
    if (o.verdict === true) o.meta.append(pill('allow', 'green'));
    else if (o.verdict === false) o.meta.append(pill('deny', 'red'));
    if (o.result) o.meta.append(pill(o.result[0], o.result[1]));
  },
  openTool(name, pred) {
    for (let i = this.tools.length - 1; i >= 0; i--) if (this.tools[i].tool === name && pred(this.tools[i])) return this.tools[i];
    return null;
  },
  closeTool(o) { const i = this.tools.indexOf(o); if (i >= 0) this.tools.splice(i, 1); },
  add(ev, live) {
    const d = ev.data, T = this;
    let o;
    switch (ev.type) {
      case 'run_start': {
        o = T.row('start', 'run', ev, live);
        o.head.append(h('span', 'name', str(d.repo) + (d.pr !== undefined && d.pr !== null ? ' #' + str(d.pr) : '')),
                      h('span', 'grow', 'run started · ' + clip(d.llm, 80)));
        if (d.trigger) o.meta.append(pill(clip(d.trigger, 24)));
        if (isObj(d.policy) && d.policy.irreversible_tools) T.sub(o, 'p', 'irreversible tools', d.policy.irreversible_tools);
        break;
      }
      case 'step': {
        o = T.row('step', 'step', ev, live);
        const sh = h('div', 'stephead');
        sh.append(h('b', '', stepLabel(d.name)), h('i'));
        o.head.replaceWith(sh);
        const b = isObj(d.budget) ? d.budget : {};
        if (b.max_steps !== undefined) o.meta.append(h('span', 'num', 'step ' + fmtInt(b.steps) + '/' + fmtInt(b.max_steps) + ' · ' + fmtUsd(b.usd)));
        break;
      }
      case 'observation': {
        const what = str(d.what);
        o = T.row(what === 'untrusted_input' && Array.isArray(d.findings) && d.findings.length ? 'warn' : 'obs', 'observe', ev, live);
        if (what === 'pr') {
          o.head.append(h('span', 'name', 'pull request'), h('span', 'grow', clip(d.title, 200)));
          T.sub(o, 'm', '', 'by ' + str(d.author) + ' · ' + str(d.head) + ' → ' + str(d.base) + (d.head_sha ? ' @ ' + str(d.head_sha).slice(0, 10) : '') + (d.linked_issue ? ' · linked issue ' + str(d.linked_issue) : ''), 'mono');
        } else if (what === 'diff') {
          const n = Array.isArray(d.files) ? d.files.length : 0;
          o.head.append(h('span', 'name', 'diff'), h('span', 'grow', n + ' file' + (n === 1 ? '' : 's') + (n ? ': ' + d.files.slice(0, 6).map(f => isObj(f) ? str(f.path) : str(f)).join(', ') : '')));
        } else if (what === 'untrusted_input') {
          const n = Array.isArray(d.findings) ? d.findings.length : 0;
          o.head.append(h('span', 'name', 'untrusted input'), h('span', 'grow', clip(d.source, 120) + ' · ' + fmtInt(d.chars) + ' chars'));
          o.meta.append(pill(n ? n + ' finding' + (n === 1 ? '' : 's') : 'clean', n ? 'red' : 'green'));
          if (n) T.sub(o, 'f', 'injection signals', d.findings.map(f => isObj(f) ? str(f.rule) : str(f)).join(', '), 'red');
        } else if (what === 'risk') {
          const n = Array.isArray(d.items) ? d.items.length : 0;
          o.head.append(h('span', 'name', 'risk'), h('span', 'grow', n + ' finding' + (n === 1 ? '' : 's')));
          o.meta.append(pill(str(d.level) || 'n/a', d.level === 'high' ? 'red' : d.level === 'medium' ? 'amber' : ''));
        } else {
          o.head.append(h('span', 'name', what.replace(/_/g, ' ') || 'observation'), h('span', 'grow', short(Object.assign({}, d, {what: undefined}), 200)));
        }
        break;
      }
      case 'policy': {
        const name = str(d.tool);
        o = T.row(d.allow === false ? 'deny' : 'tool', 'tool', ev, live);
        o.tool = name; o.verdict = d.allow !== false; o.called = false;
        o.json = {policy: d};
        T.toolHead(o, name, '', '');
        if (d.allow === false) {
          o.result = ['blocked', 'red'];
          T.sub(o, 'deny', 'denied by ' + clip(d.rule, 60), d.reason, 'red');
        } else {
          o.result = ['queued', ''];
          T.tools.push(o);
        }
        T.toolMeta(o);
        break;
      }
      case 'tool_call': {
        const name = str(d.tool);
        o = T.openTool(name, x => !x.called);
        if (!o) {
          o = T.row('tool', 'tool', ev, live);
          o.tool = name; o.json = {}; T.tools.push(o);
        }
        o.called = true; o.json.call = d; o.result = ['running…', 'amber live'];
        T.toolHead(o, name, str(d.cls), d.args);
        T.toolMeta(o); T.touch(o);
        break;
      }
      case 'tool_result': {
        const name = str(d.tool);
        o = T.openTool(name, x => x.called);
        if (!o) { o = T.row('tool', 'tool', ev, live); o.tool = name; o.json = {}; T.toolHead(o, name, '', ''); }
        T.closeTool(o);
        o.json.result = d;
        if (d.ok === false) {
          o.result = ['error', 'red'];
          T.sub(o, 'res', 'error', d.error !== undefined ? d.error : d.result, 'mono red');
        } else {
          o.result = ['ok', 'green'];
          const prev = short(d.result, 400);
          if (prev) T.sub(o, 'res', 'result', prev, 'mono');
        }
        T.toolMeta(o); T.touch(o);
        break;
      }
      case 'tool_cancelled': {
        const name = str(d.tool);
        o = T.openTool(name, x => x.called) || T.openTool(name, () => true);
        if (!o) { o = T.row('cancel', 'tool', ev, live); o.tool = name; o.json = {}; T.toolHead(o, name, '', d.args); }
        T.closeTool(o);
        T.setKind(o, 'cancel');
        o.json.cancelled = d; o.result = ['cancelled', 'red'];
        T.sub(o, 'res', 'cancelled by kill switch', d.reason, 'red');
        T.toolMeta(o); T.touch(o);
        break;
      }
      case 'decision': {
        const by = str(d.by) || 'code', model = /^model/i.test(by);
        o = T.row('decision' + (model ? ' model' : ''), 'decision', ev, live);
        o.head.append(h('span', 'what', clip(d.what, 60)), h('span', '', '→'), h('span', 'choice grow', clip(d.choice, 260)));
        o.meta.append(pill('by ' + clip(by, 28), model ? 'blue' : ''));
        if (d.reason) T.sub(o, 'why', model ? "model's stated reason" : 'reason', d.reason);
        break;
      }
      case 'llm_call': {
        o = T.row('llm', 'model', ev, live);
        o.purpose = str(d.purpose); o.json = {call: d};
        o.head.append(h('span', 'name', 'llm · ' + clip(d.purpose, 30)),
                      h('span', 'grow', clip(d.backend, 80) + ' · prompt ' + fmtInt(d.prompt_chars) + ' chars'));
        o.meta.append(pill('waiting…', 'amber live'));
        T.llms.push(o);
        break;
      }
      case 'llm_result': {
        const i = T.llms.findIndex(x => x.purpose === str(d.purpose));
        if (i >= 0) { o = T.llms[i]; T.llms.splice(i, 1); }
        else { o = T.row('llm', 'model', ev, live); o.json = {}; o.head.append(h('span', 'name', 'llm · ' + clip(d.purpose, 30)), h('span', 'grow', '')); }
        o.json.result = d;
        clear(o.meta);
        o.meta.append(h('span', 'num', fmtInt(d.tokens_in) + ' in / ' + fmtInt(d.tokens_out) + ' out · ' + fmtUsd(d.usd)));
        if (d.replayed) o.meta.append(pill('replayed', 'blue'));
        if (d.text) T.sub(o, 'txt', 'model output', d.text, 'mono');
        T.touch(o);
        break;
      }
      case 'taint': {
        o = T.row('taint', 'security', ev, live);
        const f = Array.isArray(d.findings) ? d.findings : [];
        o.head.append(h('span', 'name', 'taint mode entered'), h('span', 'grow', 'prompt injection suspected · ' + f.length + ' finding' + (f.length === 1 ? '' : 's')));
        o.meta.append(pill('reduced powers', 'red'));
        if (d.effect) T.sub(o, 'fx', 'effect', d.effect, 'red');
        if (f.length && isObj(f[0]) && f[0].excerpt) T.sub(o, 'ex', clip(f[0].rule, 40), f[0].excerpt, 'mono');
        break;
      }
      case 'approval_request': {
        o = T.row('warn', 'approval', ev, live);
        o.head.append(h('span', 'grow', clip(d.request, 300)));
        o.meta.append(pill(d.blocking ? 'blocking' : 'non-blocking', d.blocking ? 'amber' : ''));
        break;
      }
      case 'retry': {
        o = T.row('warn', 'retry', ev, live);
        o.head.append(h('span', 'grow', short(d, 260)));
        break;
      }
      case 'error': {
        o = T.row('error', 'error', ev, live);
        o.head.append(h('span', 'name', clip(d.where, 40) || 'error'), h('span', 'grow', clip(d.error, 300)));
        if (d.fallback) T.sub(o, 'fb', 'fallback', d.fallback);
        break;
      }
      case 'budget': {
        o = T.row('error', 'budget', ev, live);
        o.head.append(h('span', 'name', 'budget exceeded'), h('span', 'grow', clip(d.exceeded, 260)));
        break;
      }
      case 'stop': {
        o = T.row('stop', 'stop', ev, live);
        o.head.append(h('span', 'killed', 'KILLED'));
        T.sub(o, 'why', '', clip(d.reason, 200) + (d.source ? '  ·  ' + str(d.source) : ''));
        T.finish('interrupted');
        break;
      }
      case 'run_end': {
        o = T.row('end', 'end', ev, live);
        o.head.append(h('span', 'grow', 'run ' + (str(d.state) || 'ended') + (d.error ? ' · ' + clip(d.error, 160) : '')));
        o.meta.append(h('span', 'num', fmtUsd(d.usd)));
        if (d.verdict) o.meta.append(pill(str(d.verdict), VERDICT_COLOR[d.verdict] || ''));
        T.finish('no result');
        break;
      }
      default: {
        o = T.row('obs', clip(ev.type, 12), ev, live);
        o.head.append(h('span', 'grow', short(d, 260)));
      }
    }
    if (live) T.scroll();
  },
  // Nothing more will arrive for calls still open: stop their spinners.
  finish(word) {
    for (const o of this.tools) { o.result = [o.called ? word : 'not run', '']; this.toolMeta(o); }
    for (const o of this.llms) { clear(o.meta); o.meta.append(pill('no reply', '')); }
    this.tools = []; this.llms = [];
  },
  scroll() {
    if (this.stick) this.el.scrollTop = this.el.scrollHeight;
    else { this.pending++; const j = $('jump'); j.hidden = false; j.textContent = '↓ ' + this.pending + ' new · jump to live'; }
  },
  settle() { this.stick = true; this.el.scrollTop = this.el.scrollHeight; }
};
TL.el.addEventListener('scroll', () => {
  const el = TL.el;
  TL.stick = el.scrollHeight - el.scrollTop - el.clientHeight < 48;
  if (TL.stick) { TL.pending = 0; $('jump').hidden = true; }
});
$('jump').addEventListener('click', () => { TL.pending = 0; $('jump').hidden = true; TL.settle(); });

// ------------------------------------------------------------ panels
let paintQueued = false;
function schedulePaint() { if (!paintQueued) { paintQueued = true; requestAnimationFrame(() => { paintQueued = false; paint(); }); } }
function setPill(el, text, color) { el.className = 'pill' + (color ? ' ' + color : ''); el.textContent = text; }
function elapsedMs(st) {
  if (st.start === null) return 0;
  return (st.end !== null ? st.end : Date.now()) - st.start;
}
function meter(label, used, max, fmt) {
  const frac = max > 0 ? used / max : 0;
  const m = h('div', 'meter' + (frac >= 1 ? ' over' : frac >= 0.75 ? ' warn' : ''));
  const top = h('div', 'top'), b = h('b');
  b.append(document.createTextNode(fmt(used)));
  if (max > 0) b.append(h('em', '', ' / ' + fmt(max)));
  top.append(h('span', '', label), b);
  const bar = h('div', 'bar'), fill = h('i');
  fill.style.transform = 'scaleX(' + Math.max(0, Math.min(1, frac)).toFixed(4) + ')';
  bar.append(fill);
  m.append(top, bar);
  return m;
}
function paintTick() {
  const r = focus && runs.get(focus);
  if (!r) return;
  const st = r.st, ms = elapsedMs(st);
  $('elapsed').textContent = fmtDur(ms);
  const wall = $('wallmeter');
  if (wall) {
    const b = st.budget, used = st.end !== null ? Math.max(num(b.wall_s), ms / 1000) : ms / 1000;
    wall.replaceWith(Object.assign(meter('Wall time', used, num(b.max_wall_s), v => fmtDur(v * 1000)), {id: 'wallmeter'}));
  }
}
function paint() {
  paintHeader();
  const r = focus && runs.get(focus);
  const st = r ? r.st : newState();
  // now
  $('runid').textContent = r ? clip(r.id, 30) : '';
  $('runid').title = r ? r.id : '';
  const pi = st.prInfo || {};
  $('prline').textContent = st.repo ? st.repo + (st.pr !== null && st.pr !== undefined ? ' #' + str(st.pr) : '') : (r ? 'run' : 'No run yet');
  $('prtitle').textContent = clip(pi.title, 160);
  $('prmeta').textContent = pi.author ? str(pi.author) + ' · ' + str(pi.head) + ' → ' + str(pi.base) : '';
  const ended = st.end !== null, halted = ended && st.state !== 'completed';
  $('stepname').textContent = !r || !st.events ? 'idle' : st.current ? stepLabel(st.current) : 'starting';
  const names = STEPS.map(s => s[0]);
  for (const s of st.steps) if (!names.includes(s)) names.push(s);
  const curIdx = names.indexOf(st.current);
  $('stepcount').textContent = st.steps.length ? 'step ' + st.steps.length + (st.budget.max_steps ? ' / max ' + fmtInt(st.budget.max_steps) : '') : '';
  const strip = $('strip'); clear(strip);
  names.forEach((n, i) => {
    const seen = st.steps.includes(n);
    let cls = '';
    if (n === st.current && !ended) cls = 'cur';
    else if (n === st.current && halted) cls = 'halt';
    else if (seen) cls = 'done';
    else if (ended || (curIdx >= 0 && i < curIdx)) cls = 'skip';
    const seg = h('div', 'seg ' + cls);
    const lab = (STEPS.find(s => s[0] === n) || [n, clip(n, 7)])[1];
    seg.append(h('i'), h('span', '', lab));
    seg.title = stepLabel(n) + (cls === 'skip' ? ' (not run)' : cls === 'halt' ? ' (stopped here)' : '');
    strip.append(seg);
  });
  setPill($('state'), st.state, STATE_COLOR[st.state] || (st.state === 'idle' ? '' : 'red'));
  const v = $('verdict');
  v.className = VERDICT_COLOR[st.verdict] || '';
  v.textContent = st.verdict ? st.verdict.replace(/-/g, ' ') : (st.state === 'running' ? 'pending — run in progress' : 'pending');
  const labels = $('labels'); clear(labels);
  for (const l of st.labels.slice(0, 12)) labels.append(pill(clip(l, 30), l === 'needs-human' || l === 'security-review' ? 'red' : ''));
  if (st.taint && !st.labels.length) labels.append(pill('tainted', 'red'));

  // budget
  const b = st.budget;
  $('cost').textContent = fmtUsd(st.usd);
  $('costof').textContent = num(b.max_usd) > 0 ? 'spent so far · cap ' + fmtUsd(b.max_usd) : 'spent so far';
  const meters = $('meters'); clear(meters);
  const ms = elapsedMs(st);
  meters.append(
    meter('Cost', st.usd, num(b.max_usd), fmtUsd),
    meter('Tokens', Math.max(st.tokens, num(b.tokens)), num(b.max_tokens), fmtInt),
    meter('Steps', Math.max(num(b.steps), st.steps.length), num(b.max_steps), fmtInt),
    meter('Tool calls', Math.max(st.toolCalls, num(b.tool_calls)), num(b.max_tool_calls), fmtInt),
    Object.assign(meter('Wall time', ended ? Math.max(num(b.wall_s), ms / 1000) : ms / 1000, num(b.max_wall_s), x => fmtDur(x * 1000)), {id: 'wallmeter'}));
  $('elapsed').textContent = fmtDur(ms);

  // taint banner
  const tb = $('taint');
  tb.hidden = !st.taint;
  if (st.taint) {
    const rules = $('taintrules'); clear(rules);
    const seen = new Set();
    for (const f of Array.isArray(st.taint.findings) ? st.taint.findings : []) {
      const key = isObj(f) ? str(f.rule) + (f.source ? ' ← ' + clip(f.source, 40) : '') : str(f);
      if (seen.has(key) || seen.size >= 6) continue;
      seen.add(key); rules.append(pill(key, 'red'));
    }
    $('tainteffect').textContent = clip(st.taint.effect, 200);
  }
  $('tlcount').textContent = r ? st.events + ' events · ' + st.toolCalls + ' tool calls' + (st.denied ? ' · ' + st.denied + ' denied' : '') + (st.cancelled ? ' · ' + st.cancelled + ' cancelled' : '') : '';

  // side: risk
  const risk = $('risk'); clear(risk);
  const items = st.risk && Array.isArray(st.risk.items) ? st.risk.items : [];
  $('risklevel').textContent = '';
  if (st.risk) $('risklevel').append(pill(str(st.risk.level) || 'n/a', st.risk.level === 'high' ? 'red' : st.risk.level === 'medium' ? 'amber' : 'green'));
  if (!st.risk) risk.append(h('div', 'empty', 'No risk assessment yet.'));
  else if (!items.length) risk.append(h('div', 'empty', 'No risk rules matched this diff.'));
  for (const it of items.slice(0, 40)) {
    if (!isObj(it)) continue;
    const el = h('div', 'item'), r1 = h('div', 'r1');
    r1.append(pill(str(it.severity) || '?', it.severity === 'high' ? 'red' : it.severity === 'medium' ? 'amber' : ''), h('span', 'mono', str(it.rule)));
    el.append(r1, h('div', 'r2', clip(it.message, 220)));
    if (it.path) el.append(h('div', 'r3', str(it.path) + (it.line ? ':' + str(it.line) : '')));
    risk.append(el);
  }
  // side: untrusted inputs
  const inputs = $('inputs'); clear(inputs);
  $('inputcount').textContent = st.inputs.length ? String(st.inputs.length) : '';
  if (!st.inputs.length) inputs.append(h('div', 'empty', 'Nothing scanned yet.'));
  for (const inp of st.inputs.slice(-30)) {
    const n = Array.isArray(inp.findings) ? inp.findings.length : 0;
    const el = h('div', 'item'), r1 = h('div', 'r1');
    r1.append(h('span', 'mono', clip(inp.source, 80)), pill(n ? n + ' finding' + (n === 1 ? '' : 's') : 'clean', n ? 'red' : 'green'));
    el.append(r1, h('div', 'r3', fmtInt(inp.chars) + ' chars' + (n ? ' · ' + inp.findings.map(f => isObj(f) ? str(f.rule) : str(f)).join(', ') : '')));
    inputs.append(el);
  }
  // side: approvals (this run's requests first, then the shared queue file)
  const ap = $('approvals'); clear(ap);
  const mine = st.approvals.map(x => ({request: x, here: true}));
  const others = queue.filter(q => isObj(q) && !(r && q.run === r.id)).map(q => ({request: str(q.request), repo: str(q.repo), pr: q.pr}));
  if (!mine.length && !others.length) ap.append(h('div', 'empty', 'No requests waiting on a human.'));
  for (const a of mine.concat(others.slice(-20).reverse()).slice(0, 30)) {
    const el = h('div', 'item');
    el.append(h('div', 'r2', clip(a.request, 300)));
    el.append(h('div', 'r3', a.here ? 'this run · agent did not wait' : clip(a.repo, 40) + (a.pr !== undefined && a.pr !== null ? ' #' + str(a.pr) : '')));
    ap.append(el);
  }
  // side: audit chain
  const ch = $('chain'); clear(ch);
  const add = (k, v, cls) => { ch.append(h('dt', '', k), h('dd', cls || '', v)); };
  if (!st.last) add('last', '–');
  else {
    add('last event', 'seq ' + st.last.seq);
    add('hash', st.last.hash ? st.last.hash.slice(0, 16) + '…' : '(none)');
    add('links', st.chainOk ? '✓ prev-hash chain unbroken' : '✗ broken at seq ' + st.chainBreak, st.chainOk ? 'ok' : 'bad');
    if (st.verify) add('sha-256', st.verify.ok ? '✓ ' + st.verify.events + ' events re-hashed' : '✗ ' + clip((st.verify.errors || [])[0], 60), st.verify.ok ? 'ok' : 'bad');
    else add('sha-256', ended ? 'verifying…' : 'full re-hash at run end');
  }
  // The taint banner changes the timeline's height: stay pinned to the newest row.
  if (TL.stick) TL.el.scrollTop = TL.el.scrollHeight;
}
function paintHeader() {
  const r = focus && runs.get(focus);
  const st = r ? r.st : null;
  if (st && st.events) {
    setPill($('runstate'), st.state, STATE_COLOR[st.state] || 'red');
    $('runname').textContent = (st.repo ? st.repo + (st.pr !== null && st.pr !== undefined ? ' #' + str(st.pr) : '') + '  ·  ' : '') + r.id;
  } else { setPill($('runstate'), 'no run', ''); $('runname').textContent = r ? r.id : 'waiting for a run'; }
  $('llm').textContent = st && st.llm ? st.llm : '–'; $('llm').title = st ? st.llm : '';
  $('trigger').textContent = st && st.trigger ? st.trigger : '–';
  const f = $('follow');
  f.className = !connected ? 'off-line' : pinned ? '' : 'on';
  $('followtxt').textContent = !connected ? 'Reconnecting' : pinned ? 'Pinned · follow latest' : 'Following latest';
  const k = $('kill');
  k.classList.toggle('stopped', killed);
  $('killtxt').textContent = killError ? killError : killed ? 'STOPPED' : 'KILL';
  $('killsub').textContent = killed ? 'resume' : killError ? 'retry' : 'stop all';
  k.title = killed ? 'Kill switch is engaged. Click to remove the STOP file and allow runs again.' : 'Stop every running agent now (writes the STOP file)';
  k.setAttribute('aria-pressed', String(killed));
  $('stopbar').hidden = !killed;
  $('stopreason').textContent = killed ? (killReason || 'STOP file present') + '  ·  running agents are stopped and no run can start until you resume' : '';
}

// ------------------------------------------------------------ run picker
function refreshRuns() {
  fetch('/api/runs').then(x => x.json()).then(list => { if (Array.isArray(list)) { runList = list; if (!$('runmenu').hidden) paintMenu(); } }).catch(() => {});
}
function paintMenu() {
  const m = $('runmenu'); clear(m);
  if (!runList.length) { m.append(h('div', 'rempty', 'No runs recorded yet.')); return; }
  for (const s of runList.slice(0, 40)) {
    if (!isObj(s)) continue;
    const b = h('button', 'ritem' + (s.run === focus ? ' on' : '')); b.type = 'button'; b.setAttribute('role', 'option');
    const pills = h('div', 'pills');
    const live = runs.get(s.run), state = live && live.st.events ? live.st.state : str(s.state);
    pills.append(pill(state, STATE_COLOR[state] || 'red'));
    if (s.verdict) pills.append(pill(str(s.verdict), VERDICT_COLOR[s.verdict] || ''));
    if (s.tainted) pills.append(pill('tainted', 'red'));
    const t = parseTs(s.started);
    b.append(h('div', 'l1', (str(s.repo) || str(s.run)) + (s.pr !== null && s.pr !== undefined ? ' #' + str(s.pr) : '')), pills,
             h('div', 'l2', clip(s.title, 90) || clip(s.llm, 90) || str(s.run)),
             h('div', 'when', (t !== null ? new Date(t).toLocaleTimeString([], {hour: '2-digit', minute: '2-digit', second: '2-digit'}) : '') + ' · ' + fmtUsd(s.usd)));
    b.title = str(s.run);
    b.addEventListener('click', () => { pinned = true; setFocus(str(s.run)); toggleMenu(false); });
    m.append(b);
  }
}
function toggleMenu(open) {
  const m = $('runmenu');
  if (open === undefined) open = m.hidden;
  m.hidden = !open;
  $('runbtn').setAttribute('aria-expanded', String(open));
  if (open) { paintMenu(); refreshRuns(); }
}
$('runbtn').addEventListener('click', e => { e.stopPropagation(); toggleMenu(); });
document.addEventListener('click', e => { if (!$('runmenu').hidden && !$('runmenu').contains(e.target)) toggleMenu(false); });
document.addEventListener('keydown', e => { if (e.key === 'Escape') toggleMenu(false); });
$('follow').addEventListener('click', () => {
  pinned = !pinned;
  if (!pinned) fetch('/api/runs').then(x => x.json()).then(list => { runList = list; if (!pinned && list.length) setFocus(str(list[0].run)); }).catch(() => {});
  schedulePaint();
});

// ------------------------------------------------------------ kill switch
function post(path) {
  return fetch(path, {method: 'POST', headers: {'X-Nightshift': '1'}}).then(x => { if (!x.ok) throw new Error('HTTP ' + x.status); return x.json(); });
}
$('kill').addEventListener('click', () => {
  if (killBusy) return;
  if (killed && Date.now() - killAt < 1200) return;   // a double-click on KILL must not resume
  const want = !killed;
  killBusy = true; killError = '';
  if (want) { killed = true; killReason = 'dashboard kill button'; killAt = Date.now(); }  // show it now, confirm after
  paintHeader();
  post(want ? '/api/kill' : '/api/resume')
    .then(j => { killed = !!j.killed; killReason = str(j.reason); })
    .catch(() => { killed = !want; killError = want ? 'KILL FAILED' : 'RESUME FAILED'; })
    .then(() => { killBusy = false; paintHeader(); });
});
function pollStatus() {
  if (killBusy) return;
  fetch('/api/status').then(x => x.json()).then(j => {
    if (killBusy) return;
    if (!!j.killed !== killed || str(j.reason) !== killReason) {
      if (j.killed && !killed) killAt = Date.now();
      killed = !!j.killed; killReason = str(j.reason); killError = ''; paintHeader();
    }
  }).catch(() => {});
}
function pollQueue() {
  fetch('/api/approvals').then(x => x.json()).then(list => { if (Array.isArray(list)) { queue = list; schedulePaint(); } }).catch(() => {});
}

// ------------------------------------------------------------ stream
function connect() {
  const es = new EventSource('/events');
  es.addEventListener('hello', e => {
    connected = true; replayed = false;
    let d = {}; try { d = JSON.parse(e.data); } catch (_) {}
    if (d.focus && (!pinned || !focus) && !focus) setFocus(str(d.focus));
    else if (d.focus && !pinned && focus !== d.focus) setFocus(str(d.focus));
    paintHeader();
  });
  es.addEventListener('replayed', () => { replayed = true; TL.settle(); refreshRuns(); });
  es.onmessage = e => { let ev; try { ev = JSON.parse(e.data); } catch (_) { return; } ingest(ev, replayed); };
  es.onerror = () => { connected = false; paintHeader(); };
}

TL.reset(null);
paint();
connect();
pollStatus(); pollQueue(); refreshRuns();
setInterval(pollStatus, 1000);
setInterval(pollQueue, 3000);
setInterval(refreshRuns, 5000);
setInterval(paintTick, 250);
})();
</script>
</body>
</html>
"""


if __name__ == "__main__":
    sys.exit(main())
