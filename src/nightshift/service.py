"""Webhook listener: the forge POSTs pull-request events here and Nightshift
reviews each PR unattended, one at a time.

Every run gets its own stop latch watching the STOP file, so the dashboard
Kill button, `nightshift kill`, a hand-made STOP file or Ctrl+C all stop the
current run; while the STOP file exists new events are refused (HTTP 503)
until `nightshift resume`.
"""
from __future__ import annotations

import json
import queue
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable

from .latch import StopLatch


class Listener(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, review: Callable[[str, int, StopLatch], object], stop_file: Path,
                 host: str = "127.0.0.1", port: int = 8766, on_report: Callable | None = None):
        super().__init__((host, port), _Handler)
        self.review_fn = review
        self.stop_file = Path(stop_file)
        self.q: "queue.Queue[tuple[str, int]]" = queue.Queue()
        self.queued: set[tuple[str, int]] = set()
        self.lock = threading.Lock()
        self.current: StopLatch | None = None
        self.busy = threading.Event()
        self.reports: list = []
        self.on_report = on_report
        self.base_url = f"http://{host}:{self.server_address[1]}"
        self._worker = threading.Thread(target=self._work, daemon=True, name="nightshift-worker")
        self._worker.start()

    def enqueue(self, repo: str, number: int) -> bool:
        with self.lock:
            if (repo, number) in self.queued:
                return False
            self.queued.add((repo, number))
        self.q.put((repo, number))
        return True

    def _work(self):
        while True:
            repo, number = self.q.get()
            with self.lock:
                self.queued.discard((repo, number))
            latch = StopLatch(self.stop_file).start_watcher()
            if latch.tripped:
                latch.close()
                continue
            self.current = latch
            self.busy.set()
            try:
                rep = self.review_fn(repo, number, latch)
                self.reports.append(rep)
                if self.on_report:
                    self.on_report(rep)
            except Exception as e:  # the listener itself must survive anything
                self.reports.append({"repo": repo, "pr": number, "state": "failed", "error": repr(e)})
            finally:
                latch.close()
                self.current = None
                self.busy.clear()
                self.q.task_done()

    def idle(self) -> bool:
        return self.q.unfinished_tasks == 0


class _Handler(BaseHTTPRequestHandler):
    server: Listener

    def log_message(self, *a):
        pass

    def _json(self, status: int, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/health":
            self._json(200, {"ok": True, "busy": self.server.busy.is_set(), "queued": self.server.q.qsize(),
                             "killed": self.server.stop_file.exists()})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/webhook":
            return self._json(404, {"error": "not found"})
        try:
            n = int(self.headers.get("content-length") or 0)
            if n > 1_000_000:
                return self._json(413, {"error": "payload too large"})
            ev = json.loads(self.rfile.read(n) or b"{}")
            repo, number, action = str(ev["repo"]), int(ev["number"]), str(ev.get("action", ""))
        except (ValueError, KeyError, TypeError):
            return self._json(400, {"error": "malformed webhook payload"})
        if self.server.stop_file.exists():
            return self._json(503, {"error": "kill switch engaged; run `nightshift resume` to accept work again"})
        if ev.get("event", "pull_request") != "pull_request" or action not in ("opened", "synchronize", "reopened"):
            return self._json(202, {"ignored": f"event {ev.get('event')}/{action}"})
        queued = self.server.enqueue(repo, number)
        self._json(202, {"queued": queued, "repo": repo, "pr": number})
