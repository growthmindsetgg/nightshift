import http.client
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

from nightshift import dashboard
from nightshift.audit import AuditLog, Redactor

RUN = "20261128T010203Z-demo-app-pr2-ab12cd3"
XSS = "<script>alert('pwned')</script>"


class DashboardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.traces = root / "traces"
        self.state = root / "state"
        self.traces.mkdir()
        self.log = AuditLog(self.traces / f"{RUN}.jsonl", RUN, redactor=Redactor())
        self.log.emit("run_start", repo="demo/app", pr=2, llm="replay (recorded responses, $0)",
                      budget={"max_usd": 1.0}, trigger="webhook", policy={})
        self.log.emit("observation", what="pr", title=f"Fix parser {XSS}", author="mallory",
                      head="fix", base="main", head_sha="abc123", linked_issue=None)
        self.log.emit("step", name="plan", budget={"steps": 1, "max_steps": 12, "usd": 0.0, "max_usd": 1.0})
        self.log.emit("llm_result", purpose="plan", text="ok", tokens_in=10, tokens_out=5,
                      usd=0.01, replayed=True, key="k", total_usd=0.0125)
        self.server = dashboard.make_dashboard(self.traces, self.state, port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.tmp.cleanup()

    # ---- helpers --------------------------------------------------------
    def req(self, method, path, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, headers=headers or {})
            r = conn.getresponse()
            return r.status, dict(r.getheaders()), r.read()
        finally:
            conn.close()

    def get_json(self, path):
        status, _, body = self.req("GET", path)
        self.assertEqual(status, 200, body)
        return json.loads(body)

    # ---- page -----------------------------------------------------------
    def test_base_url_and_index_has_kill_button(self):
        self.assertEqual(self.server.base_url, f"http://127.0.0.1:{self.port}")
        status, headers, body = self.req("GET", "/")
        html = body.decode("utf-8")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers["Content-Type"])
        self.assertIn('id="kill"', html)
        self.assertIn("KILL", html)
        self.assertIn("Content-Security-Policy", headers)

    def test_port_in_use_raises_oserror(self):
        import socket
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen(1)
            with self.assertRaises(OSError):
                dashboard.make_dashboard(self.traces, self.state, port=busy.getsockname()[1])

    def test_page_is_static_and_never_reflects_trace_data(self):
        _, _, body = self.req("GET", "/")
        html = body.decode("utf-8")
        self.assertNotIn(XSS, html)
        self.assertNotIn("alert('pwned')", html)
        self.assertNotIn("mallory", html)
        self.assertEqual(html, dashboard.PAGE)
        # The page builds DOM with textContent only.
        self.assertNotIn("innerHTML", html.split("<script>", 1)[1].replace("Never innerHTML", ""))
        self.assertNotIn("document.write", html)
        # The payload does flow through the JSON API, served as JSON, not HTML.
        status, headers, body = self.req("GET", f"/api/run/{RUN}")
        self.assertIn("application/json", headers["Content-Type"])
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertIn(XSS, json.loads(body)[1]["data"]["title"])

    # ---- api ------------------------------------------------------------
    def test_runs_summary(self):
        runs = self.get_json("/api/runs")
        self.assertEqual(len(runs), 1)
        r = runs[0]
        self.assertEqual(r["run"], RUN)
        self.assertEqual(r["repo"], "demo/app")
        self.assertEqual(r["pr"], 2)
        self.assertTrue(r["title"].startswith("Fix parser"))
        self.assertEqual(r["llm"], "replay (recorded responses, $0)")
        self.assertEqual(r["state"], "running")
        self.assertEqual(r["verdict"], "")
        self.assertAlmostEqual(r["usd"], 0.0125)
        self.assertEqual(r["events"], 4)
        self.assertTrue(r["started"].endswith("Z"))

        self.log.emit("run_end", state="completed", verdict="needs-changes", labels=["needs-changes"],
                      tainted=False, usd=0.02, error="", budget={})
        r = self.get_json("/api/runs")[0]
        self.assertEqual((r["state"], r["verdict"], r["events"]), ("completed", "needs-changes", 5))
        self.assertAlmostEqual(r["usd"], 0.02)

    def test_runs_newest_first_and_run_events(self):
        newer = "20261128T020000Z-demo-app-pr3-ffffff0"
        log2 = AuditLog(self.traces / f"{newer}.jsonl", newer, redactor=Redactor(),
                        clock=lambda: time.time() + 3600)
        log2.emit("run_start", repo="demo/app", pr=3, llm="none (rules-only review)", budget={}, trigger="cli", policy={})
        self.assertEqual([r["run"] for r in self.get_json("/api/runs")], [newer, RUN])
        events = self.get_json(f"/api/run/{RUN}")
        self.assertEqual([e["seq"] for e in events], [0, 1, 2, 3])
        self.assertEqual(events[0]["type"], "run_start")
        self.assertEqual(self.req("GET", "/api/run/nope")[0], 404)
        self.assertEqual(self.req("GET", "/api/run/..%2F..%2Fsecret")[0], 404)
        self.assertEqual(self.req("GET", "/nope")[0], 404)

    def test_verify_endpoint(self):
        self.assertEqual(self.get_json(f"/api/verify/{RUN}"), {"ok": True, "events": 4, "errors": []})

    def test_malformed_lines_are_skipped(self):
        with open(self.traces / f"{RUN}.jsonl", "ab") as f:
            f.write(b"{not json at all\n")
            f.write(b"\xff\xfe\x00garbage\n")
            f.write(b"[1, 2, 3]\n")
            f.write(b'"just a string"\n')
            f.write(b'{"no_type": true}\n')
        (self.traces / "broken.jsonl").write_bytes(b"\x00\x01\x02 nothing useful\n{{{{\n")
        (self.traces / "empty.jsonl").write_bytes(b"")
        self.log.emit("decision", what="plan", choice="review", reason="because", by="model")
        events = self.get_json(f"/api/run/{RUN}")
        self.assertEqual([e["type"] for e in events],
                         ["run_start", "observation", "step", "llm_result", "decision"])
        runs = {r["run"]: r for r in self.get_json("/api/runs")}
        self.assertEqual(runs[RUN]["events"], 5)
        self.assertEqual(runs["broken"]["events"], 0)
        self.assertEqual(self.get_json("/api/run/broken"), [])
        self.assertEqual(self.req("GET", "/")[0], 200)

    def test_approvals(self):
        self.assertEqual(self.get_json("/api/approvals"), [])
        self.state.mkdir(parents=True, exist_ok=True)
        (self.state / "approvals.jsonl").write_text(
            json.dumps({"run": RUN, "repo": "demo/app", "pr": 2, "request": "rotate key", "blocking": False})
            + "\nnot json\n", encoding="utf-8")
        got = self.get_json("/api/approvals")
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["request"], "rotate key")

    # ---- kill switch ----------------------------------------------------
    def test_kill_requires_header_and_post(self):
        stop = self.state / "STOP"
        status, _, _ = self.req("POST", "/api/kill")
        self.assertEqual(status, 403)
        self.assertFalse(stop.exists())
        status, _, _ = self.req("POST", "/api/kill", {"X-Nightshift": "0"})
        self.assertEqual(status, 403)
        self.assertEqual(self.req("POST", "/api/resume")[0], 403)
        for method in ("GET", "PUT", "DELETE"):
            status, headers, _ = self.req(method, "/api/kill", {"X-Nightshift": "1"})
            self.assertEqual(status, 405, method)
        self.assertEqual(self.req("GET", "/api/resume", {"X-Nightshift": "1"})[0], 405)
        self.assertFalse(stop.exists())
        self.assertEqual(self.get_json("/api/status"), {"killed": False, "reason": ""})

    def test_kill_then_resume(self):
        stop = self.state / "STOP"
        status, _, body = self.req("POST", "/api/kill", {"X-Nightshift": "1"})
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(body)["killed"])
        self.assertTrue(stop.exists())
        self.assertIn("dashboard kill button", stop.read_text(encoding="utf-8"))
        st = self.get_json("/api/status")
        self.assertTrue(st["killed"])
        self.assertIn("dashboard kill button", st["reason"])

        status, _, body = self.req("POST", "/api/resume", {"X-Nightshift": "1"})
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(body)["killed"])
        self.assertFalse(stop.exists())
        self.assertEqual(self.get_json("/api/status"), {"killed": False, "reason": ""})
        # resume when nothing is stopped is harmless
        self.assertEqual(self.req("POST", "/api/resume", {"X-Nightshift": "1"})[0], 200)

    # ---- server-sent events --------------------------------------------
    def _stream(self, path="/events"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", path)
        resp = conn.getresponse()
        self.assertEqual(resp.status, 200)
        self.assertIn("text/event-stream", resp.getheader("Content-Type"))
        self.addCleanup(conn.close)
        return resp

    def _read_until(self, resp, pred, limit=400):
        """Read SSE lines until pred(line) is true; returns every line read."""
        lines = []
        for _ in range(limit):
            line = resp.fp.readline().decode("utf-8").rstrip("\n")
            lines.append(line)
            if pred(line):
                return lines
        self.fail(f"stream never matched; got {lines[-10:]}")

    @staticmethod
    def _events(lines):
        return [json.loads(l[6:]) for l in lines if l.startswith("data: {\"")]

    def test_sse_replays_then_delivers_appended_event(self):
        resp = self._stream()
        lines = self._read_until(resp, lambda l: l == "event: replayed")
        self.assertIn("event: hello", lines)
        self.assertIn(f"id: {RUN}:0", lines)
        replay = [e for e in self._events(lines) if "seq" in e]
        self.assertEqual([e["seq"] for e in replay], [0, 1, 2, 3])

        # Half a line must not be delivered until its newline arrives.
        path = self.traces / f"{RUN}.jsonl"
        self.log.emit("tool_call", tool="get_diff", cls="read", args={"pr": 2, "note": XSS})
        whole = path.read_bytes()
        last = whole.rstrip(b"\n").rsplit(b"\n", 1)[1]
        lines = self._read_until(resp, lambda l: l.startswith("data: ") and '"tool_call"' in l)
        ev = self._events(lines)[-1]
        self.assertEqual((ev["seq"], ev["type"], ev["data"]["tool"]), (4, "tool_call", "get_diff"))
        self.assertEqual(ev["data"]["args"]["note"], XSS)
        self.assertEqual(json.loads(last)["hash"], ev["hash"])
        self.assertIn(f"id: {RUN}:4", lines)

    def test_sse_picks_up_new_run_file_and_partial_lines(self):
        resp = self._stream()
        self._read_until(resp, lambda l: l == "event: replayed")
        newer = "20261128T030000Z-demo-app-pr9-0000001"
        path = self.traces / f"{newer}.jsonl"
        line = json.dumps({"seq": 0, "ts": "2026-11-28T03:00:00.000Z", "run": newer, "type": "run_start",
                           "data": {"repo": "demo/app", "pr": 9}, "prev": "0" * 64, "hash": "ab" * 32})
        with open(path, "ab") as f:
            f.write(b"garbage that is not json\n")
            f.write(line[:40].encode())
            f.flush()
            time.sleep(0.4)  # several polls see only the partial line
            f.write(line[40:].encode() + b"\n")
        lines = self._read_until(resp, lambda l: l.startswith("data: ") and newer in l)
        ev = self._events(lines)[-1]
        self.assertEqual((ev["run"], ev["type"], ev["data"]["pr"]), (newer, "run_start", 9))
        self.assertEqual(len(self._events(lines)), 1)  # the garbage and the half line produced nothing

    def test_sse_run_parameter_selects_replayed_run(self):
        newer = "20261128T020000Z-demo-app-pr3-ffffff0"
        log2 = AuditLog(self.traces / f"{newer}.jsonl", newer, redactor=Redactor(),
                        clock=lambda: time.time() + 3600)
        log2.emit("run_start", repo="demo/app", pr=3, llm="none", budget={}, trigger="cli", policy={})
        lines = self._read_until(self._stream(), lambda l: l == "event: replayed")
        self.assertEqual({e["run"] for e in self._events(lines) if "seq" in e}, {newer})
        lines = self._read_until(self._stream(f"/events?run={RUN}"), lambda l: l == "event: replayed")
        self.assertEqual({e["run"] for e in self._events(lines) if "seq" in e}, {RUN})


if __name__ == "__main__":
    unittest.main()
