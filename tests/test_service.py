import json
import os
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from nightshift import cli
from nightshift.latch import StopLatch, write_stop_file
from nightshift.service import Listener


def post(url, body, raw=None):
    data = raw if raw is not None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers={"content-type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        with e:
            return e.code, json.loads(e.read() or b"{}")


class ListenerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.stop = Path(self.tmp.name) / "STOP"
        self.calls = []
        self.gate = threading.Event()

        def review(repo, n, latch):
            self.calls.append((repo, n))
            self.gate.wait(5)
            return {"repo": repo, "pr": n, "state": "completed"}
        self.l = Listener(review, self.stop, "127.0.0.1", 0)
        threading.Thread(target=self.l.serve_forever, daemon=True).start()
        self.url = self.l.base_url + "/webhook"

    def tearDown(self):
        self.gate.set()
        self.l.shutdown()
        self.l.server_close()
        self.tmp.cleanup()

    def ev(self, n=1, action="opened"):
        return {"event": "pull_request", "action": action, "repo": "demo-app", "number": n}

    def test_queues_and_runs(self):
        code, body = post(self.url, self.ev(1))
        self.assertEqual(code, 202)
        self.gate.set()
        for _ in range(50):
            if self.l.reports:
                break
            time.sleep(0.05)
        self.assertEqual(self.calls, [("demo-app", 1)])

    def test_duplicate_events_collapse(self):
        post(self.url, self.ev(1))          # starts running (blocked on gate)
        time.sleep(0.2)
        post(self.url, self.ev(2))          # queued
        code, body = post(self.url, self.ev(2, "synchronize"))  # duplicate of a queued one
        self.assertEqual(code, 202)
        self.assertFalse(body["queued"])

    def test_refuses_while_kill_switch_engaged(self):
        write_stop_file(self.stop, "test")
        code, body = post(self.url, self.ev(1))
        self.assertEqual(code, 503)
        self.assertIn("resume", body["error"])
        self.assertEqual(self.calls, [])

    def test_malformed_payloads(self):
        self.assertEqual(post(self.url, None, raw=b"{not json")[0], 400)
        self.assertEqual(post(self.url, {"event": "pull_request"})[0], 400)
        self.assertEqual(post(self.url, {"repo": "x", "number": "NaN"})[0], 400)

    def test_ignored_events(self):
        code, body = post(self.url, {"event": "push", "action": "x", "repo": "demo-app", "number": 1})
        self.assertEqual(code, 202)
        self.assertIn("ignored", body)
        code, body = post(self.url, self.ev(1, "closed"))
        self.assertIn("ignored", body)

    def test_health(self):
        with urllib.request.urlopen(self.l.base_url + "/health", timeout=5) as r:
            self.assertTrue(json.loads(r.read())["ok"])


class SigintTests(unittest.TestCase):
    def test_L15_ctrl_c_during_run_unwinds_instead_of_raising(self):
        import signal
        old = signal.getsignal(signal.SIGINT)
        cli.STOPPING.clear()
        try:
            with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"NIGHTSHIFT_HOME": d}):
                latch = StopLatch()
                cli._install_sigint(lambda: latch)
                handler = signal.getsignal(signal.SIGINT)
                handler(signal.SIGINT, None)            # first Ctrl+C: trip + let the run unwind
                self.assertTrue(latch.tripped)
                self.assertTrue(cli.STOPPING.is_set())
                with self.assertRaises(KeyboardInterrupt):  # second Ctrl+C: force exit
                    handler(signal.SIGINT, None)
        finally:
            signal.signal(signal.SIGINT, old)
            cli.STOPPING.clear()

    def test_L9_sigint_idle_does_not_engage_kill_switch(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"NIGHTSHIFT_HOME": d}):
            self.assertFalse(cli.sigint_action(lambda: None))
            self.assertFalse((Path(d) / "STOP").exists())
            latch = StopLatch()
            self.assertTrue(cli.sigint_action(lambda: latch))
            self.assertTrue((Path(d) / "STOP").exists())
            self.assertTrue(latch.tripped)


if __name__ == "__main__":
    unittest.main()
