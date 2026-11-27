import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from nightshift import audit, runner
from nightshift.latch import StopLatch, Stopped, write_stop_file, clear_stop_file


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "run.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def _log(self, n=5):
        log = audit.AuditLog(self.path, "r1", redactor=audit.Redactor())
        for i in range(n):
            log.emit("observation", i=i, text=f"event {i}")
        return log

    def test_chain_verifies(self):
        self._log()
        res = audit.verify(self.path)
        self.assertTrue(res.ok, res.errors)
        self.assertEqual(res.events, 5)

    def test_tampered_line_detected(self):
        self._log()
        lines = self.path.read_text(encoding="utf-8").splitlines()
        ev = json.loads(lines[2])
        ev["data"]["text"] = "edited"
        lines[2] = json.dumps(ev)
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        res = audit.verify(self.path)
        self.assertFalse(res.ok)
        self.assertTrue(any("hash mismatch" in e for e in res.errors))

    def test_deleted_line_detected(self):
        self._log()
        lines = self.path.read_text(encoding="utf-8").splitlines()
        del lines[1]
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assertFalse(audit.verify(self.path).ok)

    def test_rehashed_edit_still_breaks_chain(self):
        # An attacker who edits a line AND recomputes its hash still breaks the next link.
        self._log()
        lines = self.path.read_text(encoding="utf-8").splitlines()
        ev = json.loads(lines[1])
        ev["data"]["text"] = "forged"
        ev["hash"] = audit.event_hash(ev)
        lines[1] = json.dumps(ev)
        self.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        res = audit.verify(self.path)
        self.assertFalse(res.ok)
        self.assertTrue(any("chain broken" in e for e in res.errors))

    def test_resume_continues_chain(self):
        self._log(3)
        log2 = audit.AuditLog(self.path, "r1", redactor=audit.Redactor())
        log2.emit("observation", more=True)
        res = audit.verify(self.path)
        self.assertTrue(res.ok, res.errors)
        self.assertEqual(res.events, 4)

    def test_redaction(self):
        red = audit.Redactor(["supersecretvalue123"])
        log = audit.AuditLog(self.path, "r1", redactor=red)
        log.emit("tool_result", out="token supersecretvalue123 and sk-ant-abcdefghijklmnop")
        text = self.path.read_text(encoding="utf-8")
        self.assertNotIn("supersecretvalue123", text)
        self.assertNotIn("sk-ant-abcdefghijklmnop", text)
        self.assertIn("[REDACTED]", text)

    def test_home_directory_scrubbed(self):
        home = str(Path.home())
        log = audit.AuditLog(self.path, "r1", redactor=audit.Redactor())
        log.emit("tool_call", args={"clone_url": home + "\\AppData\\x.git", "p": home.replace("\\", "/") + "/y"})
        text = self.path.read_text(encoding="utf-8")
        self.assertNotIn(Path.home().name, text.replace("~", ""))

    def test_unknown_event_type_rejected(self):
        log = audit.AuditLog(self.path, "r1", redactor=audit.Redactor())
        with self.assertRaises(ValueError):
            log.emit("made_up")

    def test_listener_failure_does_not_break_run(self):
        def bad(ev):
            raise RuntimeError("boom")
        log = audit.AuditLog(self.path, "r1", redactor=audit.Redactor(), listeners=[bad])
        log.emit("observation", x=1)
        self.assertTrue(audit.verify(self.path).ok)


class LatchTests(unittest.TestCase):
    def test_trip_and_check(self):
        latch = StopLatch()
        latch.check()
        latch.trip("test", persist=False)
        with self.assertRaises(Stopped):
            latch.check()

    def test_stop_file_trips_watcher_and_callbacks(self):
        with tempfile.TemporaryDirectory() as d:
            stop = Path(d) / "STOP"
            latch = StopLatch(stop, poll_s=0.02).start_watcher()
            fired = threading.Event()
            latch.on_trip(fired.set)
            write_stop_file(stop, "dashboard kill")
            self.assertTrue(fired.wait(2))
            self.assertIn("dashboard kill", latch.reason)
            # latch persists until resume clears the file
            latch2 = StopLatch(stop)
            self.assertTrue(latch2.tripped)
            self.assertTrue(clear_stop_file(stop))
            self.assertFalse(StopLatch(stop).tripped)
            latch.close()

    def test_on_trip_after_trip_runs_immediately(self):
        latch = StopLatch()
        latch.trip(persist=False)
        hit = []
        latch.on_trip(lambda: hit.append(1))
        self.assertEqual(hit, [1])


class RunnerTests(unittest.TestCase):
    def test_runs_and_captures(self):
        r = runner.run([sys.executable, "-c", "print('hi')"], timeout=30)
        self.assertTrue(r.ok)
        self.assertIn("hi", r.output)

    def test_timeout_kills(self):
        r = runner.run([sys.executable, "-c", "import time; time.sleep(30)"], timeout=1)
        self.assertTrue(r.timed_out)
        self.assertLess(r.duration_s, 15)

    def test_output_cap(self):
        r = runner.run([sys.executable, "-c", "print('x'*100000)"], timeout=30, max_output=1000)
        self.assertTrue(r.truncated)
        self.assertLessEqual(len(r.output), 1000)

    def test_env_scrubbed(self):
        os.environ["NIGHTSHIFT_TEST_SECRET_KEY"] = "abc123secret"
        try:
            r = runner.run([sys.executable, "-c",
                            "import os; print(os.environ.get('NIGHTSHIFT_TEST_SECRET_KEY','absent'))"], timeout=30)
        finally:
            del os.environ["NIGHTSHIFT_TEST_SECRET_KEY"]
        self.assertIn("absent", r.output)

    def test_kill_mid_run_kills_process_tree(self):
        """LESSON-style invariant: the kill switch stops the child AND its children."""
        with tempfile.TemporaryDirectory() as d:
            marker = Path(d) / "grandchild_alive.txt"
            # child spawns a grandchild that would write a marker after 3 s
            inner = f"import time,pathlib; time.sleep(3); pathlib.Path({str(marker)!r}).write_text('x')"
            code = (
                "import subprocess, sys, time\n"
                f"subprocess.Popen([sys.executable, '-c', {inner!r}])\n"
                "time.sleep(30)\n"
            )
            latch = StopLatch()
            threading.Timer(0.8, lambda: latch.trip("test kill", persist=False)).start()
            t0 = time.monotonic()
            r = runner.run([sys.executable, "-c", code], timeout=60, latch=latch)
            self.assertTrue(r.cancelled)
            self.assertLess(time.monotonic() - t0, 10)
            time.sleep(4)
            self.assertFalse(marker.exists(), "grandchild survived the kill")

    def test_already_tripped_never_starts(self):
        latch = StopLatch()
        latch.trip(persist=False)
        r = runner.run([sys.executable, "-c", "print(1)"], latch=latch)
        self.assertTrue(r.cancelled)
        self.assertEqual(r.output, "")

    def test_python_placeholder(self):
        self.assertEqual(runner.python_argv(["{python}", "-V"])[0], sys.executable)


if __name__ == "__main__":
    unittest.main()
