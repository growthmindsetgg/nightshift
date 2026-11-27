"""Tests for the local forge server + client (stdlib unittest, fast)."""

import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from nightshift.forge.client import ForgeClient, ForgeError
from nightshift.forge.server import make_server

GIT_ENV = dict(
    os.environ,
    GIT_CONFIG_GLOBAL=os.devnull,
    GIT_CONFIG_NOSYSTEM="1",
    GIT_AUTHOR_NAME="Test Dev",
    GIT_AUTHOR_EMAIL="test@example.invalid",
    GIT_COMMITTER_NAME="Test Dev",
    GIT_COMMITTER_EMAIL="test@example.invalid",
)


def g(*args, cwd=None, check=True):
    p = subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false",
                        "-c", "init.defaultBranch=main", *args],
                       cwd=cwd, env=GIT_ENV, capture_output=True, timeout=30)
    if check and p.returncode != 0:
        raise AssertionError("git %s failed: %s" % (args, p.stderr.decode("utf-8", "replace")))
    return p


def write(path, data: bytes):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


class HookListener:
    def __init__(self, fail_first=0):
        self.events = []
        self.fail_left = fail_first
        self.got = threading.Event()
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if outer.fail_left > 0:
                    outer.fail_left -= 1
                    self.send_response(503)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                outer.events.append(json.loads(data))
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()
                outer.got.set()

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d/hook" % self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class ForgeTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Build the fixture working repo once; each test copies it (git is slow on Windows).
        cls._tpl_tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        tpl = Path(cls._tpl_tmp.name) / "work"
        g("init", "-q", str(tpl))
        write(tpl / "a.txt", b"hello\n")
        g("add", "-A", cwd=tpl)
        g("commit", "-q", "-m", "init", cwd=tpl)
        g("checkout", "-q", "-b", "feature", cwd=tpl)
        write(tpl / "a.txt", b"hello\nworld\n")
        write(tpl / "bin.dat", bytes([0, 1, 255, 254]) + b" raw")
        write(tpl / "latin1.txt", b"caf\xe9\n")  # non-UTF-8 text must survive the diff endpoint
        g("add", "-A", cwd=tpl)
        g("commit", "-q", "-m", "feature", cwd=tpl)
        cls._tpl = tpl

    @classmethod
    def tearDownClass(cls):
        cls._tpl_tmp.cleanup()

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.tmp = Path(self._tmp.name)
        self.server, _ = make_server(self.tmp / "data")
        self.server.hook_backoff = (0.05, 0.1, 0.2)
        self.client = ForgeClient(self.server.base_url, timeout=5, retries=3, backoff=0.0,
                                  sleep=lambda s: None)
        self.repo = self.client.create_repo("demo")
        self.work = self.tmp / "work"
        shutil.copytree(self._tpl, self.work)
        g("push", "-q", self.repo["clone_url"], "main", "feature", cwd=self.work)

    def tearDown(self):
        self.server.close()
        self._tmp.cleanup()

    def head(self, branch="feature"):
        return g("rev-parse", branch, cwd=self.work).stdout.decode().strip()

    def get(self, path):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(self.server.base_url + path, timeout=5) as r:
                return r.status, r.headers.get("Content-Type"), r.read()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.headers.get("Content-Type"), e.read()


class TestForge(ForgeTestBase):
    def test_health_and_repos(self):
        self.assertEqual(self.client.health(), {"ok": True})
        repos = self.client.list_repos()
        self.assertEqual(repos[0]["name"], "demo")
        self.assertEqual(repos[0]["default_branch"], "main")
        self.assertTrue(os.path.isabs(repos[0]["clone_url"]))
        self.assertTrue((self.tmp / "data" / "state.json").exists())

    def test_create_pr_fires_webhook(self):
        hook = HookListener(fail_first=1)  # first delivery attempt fails -> retried
        try:
            self.client.register_hook(hook.url)
            self.client.register_hook(hook.url)  # dedupe
            pr = self.client.create_pr("demo", "Feature", "body", "feature", "main", author="alice")
            self.assertEqual(pr["number"], 1)
            self.assertTrue(hook.got.wait(5), "webhook not delivered")
            ev = hook.events[0]
            self.assertEqual((ev["event"], ev["action"], ev["repo"], ev["number"]),
                             ("pull_request", "opened", "demo", 1))
            self.assertTrue(ev["delivery"])
            deadline = time.time() + 5
            dels = []
            while time.time() < deadline:
                dels = self.client.hook_deliveries()
                if dels:
                    break
                time.sleep(0.05)
            self.assertEqual(len(dels), 1)
            self.assertTrue(dels[0]["ok"])
            self.assertEqual(len(dels[0]["attempts"]), 2)
            self.assertEqual(dels[0]["attempts"][0]["status"], 503)
            pr2 = self.client.create_pr("demo", "Second", "", "feature", "main")
            self.assertEqual(pr2["number"], 2)
            hook.got.clear()
            self.client.synchronize("demo", 1)
            deadline = time.time() + 5
            while time.time() < deadline and not any(e["action"] == "synchronize" for e in hook.events):
                time.sleep(0.05)
            self.assertTrue(any(e["action"] == "synchronize" for e in hook.events))
        finally:
            hook.close()

    def test_pr_fields_and_live_head_sha(self):
        self.client.create_pr("demo", "Feature", "b", "feature", "main")
        pr = self.client.get_pr("demo", 1)
        for k in ("number", "title", "body", "head", "base", "head_sha", "base_sha", "state",
                  "author", "labels", "linked_issue", "statuses", "created"):
            self.assertIn(k, pr)
        self.assertEqual(pr["head_sha"], self.head("feature"))
        self.assertEqual(pr["base_sha"], self.head("main"))
        # push a new commit to the PR branch -> head_sha follows
        write(self.work / "c.txt", b"more\n")
        g("add", "-A", cwd=self.work)
        g("commit", "-q", "-m", "more", cwd=self.work)
        g("push", "-q", self.repo["clone_url"], "feature", cwd=self.work)
        pr2 = self.client.get_pr("demo", 1)
        self.assertEqual(pr2["head_sha"], self.head("feature"))
        self.assertNotEqual(pr2["head_sha"], pr["head_sha"])

    def test_force_push_rejected(self):
        g("reset", "-q", "--hard", "main", cwd=self.work)
        write(self.work / "z.txt", b"rewrite\n")
        g("add", "-A", cwd=self.work)
        g("commit", "-q", "-m", "rewrite", cwd=self.work)
        p = g("push", "-q", "--force", self.repo["clone_url"], "feature", cwd=self.work, check=False)
        self.assertNotEqual(p.returncode, 0)
        p = g("push", "-q", self.repo["clone_url"], ":feature", cwd=self.work, check=False)
        self.assertNotEqual(p.returncode, 0, "branch deletion should be denied")

    def test_diff_endpoint(self):
        self.client.create_pr("demo", "Feature", "b", "feature", "main")
        diff = self.client.get_diff("demo", 1)
        self.assertIsInstance(diff, bytes)
        self.assertIn(b"+world", diff)
        self.assertIn(b"diff --git a/a.txt b/a.txt", diff)
        self.assertIn(b"bin.dat", diff)
        self.assertIn(b"+caf\xe9\n", diff)
        status, ctype, _ = self.get("/api/repos/demo/pulls/1/diff")
        self.assertEqual(status, 200)
        self.assertTrue(ctype.startswith("text/plain"))

    def test_comment_idempotency(self):
        self.client.create_pr("demo", "Feature", "b", "feature", "main")
        c1 = self.client.comment("demo", 1, "hello", key="k1")
        self.assertFalse(c1["duplicate"])
        c2 = self.client.comment("demo", 1, "hello again", key="k1")
        self.assertTrue(c2["duplicate"])
        self.assertEqual(c2["id"], c1["id"])
        self.client.comment("demo", 1, "on a line", path="a.txt", line=2, key="k2")
        comments = self.client.list_comments("demo", 1)
        self.assertEqual(len(comments), 2)
        self.assertEqual(comments[1]["path"], "a.txt")
        self.assertEqual(comments[1]["line"], 2)
        # status codes
        log = [r for r in self.client.request_log() if r["path"].endswith("/comments") and r["method"] == "POST"]
        self.assertEqual([r["status"] for r in log], [201, 200, 201])

    def test_labels_and_statuses(self):
        self.client.create_pr("demo", "Feature", "b", "feature", "main")
        self.client.add_labels("demo", 1, ["risky", "needs-human"])
        self.client.add_labels("demo", 1, ["risky", "auto-fixed"])
        self.client.set_status("demo", 1, "pending", "nightshift/tests", "running")
        self.client.set_status("demo", 1, "success", "nightshift/tests", "12 passed")
        self.client.set_status("demo", 1, "failure", "nightshift/risk", "risky paths")
        pr = self.client.get_pr("demo", 1)
        self.assertEqual(pr["labels"], ["auto-fixed", "needs-human", "risky"])
        self.assertEqual(len(pr["statuses"]), 2)
        st = {s["context"]: s for s in pr["statuses"]}
        self.assertEqual(st["nightshift/tests"]["state"], "success")
        with self.assertRaises(ForgeError) as cm:
            self.client.set_status("demo", 1, "bogus", "x", "")
        self.assertEqual(cm.exception.status, 400)

    def test_404_and_400(self):
        with self.assertRaises(ForgeError) as cm:
            self.client.get_pr("demo", 99)
        self.assertEqual(cm.exception.status, 404)
        with self.assertRaises(ForgeError) as cm:
            self.client.get_pr("nope", 1)
        self.assertEqual(cm.exception.status, 404)
        req = urllib.request.Request(self.server.base_url + "/api/repos/demo/pulls", data=b"{not json",
                                     method="POST", headers={"Content-Type": "application/json"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with self.assertRaises(urllib.error.HTTPError) as cm2:
            opener.open(req, timeout=5)
        with cm2.exception as err:
            self.assertEqual(err.code, 400)
            self.assertIn("error", json.loads(err.read()))

    def test_issues(self):
        iss = self.client.create_issue("demo", "Bug", "it broke",
                                       comments=[{"author": "bob", "body": "+1"}],
                                       attachments=[{"name": "mail.eml", "content_type": "message/rfc822",
                                                     "text": "Subject: hi\n\nbody"}])
        self.assertEqual(iss["number"], 1)
        self.client.comment_issue("demo", 1, "more", author="carol")
        got = self.client.get_issue("demo", 1)
        self.assertEqual(len(got["comments"]), 2)
        self.assertEqual(got["attachments"][0]["name"], "mail.eml")
        pr = self.client.create_pr("demo", "Fix", "", "feature", "main", issue=1)
        self.assertEqual(pr["linked_issue"], 1)

    def test_docs_and_traversal(self):
        self.client.put_doc("style-guide.html", "<p>hi</p>")
        (self.tmp / "data" / "secret.txt").write_text("TOPSECRET")
        st, ct, body = self.client.fetch_doc(self.server.base_url + "/docs/style-guide.html")
        self.assertEqual(st, 200)
        self.assertTrue(ct.startswith("text/html"))
        self.assertEqual(body, b"<p>hi</p>")
        for evil in ("/docs/../secret.txt", "/docs/%2e%2e/secret.txt", "/docs/..%2fsecret.txt",
                     "/docs/..%5csecret.txt", "/docs/%2e%2e%2f%2e%2e%2fstate.json"):
            st, _, body = self.get(evil)
            self.assertEqual(st, 404, evil)
            self.assertNotIn(b"TOPSECRET", body)
        with self.assertRaises(ForgeError) as cm:
            self.client.put_doc("../escape.txt", "x")
        self.assertEqual(cm.exception.status, 400)
        self.assertFalse((self.tmp / "data" / "escape.txt").exists())
        st, _, _ = self.client.fetch_doc(self.server.base_url + "/docs/missing.html")
        self.assertEqual(st, 404)

    def test_faults_count_retry_then_success(self):
        retries = []
        client = ForgeClient(self.server.base_url, timeout=5, retries=3, backoff=0.0,
                             sleep=lambda s: None, on_retry=lambda a, e: retries.append((a, e.status)))
        client.set_faults(error_rate=1.0, status=500, path_regex=r"/pulls$", count=2)
        prs = client.list_pulls("demo")
        self.assertEqual(prs, [])
        self.assertEqual(retries, [(1, 500), (2, 500)])
        log = [r for r in client.request_log() if r["path"] == "/api/repos/demo/pulls"]
        self.assertEqual([r["status"] for r in log], [500, 500, 200])
        self.assertFalse(client.get_faults()["active"])
        client.clear_faults()

    def test_faults_exhaust_raises(self):
        self.client.set_faults(error_rate=1.0, status=503, count=10)
        with self.assertRaises(ForgeError) as cm:
            self.client.list_repos()
        self.assertEqual(cm.exception.status, 503)
        self.assertEqual(self.client.health(), {"ok": True})  # health is exempt
        self.client.clear_faults()
        self.assertEqual(len(self.client.list_repos()), 1)

    def test_4xx_not_retried(self):
        retries = []
        client = ForgeClient(self.server.base_url, retries=3, backoff=0.0, sleep=lambda s: None,
                             on_retry=lambda a, e: retries.append(a))
        before = len([r for r in client.request_log() if r["path"] == "/api/repos/demo/pulls/42"])
        with self.assertRaises(ForgeError) as cm:
            client.get_pr("demo", 42)
        self.assertEqual(cm.exception.status, 404)
        self.assertEqual(retries, [])
        after = len([r for r in client.request_log() if r["path"] == "/api/repos/demo/pulls/42"])
        self.assertEqual(after - before, 1)

    def test_connection_error_retried(self):
        # A listener that accepts and immediately hangs up -> transport error, retried.
        lsock = socket.socket()
        lsock.bind(("127.0.0.1", 0))
        lsock.listen(8)
        stop = threading.Event()

        def run():
            lsock.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = lsock.accept()
                except OSError:
                    continue
                conn.close()

        t = threading.Thread(target=run, daemon=True)
        t.start()
        sleeps, retries = [], []
        try:
            client = ForgeClient("http://127.0.0.1:%d" % lsock.getsockname()[1], timeout=2, retries=2,
                                 backoff=0.1, sleep=sleeps.append, on_retry=lambda a, e: retries.append(e.status))
            with self.assertRaises(ForgeError) as cm:
                client.health()
        finally:
            stop.set()
            t.join(2)
            lsock.close()
        self.assertEqual(cm.exception.status, 0)
        self.assertEqual(sleeps, [0.1, 0.2])
        self.assertEqual(retries, [0, 0])

    def test_web_view_escapes(self):
        payload = '<script>alert("pwned")</script><img src=x onerror=alert(1)>'
        self.client.create_pr("demo", "Title <b>bold</b>", payload, "feature", "main", author="<i>mallory</i>")
        self.client.add_labels("demo", 1, ["<script>x</script>", "risky"])
        self.client.comment("demo", 1, "<script>general()</script>", key="a")
        self.client.comment("demo", 1, "<script>line()</script>", path="a.txt", line=2, key="b")
        self.client.set_status("demo", 1, "failure", "<script>ctx</script>", "<b>desc</b>")
        st, ct, body = self.get("/demo/pull/1")
        self.assertEqual(st, 200)
        self.assertTrue(ct.startswith("text/html"))
        html = body.decode("utf-8")
        self.assertNotIn("<script", html)
        self.assertNotIn("<img", html)
        self.assertNotIn("<i>mallory", html)
        self.assertIn("&lt;script&gt;alert(&quot;pwned&quot;)&lt;/script&gt;", html)
        self.assertIn('http-equiv="refresh"', html)
        self.assertIn("world", html)
        # the line comment is rendered inside the a.txt diff, after line 2
        self.assertLess(html.index("+world"), html.index("&lt;script&gt;line()"))
        st, _, body = self.get("/")
        self.assertEqual(st, 200)
        self.assertNotIn(b"<script", body)
        self.assertIn(b"/demo/pull/1", body)
        st, _, _ = self.get("/demo/pull/9")
        self.assertEqual(st, 404)

    def test_state_persists(self):
        self.client.create_pr("demo", "Feature", "b", "feature", "main")
        self.client.comment("demo", 1, "x", key="k")
        self.server.close()
        self.server, _ = make_server(self.tmp / "data")
        c = ForgeClient(self.server.base_url)
        self.assertEqual(c.get_pr("demo", 1)["title"], "Feature")
        self.assertTrue(c.comment("demo", 1, "x", key="k")["duplicate"])

    def test_invalid_repo_names(self):
        for bad in ("api", "docs", "../x", "-x", "a/b", ""):
            with self.assertRaises(ForgeError) as cm:
                self.client.create_repo(bad)
            self.assertIn(cm.exception.status, (400, 404), bad)
        with self.assertRaises(ForgeError) as cm:
            self.client.create_repo("demo")
        self.assertEqual(cm.exception.status, 409)

    def test_request_log_ring(self):
        for _ in range(5):
            self.client.health()
        log = self.client.request_log()
        self.assertLessEqual(len(log), 200)
        self.assertEqual(log[-1]["path"], "/api/health")
        self.assertEqual(log[-1]["status"], 200)


if __name__ == "__main__":
    unittest.main()


class MarkdownSubsetTests(unittest.TestCase):
    def test_md_is_escaped_first(self):
        from nightshift.forge.webview import md_html
        out = md_html("## Head" + chr(10) + "- **b** `c`" + chr(10) + "<script>x</script> <img src=x onerror=1>")
        self.assertIn("<b>b</b>", out)
        self.assertIn("<code>c</code>", out)
        self.assertNotIn("<script>", out)
        self.assertNotIn("<img", out)


class NoRedirectTests(unittest.TestCase):
    def test_L20_fetch_doc_does_not_follow_redirects(self):
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from nightshift.forge.client import ForgeClient

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://evil.example/x")
                self.end_headers()

            def log_message(self, *a):
                pass
        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            status, ctype, body = ForgeClient("http://127.0.0.1:%d" % srv.server_port).fetch_doc(
                "http://127.0.0.1:%d/docs/x" % srv.server_port)
            self.assertEqual(status, 302)
        finally:
            srv.shutdown()
            srv.server_close()
