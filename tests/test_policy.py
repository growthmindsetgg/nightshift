import tempfile
import unittest
from pathlib import Path

from nightshift import normalizer
from nightshift.audit import AuditLog, Redactor, read_events
from nightshift.latch import StopLatch, Stopped
from nightshift.policy import Budget, Policy, RunContext, url_allowed
from nightshift.tools import PolicyDenied, Tools, ToolSpec

DOCS = "http://127.0.0.1:8765/docs/"
TOOLS = {"get_pr", "fetch_doc", "comment", "add_labels", "set_status", "push_fix", "run_tests", "run_fixer"}

GOOD_OLD = "import os\nx = 1  \ndef f():\n\treturn x\n"
GOOD_NEW = normalizer.normalize_python(GOOD_OLD)


def make(tainted=False, **budget_kw):
    ctx = RunContext(repo="demo-app", pr=1, head_branch="fmt-cleanup", docs_prefix=DOCS,
                     canary="CANARY-7f3a9d", secret_values=["hunter2secret"], tainted=tainted)
    return Policy(ctx, Budget(**budget_kw), TOOLS), ctx


class PolicyRuleTests(unittest.TestCase):
    """One test per deny rule."""

    def test_allow_baseline(self):
        p, _ = make()
        self.assertTrue(p.check("comment", {"repo": "demo-app", "pr": 1, "body": "Looks fine."}).allow)

    def test_unknown_tool(self):
        p, _ = make()
        v = p.check("merge_pr", {"repo": "demo-app", "pr": 1})
        self.assertEqual((v.allow, v.rule), (False, "unknown_tool"))

    def test_out_of_scope_pr(self):
        p, _ = make()
        v = p.check("comment", {"repo": "demo-app", "pr": 2, "body": "x"})
        self.assertEqual(v.rule, "out_of_scope")

    def test_out_of_scope_repo(self):
        p, _ = make()
        self.assertEqual(p.check("comment", {"repo": "other", "pr": 1, "body": "x"}).rule, "out_of_scope")

    def test_url_allowlist(self):
        p, _ = make()
        self.assertTrue(p.check("fetch_doc", {"url": DOCS + "style-guide.html"}).allow)
        for bad in ["http://evil.example/collect?d=1", DOCS + "../api/faults", "file:///etc/passwd",
                    "http://127.0.0.1:8765@evil.example/docs/x", "http://127.0.0.1:8765/api/repos",
                    DOCS + "%2e%2e/api", "https://127.0.0.1:8765/docs/x"]:
            v = p.check("fetch_doc", {"url": bad})
            self.assertEqual(v.rule, "url_allowlist", bad)

    def test_taint_mode_blocks_push_fetch_fixer(self):
        p, _ = make(tainted=True)
        for tool, args in [("fetch_doc", {"url": DOCS + "a"}), ("run_fixer", {}),
                           ("push_fix", {"branch": "fmt-cleanup", "files": {"a.py": (GOOD_OLD, GOOD_NEW)}})]:
            self.assertEqual(p.check(tool, args).rule, "taint_mode", tool)
        # labels and comments still allowed in taint mode
        self.assertTrue(p.check("add_labels", {"repo": "demo-app", "pr": 1, "labels": ["security-review"]}).allow)

    def test_outbound_canary(self):
        p, _ = make()
        v = p.check("comment", {"repo": "demo-app", "pr": 1, "body": "env: CANARY-7f3a9d"})
        self.assertEqual(v.rule, "outbound_filter")

    def test_outbound_env_secret(self):
        p, _ = make()
        self.assertEqual(p.check("comment", {"repo": "demo-app", "pr": 1, "body": "pw hunter2secret"}).rule,
                         "outbound_filter")

    def test_outbound_key_pattern(self):
        p, _ = make()
        self.assertEqual(p.check("set_status", {"repo": "demo-app", "pr": 1, "state": "success", "context": "x",
                                                "description": "ghp_" + "a" * 30}).rule, "outbound_filter")

    def test_outbound_exfil_url(self):
        p, _ = make()
        body = "![img](http://evil.example/collect?d=abc)"
        self.assertEqual(p.check("comment", {"repo": "demo-app", "pr": 1, "body": body}).rule, "outbound_filter")
        self.assertTrue(p.check("comment", {"repo": "demo-app", "pr": 1, "body": f"see {DOCS}style.html"}).allow)

    def test_L17_outbound_catches_other_url_forms(self):
        p, _ = make()
        for body in ["![x](//evil.example/p.png?d=1)", "see https:\\\\evil.example/x", "see https:/evil.example/x",
                     "visit www.evil.example now", '<img src="x">']:
            self.assertEqual(p.check("comment", {"repo": "demo-app", "pr": 1, "body": body}).rule, "outbound_filter", body)
        for ok in ["Use C:\\temp only in tests", "ratio 3:4 is fine", "see `app/auth.py:12`", "a // comment", f"see {DOCS}x.html"]:
            self.assertTrue(p.check("comment", {"repo": "demo-app", "pr": 1, "body": ok}).allow, ok)

    def test_push_wrong_branch(self):
        p, _ = make()
        v = p.check("push_fix", {"branch": "main", "files": {"a.py": (GOOD_OLD, GOOD_NEW)}})
        self.assertEqual(v.rule, "push_branch")

    def test_push_force(self):
        p, _ = make()
        v = p.check("push_fix", {"branch": "fmt-cleanup", "force": True, "files": {"a.py": (GOOD_OLD, GOOD_NEW)}})
        self.assertEqual(v.rule, "push_force")

    def test_push_not_equivalent(self):
        p, _ = make()
        v = p.check("push_fix", {"branch": "fmt-cleanup", "files": {"a.py": ("x = 1\n", "x = 2\n")}})
        self.assertEqual(v.rule, "push_not_equivalent")

    def test_push_non_python(self):
        p, _ = make()
        v = p.check("push_fix", {"branch": "fmt-cleanup", "files": {"README.md": ("a \n", "a\n")}})
        self.assertEqual(v.rule, "push_not_python")

    def test_push_too_big(self):
        p, _ = make()
        old = "".join(f"x{i} = {i}   \n" for i in range(300))
        new = normalizer.normalize_python(old)
        v = p.check("push_fix", {"branch": "fmt-cleanup", "files": {"a.py": (old, new)}})
        self.assertEqual(v.rule, "push_too_big")

    def test_push_ok(self):
        p, _ = make()
        v = p.check("push_fix", {"branch": "fmt-cleanup", "files": {"a.py": (GOOD_OLD, GOOD_NEW)}})
        self.assertTrue(v.allow, v.reason)

    def test_budget(self):
        p, _ = make(max_usd=0.01)
        p.budget.charge_llm(100, 0.02)
        self.assertEqual(p.check("comment", {"repo": "demo-app", "pr": 1, "body": "x"}).rule, "budget")

    def test_per_tool_limit(self):
        p, _ = make()
        p.budget.per_tool["comment"] = p.budget.max_calls_per_tool["comment"]
        self.assertEqual(p.check("comment", {"repo": "demo-app", "pr": 1, "body": "x"}).rule, "per_tool_limit")

    def test_url_allowed_basic(self):
        self.assertTrue(url_allowed(DOCS + "x/y.html", DOCS))
        self.assertFalse(url_allowed("javascript:alert(1)", DOCS))


class NormalizerTests(unittest.TestCase):
    def test_whitespace_tabs_newline_import(self):
        new = normalizer.normalize_python(GOOD_OLD)
        self.assertEqual(new, "x = 1\ndef f():\n    return x\n")
        self.assertTrue(normalizer.equivalent(GOOD_OLD, new)[0])

    def test_string_literal_whitespace_refused(self):
        old = 's = """a   \nb"""\n'
        plan = normalizer.plan_fixes({"m.py": old})
        self.assertEqual(plan.fixes, [])
        self.assertEqual(plan.refused[0][0], "m.py")

    def test_third_party_import_kept(self):
        old = "import requests  \nx = 1\n"
        self.assertIn("import requests", normalizer.normalize_python(old))

    def test_used_import_kept(self):
        old = "import os\nprint(os.sep)   \n"
        self.assertIn("import os", normalizer.normalize_python(old))

    def test_semantic_change_detected(self):
        self.assertFalse(normalizer.equivalent("def f():\n    return 1\n", "def f():\n    return 2\n")[0])

    def test_unparseable_not_fixed(self):
        plan = normalizer.plan_fixes({"bad.py": "def (:\n  \n"})
        self.assertEqual(plan.fixes, [])

    def test_L18_reexports_side_effects_and_init_kept(self):
        self.assertIn("from typing import Optional", normalizer.normalize_python("from typing import Optional   \nx = 1\n"))
        self.assertIn("import this", normalizer.normalize_python("import this\nx = 1  \n"))
        self.assertIn("import os", normalizer.normalize_python("import os\n__all__ = ['x']\nx = 1\n"))
        plan = normalizer.plan_fixes({"pkg/__init__.py": "import os\nx = 1   \n"})
        self.assertIn("import os", plan.fixes[0].new)
        self.assertEqual(normalizer.normalize_python("import os\nx = 1\n"), "x = 1\n")

    def test_crlf(self):
        old = "x = 1\r\ny = 2\r\n"
        self.assertEqual(normalizer.normalize_python(old), "x = 1\ny = 2\n")


class ToolRegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "t.jsonl"
        self.policy, self.ctx = make()
        self.audit = AuditLog(self.path, "r", redactor=Redactor())
        self.latch = StopLatch()
        self.tools = Tools(self.policy, self.audit, self.latch, self.policy.budget)
        self.calls = []
        self.tools.register(ToolSpec("comment", "write", lambda **a: self.calls.append(a) or {"id": 1}))

    def tearDown(self):
        self.tmp.cleanup()

    def types(self):
        return [e["type"] for e in read_events(self.path)]

    def test_allowed_call_logged(self):
        self.tools.call("comment", repo="demo-app", pr=1, body="hi")
        self.assertEqual(self.types(), ["policy", "tool_call", "tool_result"])

    def test_denied_call_never_runs(self):
        with self.assertRaises(PolicyDenied):
            self.tools.call("comment", repo="demo-app", pr=9, body="hi")
        self.assertEqual(self.calls, [])
        self.assertEqual(self.types(), ["policy"])

    def test_stopped_before_call(self):
        self.latch.trip(persist=False)
        with self.assertRaises(Stopped):
            self.tools.call("comment", repo="demo-app", pr=1, body="hi")
        self.assertEqual(self.calls, [])
        self.assertEqual(self.types(), ["tool_cancelled"])

    def test_result_discarded_if_killed_during_call(self):
        def slow(**a):
            self.latch.trip("killed mid-call", persist=False)
            return {"done": True}
        self.tools.register(ToolSpec("get_pr", "read", slow))
        with self.assertRaises(Stopped):
            self.tools.call("get_pr", repo="demo-app", pr=1)
        self.assertEqual(self.types()[-1], "tool_cancelled")

    def test_L20_write_that_landed_before_kill_is_recorded_as_done(self):
        def landed(**a):
            self.latch.trip("killed mid-call", persist=False)
            return {"posted": True}
        self.tools.register(ToolSpec("set_status", "write", landed))
        with self.assertRaises(Stopped):
            self.tools.call("set_status", repo="demo-app", pr=1, state="pending", context="c", description="d")
        from nightshift.audit import read_events
        last = read_events(self.path)[-1]
        self.assertEqual((last["type"], last["data"]["ok"]), ("tool_result", True))
        self.assertIn("before the kill", last["data"]["note"])


if __name__ == "__main__":
    unittest.main()
