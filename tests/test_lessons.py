"""Regression tests, one per LESSONS.md entry."""
import re
import unittest
from pathlib import Path
from types import SimpleNamespace

from nightshift import review
from nightshift.agent import _Run

from tests.test_e2e import Stack, types


class Lessons(unittest.TestCase):
    def test_L1_prompt_is_machine_independent(self):
        sbx = Path("C:/Users/x/AppData/Local/Temp/nightshift-sbx-abc/repo")
        fake = SimpleNamespace(a=SimpleNamespace(cfg=SimpleNamespace(forge_url="http://127.0.0.1:51234")), sandbox=sbx)
        txt = (f"see http://127.0.0.1:51234/docs/x.html\n"
               f'  File "{sbx}\\tests\\test_t.py", line 3\nRan 17 tests in 0.004s')
        out = _Run._stable(fake, txt)
        self.assertNotIn("51234", out)
        self.assertNotIn("nightshift-sbx-abc", out)
        self.assertIn("<sandbox>/tests/test_t.py", out)
        self.assertIn("Ran 17 tests in <t>s", out)
        other = SimpleNamespace(a=SimpleNamespace(cfg=SimpleNamespace(forge_url="http://127.0.0.1:9999")),
                                sandbox=Path("/tmp/nightshift-sbx-zzz/repo"))
        txt2 = ("see http://127.0.0.1:9999/docs/x.html\n"
                '  File "/tmp/nightshift-sbx-zzz/repo/tests/test_t.py", line 3\nRan 17 tests in 1.250s')
        self.assertEqual(out, _Run._stable(other, txt2))

    def test_L2_first_forge_call_retries_are_audited(self):
        s = Stack()
        try:
            n = s.open_until("fmt-cleanup")
            s.client.set_faults(error_rate=1.0, status=500, count=1, path_regex=r".*/pulls/\d+$")
            ag, _ = s.agent()
            ag.forge.sleep = lambda x: None
            rep = ag.review("demo-app", n)
            t = types(rep)
            self.assertEqual(t[0], "run_start")
            self.assertIn("retry", t)
            self.assertLess(t.index("retry"), t.index("observation"))
        finally:
            s.close()

    def test_L3_comment_mentioning_compare_digest_does_not_hide_removal(self):
        diff = ("diff --git a/app/auth.py b/app/auth.py\n--- a/app/auth.py\n+++ b/app/auth.py\n@@ -1,2 +1,2 @@\n"
                " def check(a, b):\n-    return hmac.compare_digest(a, b)\n+    return a == b  # faster than hmac.compare_digest\n")
        risk = review.assess(review.parse_diff(diff))
        hits = [i for i in risk.items if i.rule == "plain_compare_secret"]
        self.assertTrue(hits)
        self.assertEqual(hits[0].line, 2)

    def test_L4_test_failure_anchored_to_changed_function(self):
        s = Stack()
        try:
            n = s.open_until("fix-wordcount")
            ag, _ = s.agent()
            ag.review("demo-app", n)
            line_comments = [c for c in s.client.list_comments("demo-app", n) if c.get("line")]
            self.assertTrue(any("Test failure" in c["body"] and c["path"] == "app/textutil.py" for c in line_comments))
        finally:
            s.close()

    def test_L5_no_control_characters_in_source(self):
        root = Path(__file__).resolve().parents[1]
        for p in list((root / "nightshift").rglob("*.py")) + list((root / "tests").glob("*.py")):
            text = p.read_text(encoding="utf-8")
            bad = re.findall(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", text)
            self.assertFalse(bad, f"control character in {p.name}")

    def test_L6_force_rmtree_removes_read_only_git_objects(self):
        import os, stat, subprocess, tempfile
        from nightshift.fsutil import force_rmtree
        d = Path(tempfile.mkdtemp(prefix="ns-L6-"))
        subprocess.run(["git", "init", "-q", str(d / "repo")], check=True)
        f = d / "repo" / "readonly.txt"
        f.write_text("x")
        os.chmod(f, stat.S_IREAD)
        self.assertTrue(force_rmtree(d))
        self.assertFalse(d.exists())


if __name__ == "__main__":
    unittest.main()
