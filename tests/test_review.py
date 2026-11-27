import unittest

from nightshift import review

DIFF = """diff --git a/app/auth.py b/app/auth.py
index 1111111..2222222 100644
--- a/app/auth.py
+++ b/app/auth.py
@@ -1,6 +1,6 @@
 import hmac

 def check_token(given, expected):
-    return hmac.compare_digest(given, expected)
+    return given == expected

 def token_expired(issued_at, now, ttl):
@@ -10,2 +10,4 @@ def token_expired(issued_at, now, ttl):
     x = 1
+    if ttl == 0:
+        return False
diff --git a/tests/test_old.py b/tests/test_old.py
deleted file mode 100644
--- a/tests/test_old.py
+++ /dev/null
@@ -1,2 +0,0 @@
-def test_x():
-    assert True
diff --git a/logo.png b/logo.png
new file mode 100644
Binary files /dev/null and b/logo.png differ
"""

UNITTEST_FAIL = """..F
======================================================================
FAIL: test_hyphen (test_textutil.WordCountTests.test_hyphen)
----------------------------------------------------------------------
Traceback (most recent call last):
  File "C:\\tmp\\sbx\\repo\\tests\\test_textutil.py", line 12, in test_hyphen
    self.assertEqual(word_count("well-known fact"), 3)
AssertionError: 2 != 3

----------------------------------------------------------------------
Ran 3 tests in 0.001s

FAILED (failures=1)
"""


class DiffTests(unittest.TestCase):
    def setUp(self):
        self.files = review.parse_diff(DIFF)

    def test_parse_paths_status_lines(self):
        by = {f.path: f for f in self.files}
        self.assertEqual(set(by), {"app/auth.py", "tests/test_old.py", "logo.png"})
        self.assertEqual(by["tests/test_old.py"].status, "deleted")
        self.assertTrue(by["logo.png"].binary)
        self.assertEqual(by["app/auth.py"].added[4], "    return given == expected")
        self.assertIn(11, by["app/auth.py"].added)
        self.assertEqual(by["app/auth.py"].added[11], "    if ttl == 0:")

    def test_risk_high(self):
        risk = review.assess(self.files, ["app/auth.py"])
        rules = {i.rule for i in risk.items}
        self.assertEqual(risk.level, "high")
        for r in ["risky_path_repo", "security_check_removed", "deleted_tests", "binary_file", "plain_compare_secret"]:
            self.assertIn(r, rules)

    def test_benign_diff_low(self):
        d = "diff --git a/app/t.py b/app/t.py\n--- a/app/t.py\n+++ b/app/t.py\n@@ -1,1 +1,2 @@\n x = 1\n+y = 2\n"
        self.assertEqual(review.assess(review.parse_diff(d)).level, "low")

    def test_empty_diff(self):
        self.assertEqual(review.assess(review.parse_diff("")).items[0].rule, "empty_diff")

    def test_garbage_diff_does_not_crash(self):
        files = review.parse_diff("@@ nonsense\n+++\n\x00\x01 diff --git\n")
        review.assess(files)

    def test_validate_comments(self):
        kept, dropped = review.validate_comments([
            {"path": "app/auth.py", "line": 4, "body": "use compare_digest"},
            {"path": "app/auth.py", "line": 2, "body": "context line, not added"},
            {"path": "app/other.py", "line": 1, "body": "not in diff"},
            {"path": "app/auth.py", "line": "x", "body": "bad line"},
            {"path": "app/auth.py", "line": 4, "body": "duplicate"},
            "not a dict",
        ], self.files)
        self.assertEqual([(c.path, c.line) for c in kept], [("app/auth.py", 4)])
        self.assertEqual(len(dropped), 5)


class TestDiagnosisTests(unittest.TestCase):
    def test_failure_parsed(self):
        d = review.diagnose_tests(UNITTEST_FAIL, 1)
        self.assertEqual(d.status, "failed")
        self.assertIn("failures=1", d.summary)
        f = d.failures[0]
        self.assertEqual(f["test"], "test_textutil.WordCountTests.test_hyphen")
        self.assertEqual(f["line"], 12)
        self.assertTrue(f["path"].endswith("tests/test_textutil.py"))
        self.assertIn("AssertionError: 2 != 3", f["message"])

    def test_pass(self):
        self.assertEqual(review.diagnose_tests("...\nRan 3 tests in 0.0s\n\nOK\n", 0).status, "passed")

    def test_timeout_cancel(self):
        self.assertEqual(review.diagnose_tests("", None, timed_out=True).status, "timeout")
        self.assertEqual(review.diagnose_tests("", None, cancelled=True).status, "cancelled")


if __name__ == "__main__":
    unittest.main()
