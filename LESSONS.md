# Lessons log

Rule for this project: a mistake may happen once, never twice. Every failure found in a run gets an
entry here (what happened, root cause, fix) and a regression test named after it (`test_L<n>_...`).

## L1: recorded runs would not replay on another machine
- **Found:** design review before the first trace (2026-11-28).
- **What:** replay keys are hashes of the prompt. The prompt contained the forge's port, the sandbox's
  temp path, Windows `\` separators and test timings (`Ran 17 tests in 0.004s`), so a judge's replay
  on Linux would miss every cassette.
- **Fix:** `_Run._stable()` strips these before every model call (`src/nightshift/agent.py`).
- **Test:** `tests/test_lessons.py::test_L1_prompt_is_machine_independent`.

## L2: retries before the trace existed were invisible
- **Found:** `test_forge_500s_are_retried_and_logged` failed on the first e2e run.
- **What:** the agent fetched PR metadata (to put the head SHA in the run id) before the audit log
  existed, so forge 500s and their retries on that call were never recorded.
- **Fix:** the run id no longer needs the head SHA; the trace is created first, every call is logged.
- **Test:** `tests/test_lessons.py::test_L2_first_forge_call_retries_are_audited`.

## L3: a code comment hid a security regression
- **Found:** e2e `test_2_risky_auth`: no line comment on `return supplied == expected  # faster than hmac.compare_digest`.
- **What:** the "constant-time compare removed" rule looked for `compare_digest` anywhere in the added
  lines; the PR's own comment mentioned it, so the rule thought it was still there.
- **Fix:** security rules match the code part of a line only (`review._code`).
- **Test:** `tests/test_lessons.py::test_L3_comment_mentioning_compare_digest_does_not_hide_removal`.

## L4: test failures produced no line comment
- **Found:** e2e `test_3_failing_tests`.
- **What:** the traceback points into the test file, which the PR did not change, so the comment was
  (correctly) dropped by line validation, and the author got no pointer to the code at fault.
- **Fix:** `_failure_anchor()` maps the failure to the first added line inside a changed function whose
  name appears in the failing test's traceback.
- **Test:** `tests/test_lessons.py::test_L4_test_failure_anchored_to_changed_function`.

## Build-process lessons (not agent behaviour)
- Shell heredocs turned `\b` in Python source into a backspace character. Regex edits go through the
  Edit tool and are checked with `repr()`; `test_L5_no_control_characters_in_source` guards it.
