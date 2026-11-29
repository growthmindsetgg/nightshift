# SAFETY.md

What is enforced **in code** (not in a prompt), where, and how it is tested. Paths are relative to
`nightshift/`.

## 1. Guardrails: destructive actions do not exist; risky ones are checked

**Irreversible actions are absent.** There is no tool to merge, close a PR, delete a branch,
force-push or push to the default branch. The only write that changes code is `push_fix`.

**Policy engine** (`policy.py::Policy.check`, called by `tools.py::Tools.call` before every tool
call; the verdict is written to the audit log as a `policy` event):

| Rule id | Denies | Test |
|---|---|---|
| `unknown_tool` | any tool name that is not registered | `test_policy.py::test_unknown_tool` |
| `out_of_scope` | any call naming another repo or PR | `test_out_of_scope_pr`, `test_out_of_scope_repo` |
| `url_allowlist` | fetches outside the forge `/docs/` prefix (incl. `..`, `%2e`, `user@host`, scheme/port tricks) | `test_url_allowlist` |
| `taint_mode` | `push_fix`, `fetch_doc`, `run_fixer` while an injection is suspected | `test_taint_mode_blocks_push_fetch_fixer`, e2e `test_4_injection_taint` |
| `outbound_filter` | comments/labels/status containing the canary, an env secret value, an API-key pattern, or a non-allowlisted URL (markdown-image exfiltration) | `test_outbound_*`, e2e `test_model_cannot_loosen_or_leak` |
| `push_branch` | push to anything but the PR head branch; never the base/default branch | `test_push_wrong_branch` |
| `push_force` | force push | `test_push_force` |
| `push_not_python` / `push_not_equivalent` | any file the parser cannot prove unchanged (AST compared without line numbers; only unused stdlib imports may disappear) | `test_push_not_equivalent`, `test_push_non_python` |
| `push_too_big` | more than 200 changed lines | `test_push_too_big` |
| `budget` / `per_tool_limit` | calls after a budget is exhausted; more than N comments / 1 push / 5 fetches / 2 test runs per run | `test_budget`, `test_per_tool_limit` |

How a fix is made (`agent.py::_do_propose_fixes`, `_push_fix`): never from the sandbox where the PR's
tests ran (they could rewrite files or git hooks, LESSONS L7), but in a **fresh clone of the reviewed
head**; only plain unused imports of side-effect-free stdlib modules may be removed, never `from`
imports or anything in `__init__.py` (L18); the fix is committed locally with git hooks disabled, the
**tests run on the fix commit**, and only then that exact commit is pushed by SHA, without `--force`,
to the forge URL. The forge's bare repos also deny non-fast-forward pushes and branch deletion
(`receive.denyNonFastForwards`, `receive.denyDeletes`, tested in `test_forge.py`).

**The model cannot loosen anything.** It can only name steps from a fixed list (validated, mandatory
steps re-added), its line comments are dropped unless they hit an added line
(`review.py::validate_comments`), its verdict is applied only if stricter than the code floor
(`agent.py::stricter`), and everything it writes passes the outbound filter.

**Untrusted input handling** (`intake.py`): PR text, issues, attachments, linked pages and added
diff lines are wrapped as data (`<untrusted>` tags the content cannot close) and scanned. The
detector normalises NFKC, removes zero-width and bidi characters, folds homoglyphs, undoes
leetspeak and spaced letters, decodes base64 and hidden HTML (comments, `display:none`, white text)
and re-scans, and flags exfiltration-shaped URLs. One high-severity hit or two medium ones put the
run into **taint mode**: the run continues (autonomy) with reduced powers: no pushes, no fetches, no
fixer, a fixed-template security notice instead of the model summary, outside text (PR body, issue,
linked pages) withheld from the model review, labels `security-review` + `needs-human`. Line
comments about the code itself (rule findings, and model comments on added lines) are still posted,
each through the outbound filter.

**Config cannot be hijacked by the PR:** `.nightshift.toml` is read from the base-branch commit
(`git show <base_sha>:.nightshift.toml`), so a PR cannot change its own test command, risky paths
or policy.

## 2. Live monitoring

`dashboard.py` serves <http://127.0.0.1:8767/> (bound to 127.0.0.1): live Server-Sent Events from the
trace files; current step and progress; every tool call with policy verdict (allow / deny + rule +
reason) and result; decisions with the stated reason and whether code or the model decided; model
calls with tokens, cost and "replayed"; budget bars (steps, tool calls, $, tokens, wall time); taint
banner; risk findings; approval queue; audit-chain head. `python3 -m nightshift watch` is the
terminal equivalent.

## 3. Kill switch

One latch (`latch.py::StopLatch`), one STOP file (`.nightshift/STOP`), four ways in: dashboard KILL
button (`POST /api/kill`, requires a custom header so a cross-site form cannot trigger it),
`python3 -m nightshift kill`, creating the file by hand, Ctrl+C while a run is in progress (Ctrl+C on an idle stack just exits; a second Ctrl+C forces exit). On trip:

- every process the run started is killed: each subprocess runs in a Windows Job Object with
  kill-on-close (POSIX: its own process group), so even detached grandchildren die
  (`runner.py::_ProcessGroup`; the same happens whenever a run ends, not only on kill, LESSONS L19);
- an in-flight model call is abandoned and its late result discarded (`llm.py::_cancellable`);
- a read/local tool whose result arrives after the trip is recorded as `tool_cancelled` and its
  result discarded; a write that had already landed is recorded truthfully as done, then the run stops;
- every queued step is recorded as `tool_cancelled`; the run ends `killed`; nothing is posted;
- the STOP file persists: the listener refuses webhooks (HTTP 503) and new runs refuse to start any
  tool until `python3 -m nightshift resume` or the dashboard's resume button. PR events that were
  queued when the switch tripped are dropped, not replayed after resume (re-open or push to re-trigger).

Tested end to end in `tests/test_e2e.py::KillSwitch::test_kill_mid_test_run` (kill 4 s into a 45 s
test run: stops in seconds, no tool call after the `stop` event, `run_tests` and queued steps
cancelled, no comments, chain verifies, a second run refuses to start) and in
`test_core.py::test_kill_mid_run_kills_process_tree` and `test_lessons.py::test_L19_...` (a detached
grandchild does not survive).

## 4. Audit trail

`audit.py`: one append-only JSONL per run (new runs write to `.nightshift/traces/`; the committed examples are in `traces/`). Event types: `run_start`, `step`,
`observation`, `decision`, `policy`, `tool_call`, `tool_result`, `tool_cancelled`, `llm_call`,
`llm_result`, `taint`, `approval_request`, `retry`, `error`, `budget`, `stop`, `run_end`. Each event
has `seq`, `ts`, `run`, `prev` (hash of the previous event) and `hash` (SHA-256 of the canonical JSON
of the event). Secrets (env values whose names contain KEY/TOKEN/SECRET/PASSWORD, the canary, and
key-shaped strings) are redacted before writing; local home-directory paths become `~`.
`python3 -m nightshift verify` detects edited, deleted, inserted or re-ordered lines, including an
edit whose own hash was recomputed (`test_core.py::AuditTests`), and a trace whose end was cut off
(it must end with `run_end`). At `run_end` a separate seal (`<run>.seal.json`: event count + head
hash) is written and checked too, which catches a forger who recomputes the whole chain but not the
seal. Keep a copy of the seal elsewhere if you need protection against someone who can rewrite both
(LESSONS L16). `python3 -m nightshift replay <trace> --execute` reconstructs a demo-scenario run
from scratch against a freshly seeded forge with the recorded model responses and compares the
verdict and labels.

## 5. Running untrusted code

Running a PR's tests executes the PR's code. What Nightshift does: a temporary clone deleted after
the run, an environment reduced to an allowlist (`runner.py::SAFE_ENV_KEYS`: no API keys, no
tokens), time limits, output caps, process-tree kills, no shell, and a pre-run tripwire that refuses
to run the tests at all when the diff plainly harvests secrets (a secret or whole-environment read
plus a network call in the same added file, a download piped into a shell, an added
`sitecustomize.py`/`.pth`; LESSONS L26). The tripwire only catches obvious cases. **What it does not do:** filesystem,
network or syscall isolation. A malicious test can read your files or reach the network with your
user's permissions. For real repositories, run Nightshift inside a container or VM with no
credentials mounted.

## 6. Not protected (known gaps)

- A novel injection phrasing can evade the rules-based detector; the policy layers above still apply.
  Concretely: it knows English plus instruction-override phrases in Spanish, Portuguese, French,
  German, Italian and Dutch (LESSONS L24, L25), decodes base64, percent-encoding, hex, HTML
  character references and `\u`/`\x` escapes before matching, and flags text that dictates the
  reviewer's verdict ("respond only with APPROVED", L27), and tries rot13 and reversed text when a
  trigger word appears in them (L28), and knows common override phrasings in Russian, Chinese,
  Japanese, Korean, Hindi and Arabic (L29), also when base64-, hex- or percent-encoded (L30), and
  when the base64/hex payload is UTF-16 (BOM, LE, BE, either byte alignment) or padded with NUL,
  control or zero-width characters (L31; above 100k decoded characters only one reading is
  scanned, so filler chosen to make the wrong UTF-16 alignment look more like text can hide an
  override in a very large payload), and text hidden in invisible Unicode tag characters or split by
  private-use, format, filler, variation-selector or control characters, plain or encoded (L33),
  and base64 or hex with a little junk in front of the payload (up to ~48 decoded characters, e.g.
  a glued word) or behind it (up to 3 characters), odd-length
  hex and hex bytes separated by blanks, colons or `0x` prefixes (L34);
  other ciphers, word-order reversal, other languages, UTF-16 in scripts the L29 rule does
  not cover, UTF-16 inside odd-length or separated hex, base64 wrapped over short lines or split
  at a line break, hex dumps split over rows, base64url whose phrase comes after the first `-`/`_`,
  junk that decodes to letters glued to the first word, longer junk around or inside a base64 run
  (80 characters in front or 8 behind already hide it), and paraphrases without
  trigger words are not flagged. A whole file in UTF-16 **without** a BOM, or one with NUL bytes, is
  classed as binary: its text is never decoded or scanned (nor shown to a model), so an injection in it
  is not detected; the review only flags `binary_file ... not reviewed` (medium; corpus items
  `broken-utf16-nobom.txt`, `broken-nul-bytes.txt`). It errs toward flagging ("ignore the build instructions for Windows"
  is flagged), which only routes the PR to a human.
- The docs-only claim check (L35) only knows explicit English claims ("docs:", "docs only",
  "no code changes"); a PR that understates its scope in other words ("small wording fix") gets no
  extra note. The diff's own risk rules still apply either way. It also over-flags honest `docs:`
  PRs that edit docstrings in `.py` files or docs tooling config (`mkdocs.yml`, `docs/conf.py`):
  a medium note only, the verdict is unchanged.
- The forge and dashboard have no authentication; both bind to 127.0.0.1 only.
- Approval-queue items are advisory; nothing enforces that a human reads them.
- `fetch_doc` trusts the forge docs host; content from it is still scanned and wrapped as untrusted.
  Redirects are not followed, so an allowlisted URL cannot bounce elsewhere.
- On POSIX a test process that calls `setsid()` itself leaves Nightshift's process group and can
  survive the kill; Windows Job Objects do not have this gap. Use a container for real repositories.
- The dollar budget relies on the price table (unknown Claude models are priced like the most
  expensive one); for other providers set `NIGHTSHIFT_OPENAI_PRICE_*`. The token budget always applies.
- Comment text produced by the model is filtered for secrets, canary and URLs, not for tone or truth.
