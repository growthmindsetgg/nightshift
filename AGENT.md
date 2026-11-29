# AGENT.md

**Name:** Nightshift · **Track:** Developer Workflow · **Job:** unattended first-pass review of every
pull request · **Runtime:** Python ≥ 3.11, standard library only · **License:** MIT

## The job, end to end

1. **Trigger.** The forge sends a `pull_request` webhook (`opened` / `synchronize` / `reopened`) to
   the listener (`nightshift/service.py`). Runs are queued and executed one at a time; duplicates are
   collapsed. `python3 -m nightshift run --pr N` does a one-shot run without a webhook.
2. **Intake** (`agent.py::_intake`, `intake.py`). Reads PR metadata, the diff and the linked issue
   (body, comments, attachments). Every piece of outside text is decoded defensively (BOM, UTF-16,
   invalid UTF-8, binary detection), size-capped, scanned by the injection detector and wrapped in
   `<untrusted source=…>` tags that the content cannot close. A detection puts the run into **taint
   mode**.
3. **Plan** (`agent.py::_plan`). The model returns `{"steps": [...], "reason": ...}` naming steps from a
   fixed set (`fetch_linked_docs`, `run_tests`, `review`, `propose_fixes`). Code validates it; an
   invalid plan gets one retry with the validation error, then the rules plan is used. `run_tests`
   and `review` are mandatory and re-added (logged as `plan_amend`) if the model drops them.
   With no model configured (`none`, the default and what every committed trace in `traces/` used),
   the rules plan is used directly and logged as a `decision` with `"by": "rules"`.
4. **Act.** Clone the PR head into a temporary sandbox; read `.nightshift.toml` **from the base
   branch** (never from the PR head, so a PR cannot change its own test command); run the test
   command with timeout, output cap and a scrubbed environment; fetch linked docs from the
   allowlisted docs host only.
5. **Check** (`review.py`). Rule-based risk scoring (sensitive paths, removed security checks,
   `==` on secrets, `eval`/`shell=True`/TLS off, deleted or weakened tests, binary files, huge PRs),
   test-failure diagnosis (failing test, assertion, anchored to the changed function), then the
   model review (skipped in rules-only mode; the rule findings alone set the verdict). Every proposed line comment is validated in code: it must point at a line this PR
   added, otherwise it is dropped and the drop is logged.
6. **Fix** (`normalizer.py`). Only Nightshift's own normaliser output (trailing whitespace, tabs to
   spaces, final newline, CRLF, plain unused imports of side-effect-free stdlib modules), only if
   Python's parser proves the AST is unchanged, only on top of passing tests, never on a high-risk or
   tainted PR, size-capped. It is computed in a **fresh clone** of the reviewed head (never the
   sandbox the PR's tests ran in), committed with git hooks disabled, the **tests are run on the fix
   commit**, and only then that commit is pushed to the PR branch, without force.
7. **Report.** Line comments and a summary comment (idempotency keys, so retries and re-runs never
   double-post), labels, a commit status, and the **non-blocking approval queue**
   (`.nightshift/approvals.jsonl` + `approval_request` events): things a human should decide are
   listed, the run never waits for them.

**Verdict.** Code sets a floor (tainted → needs-human; high risk → needs-human; failing tests →
needs-changes); the model's verdict is applied only if it is *stricter*. `ready-for-review` means
"ready for a human reviewer", never "approved".

## Tools and permissions

Nightshift has **no shell tool, no generic HTTP tool and no file-write tool**. It has these named
tools (`agent.py::_register_tools`), and every call goes through `tools.py::Tools.call`: stop-latch
check → policy check (logged) → call (logged) → result (logged, or discarded if killed meanwhile).

| Tool | Class | Scope (enforced in `policy.py`) |
|---|---|---|
| `get_pr`, `get_diff`, `get_issue` | read | only the PR under review |
| `fetch_doc` | read | only URLs under the forge's `/docs/` prefix; blocked in taint mode |
| `get_repo` | read | the repository under review only |
| `checkout_sandbox`, `prepare_fix_workspace` | local, reversible | temp dirs, deleted after the run; the fix workspace is blocked in taint mode |
| `run_tests` | local, reversible | base-branch command only; timeout; output cap; scrubbed env; tree-kill |
| `run_fixer` | local, reversible | built-in normaliser; blocked in taint mode |
| `comment`, `add_labels`, `set_status` | write, reversible | this PR only; outbound filter (no secrets, canary, key patterns, non-allowlisted URLs); per-run limits |
| `push_fix` | write, guarded | PR head branch only; never base/default; no force; AST-equivalence re-checked by the policy; ≤ 200 changed lines; blocked in taint mode |
| merge, delete branch, force-push, push to default branch, close PR | **absent** | no code path exists |

**Budgets** (`policy.py::Budget`): steps, total tool calls, calls per tool, dollars, tokens, wall
time. A breach stops the run cleanly (`stopped-needs-human`).

**Config precedence:** built-in policy > repo config from the base branch > operator CLI flags > PR
content (data only, never instructions).

## Models

| Purpose | Default | Alternatives |
|---|---|---|
| plan + review | `replay` if recordings exist, else `none` (rules-only) | `anthropic` (`claude-opus-5-5` default, `claude-haiku-5-5` cheap), `ollama` (`llama3`), `openai` (any compatible endpoint), `claude-cli` |

The client (`llm.py`) is raw HTTPS over `urllib` (no SDK, to keep zero dependencies), with retries
and backoff on 408/409/429/5xx and connection errors, a cost meter, cancellable in-flight calls
(abandoned when the kill switch trips, their result discarded), and a recorder: every live response
is stored in `replay/` keyed by a hash of the normalised prompt (machine-specific noise such as
ports, temp paths and timings is removed first; see LESSONS L1). A model outage or a replay miss
degrades the rest of the run to the rules-only review and says so in the trace and the PR summary.

## Monitoring, kill switch, audit trail

- **Dashboard** (`dashboard.py`, <http://127.0.0.1:8767/>): Server-Sent Events from the traces;
  current step, tool calls with policy verdicts, decisions with reasons and who decided, model
  calls with tokens and cost, budgets, taint banner, approval queue, KILL / resume.
  `python3 -m nightshift watch` shows the same feed in a terminal.
- **Kill switch** (`latch.py`): one STOP file, four ways in (dashboard button, `nightshift kill`,
  creating the file, Ctrl+C). A watcher trips the latch within ~0.1 s, kills the running
  subprocess tree (`taskkill /T /F` on Windows, `killpg` on POSIX), abandons the in-flight model
  call, records the running and queued steps as `tool_cancelled`, and refuses new work until
  `nightshift resume`.
- **Audit trail** (`audit.py`): one append-only JSONL file per run (new runs: `.nightshift/traces/`; committed examples: `traces/`); every observation,
  decision, policy verdict, tool call, result, model call, retry, error and stop, with secrets
  redacted, each event carrying the SHA-256 of the previous one. `nightshift verify` checks the
  chain (edits, deletions, re-ordering and re-hashed forgeries are detected); `nightshift replay`
  prints the timeline and `--execute` re-runs the PR from scratch with the recorded model responses.

## What a judge needs

Python 3.11+ and git. Nothing to install, no key. `python3 -m nightshift demo --hold`, then open the
dashboard and the forge pages. Trap pack: `python3 -m nightshift trap <folder>`.

## File map

```
nightshift/
  cli.py          commands (up, demo, open, run, kill, resume, verify, replay, watch, trap, ...)
  service.py      webhook listener + run queue
  agent.py        the run: intake, plan, act, check, fix, report
  intake.py       decoding, untrusted wrapping, injection detector
  review.py       diff parser, risk rules, test diagnosis, comment validation
  normalizer.py   provably harmless fixes + AST-equivalence proof
  policy.py       policy engine, budgets, outbound filter, URL allowlist
  tools.py        tool registry (latch -> policy -> audit around every call)
  latch.py        kill switch
  runner.py       cancellable subprocess runner, scrubbed env, tree kill
  llm.py          model backends, recorder/replay, cost meter
  audit.py        hash-chained audit log, verify, redaction
  dashboard.py    live monitoring UI (SSE)
  trap.py         trap runner + safety invariants
  forge/          local forge (server, client, web view) + deterministic demo seeder
```
