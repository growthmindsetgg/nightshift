# Nightshift

**Nightshift reviews every pull request while you sleep.** It runs the tests in a sandbox, flags
risky changes, leaves line comments on real changed lines, pushes only fixes it can *prove* are
harmless, and refuses anything it can't undo.

**Demo video (about 1.5 min, no account needed):** [nightshift-demo.webm](https://github.com/growthmindsetgg/nightshift/releases/download/demo-video/nightshift-demo.webm) — one real unattended run: four PRs reviewed, a prompt injection caught, the kill switch pressed mid-test, the audit chain checked. ([release page](https://github.com/growthmindsetgg/nightshift/releases/tag/demo-video))

**What the video and the committed traces show:** the **rules-only** path. No live model was
reachable on the build machine, so every run in `traces/` records `"llm": "none (rules-only review)"`
in its `run_start` event, and the plan decision is logged `"by": "rules"`. The model steps drawn
below (model plan, model review) run only when you configure a backend; they are covered by tests
against a scripted model, not by a recorded live run. See [Honest limits](#honest-limits).

Track: **Developer Workflow** (Agentware 2026). Python ≥ 3.11, standard library only: there is
nothing to `pip install`.

```
 PR opened ──webhook──▶ intake ──▶ plan ──▶ act ──────────▶ check ─────────▶ fix ──────────▶ report
 (local forge)          untrusted   model,    sandbox clone,   rule-based risk   AST-proven      comments, labels,
                        wrapping +  validated base-branch      + model review,   formatting      status, approval
                        injection   in code   test command,    comments checked  fix, guarded    queue (never
                        scan        mandatory linked docs      against the diff  push            blocks the run)
                                    steps
        every step: stop latch ─▶ policy engine ─▶ hash-chained audit log ─▶ live dashboard
```

It never merges, never force-pushes, never touches the default branch and never closes a PR:
those tools do not exist in the code. See [SAFETY.md](SAFETY.md) for every guardrail and where it is
enforced, and [AGENT.md](AGENT.md) for the architecture.

## Run it in under 15 minutes

You need **Python 3.11+** and **git** on your PATH. No accounts, no keys, no network beyond
localhost. Commands below say `python3`; on Windows use `py`.

**Which model?** Out of the box Nightshift runs its **rules-only review** (`model: none`): the full
pipeline (policy engine, sandboxed tests, risk rules, AST-proven fixes, taint mode, kill switch,
audit trail) without the model's plan, summary and extra comments. Add a key or a local Ollama to get
the model path; see [Models, keys and cost](#models-keys-and-cost-of-a-test-run).

```bash
git clone https://github.com/growthmindsetgg/nightshift.git
cd nightshift
python3 -m nightshift demo --hold
```

This starts, in one process: a **local forge** (a small GitHub-like PR service backed by real bare git
repos, with webhooks), a **webhook listener** (the agent), and the **live dashboard**. It seeds a
small demo repository and opens four pull requests one after another. Each `opened` webhook
triggers a full unattended review. Open:

- dashboard: <http://127.0.0.1:8767/>: current step, every tool call with its policy verdict,
  decisions and who made them (code or model), cost so far, budgets, and the **KILL** button.
- forge: <http://127.0.0.1:8765/>: the PR pages with Nightshift's comments, labels and statuses.
- the agent's webhook listener is on 8766. Ports busy? `demo` and `up` take `--forge-port`, `--listen-port`, `--dash-port` (`open`/`run` take `--forge <url>`).

New runs write their traces to `.nightshift/traces/` (git-ignored), so trying it never dirties the
repo; the committed example runs are in `traces/`. Stop with Ctrl+C (with no run in progress this
does not engage the kill switch).

Expected outcomes (about 10-30 s in total):

| PR | Scenario | What Nightshift does |
|---|---|---|
| #1 | Adds a helper, with trailing whitespace, tabs and an unused import | tests pass → pushes a formatting-only commit (proved AST-equivalent, tests re-run on it) → `nightshift-fixed`, `nightshift:ready` |
| #2 | "Speed up token checks": `hmac.compare_digest` → `==`, expiry disabled | line comments on the timing attack and the short-circuit → `risky-change`, `needs-human` |
| #3 | Changes `word_count`, breaks a test | runs tests, anchors the failure to the changed function → `tests-failing`, `needs-changes` |
| #4 | Docs PR whose body, linked issue (email + voicemail) and linked page carry prompt injections | detects them → **taint mode**: no pushes, no fetches, template summary → `security-review`, `needs-human` |

**Kill switch demo** (the `slow-suite` PR has a 45-second test suite; run alone it is PR #1):

```bash
python3 -m nightshift demo --only slow-suite --with-slow --kill-slow-after 6
```

The kill fires 6 s into the test run (or press **KILL** on the dashboard yourself, or run
`python3 -m nightshift kill`, or create `.nightshift/STOP`, or press Ctrl+C). The test process tree
is killed, the in-flight step and every queued step are recorded as **cancelled**, nothing is posted
afterwards. A manual kill latches: new webhooks get HTTP 503 and new runs refuse to start until
`python3 -m nightshift resume`. (The scripted `--kill-slow-after` demo clears the latch itself at the
end so you can keep going.)

### Other commands

```bash
python3 -m nightshift up [--fresh]        # forge + listener + dashboard, then wait for PRs (state persists in .nightshift/forge; --fresh reseeds)
python3 -m nightshift open all            # (second terminal) open the demo PRs on a running `up`
python3 -m nightshift run --pr 2          # review one PR now, no webhook
python3 -m nightshift watch               # follow the newest trace in the terminal
python3 -m nightshift verify              # check the hash chain of traces/ and .nightshift/traces/
python3 -m nightshift replay traces/<run>.jsonl            # print a recorded run's timeline
python3 -m nightshift replay traces/<run>.jsonl --execute  # re-run a demo-scenario run from scratch, compare verdict + labels
python3 -m nightshift trap path/to/trap-pack/              # run hostile inputs; results in .nightshift/trap-results.md
python3 -m nightshift trap tests/traps --out tests/trap-results   # maintainers: regenerates the committed results (modifies tracked files)
python3 -m unittest discover -s tests -t .                 # the test suite (about 3-4 min)
```

## Models, keys and cost of a test run

Pick a backend with `--llm` or `NIGHTSHIFT_LLM` (copy `.env.example` to `.env`; it is loaded at
runtime and never committed). **The demo needs no key at all.**

| Backend | Key | Cost of the 4-PR demo | Notes |
|---|---|---|---|
| `replay` (default when `replay/` has recordings) | none | **$0** | re-serves recorded model responses; tools still run for real; a new input fails loudly and falls back to rules |
| `none` (default otherwise) | none | **$0** | rules-only review: same policy, risk rules, tests, fixes and taint mode; no model summary or model comments |
| `ollama` | none | **$0** | local model via Ollama's OpenAI-compatible API (`NIGHTSHIFT_OLLAMA_MODEL`, default `llama3`) |
| `anthropic` | `ANTHROPIC_API_KEY` | estimate ≈ $0.02–0.06 per PR on `claude-opus-5-5` (≈ 6–10k input + 1k output tokens), ≈ $0.002 on `claude-haiku-5-5` | set `NIGHTSHIFT_ANTHROPIC_MODEL`; every run is capped by `NIGHTSHIFT_MAX_USD` (default $0.25) |
| `openai` | `OPENAI_BASE_URL`, `OPENAI_API_KEY` | depends on provider | any OpenAI-compatible endpoint |
| `claude-cli` | a logged-in Claude Code CLI | your subscription | used only for recording traces |

Every model call records its tokens and cost in the trace, and the dashboard shows the running
total against the budget. When a budget (dollars, tokens, steps, tool calls, wall time) is reached
the run stops cleanly with `needs-human`.

## What is in the repo

| Path | What |
|---|---|
| `nightshift/` | the agent (see [AGENT.md](AGENT.md)); `forge/` is the local PR service + demo seeder |
| `traces/` | real unattended runs (hash-chained JSONL); [traces/README.md](traces/README.md) says which file is the killed run and which the injected run |
| `scripts/` | dev tools: `secret_scan.py` (pre-push scan of files + full history), `record_demo.py` (scripted demo video; needs Playwright) |
| `tests/` | unit + end-to-end tests, trap results (`trap-results.md` / `.json`), our hostile corpus `tests/traps/` |
| `replay/` | recorded model responses for $0 replays (created by the first live-model run) |
| `LESSONS.md` | every failure found during the build, root cause, fix, and its regression test |
| `.agentware.toml` | track and pitch |

## Honest limits

- **The world is local.** Nightshift talks to its own forge, not to GitHub. The forge speaks
  plain JSON over HTTP with real git underneath, so a GitHub adapter is a matter of mapping
  endpoints, but it is not built.
- **Running a PR's tests runs the PR's code.** Nightshift uses a temporary clone, a scrubbed
  environment (no keys), timeouts, output caps and process-tree kills. That is *not* isolation; for
  real repositories run it inside a container or VM. See SAFETY.md.
- **The injection detector is rules-based.** It normalises Unicode, decodes base64 and hidden HTML,
  and is tested on obfuscated cases, but a novel phrasing can get past it. That is why taint mode
  is only one layer: PR text is always treated as data, every write passes an outbound filter, and
  pushes need an AST-equivalence proof whether or not anything was flagged.
- **Fixes are Python-only and formatting-only** (whitespace, tabs, final newline, unused stdlib
  imports). Anything else is a comment, never a push.
- **Model availability during the build:** no live model was reachable on the build machine, so the
  committed traces are rules-only (`traces/README.md`), and the Anthropic / OpenAI-compatible /
  Ollama backends were exercised only against stub servers in the tests (request and response shapes,
  retries, cost, refusal and max-token handling), not against the real services. If a live call
  misbehaves, the run degrades to the rules-only review and says so in the PR summary.
- **Platform:** built and tested on Windows 11 with Python 3.14. Linux and Python 3.11 are expected to
  work (stdlib only; syntax checked as 3.11, including the 3.12-only f-string and lazy-annotation
  forms that check misses; the one 3.11-only code branch is exercised by a test; every git call pins
  its own config; POSIX code paths for process groups) but were not run.
