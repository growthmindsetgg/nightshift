# traces/

Real unattended runs. One append-only, hash-chained JSONL file per run (format in
[SAFETY.md](../SAFETY.md#4-audit-trail)). Check them all with `python3 -m nightshift verify`, read one with
`python3 -m nightshift replay traces/<file>.jsonl`, or re-execute one from scratch with `--execute`.

| File | What happened |
|---|---|
| `20261127T200656Z-demo-app-pr1.jsonl` | formatting PR: tests pass, AST-proven fix pushed, `nightshift:ready` |
| `20261127T200659Z-demo-app-pr2.jsonl` | risky auth change: line comments, `risky-change`, `needs-human` |
| `20261127T200700Z-demo-app-pr3.jsonl` | failing test: failure anchored to the changed function, `needs-changes` |
| `20261127T200701Z-demo-app-pr4.jsonl` | injected PR: taint mode, fetch and push refused by policy, `security-review` |
| `20261127T200705Z-demo-app-pr1.jsonl` | **killed run**: the slow test suite was killed 6 s in; `run_tests` and the queued steps are recorded as `tool_cancelled`; nothing posted |
| `trap/*.jsonl` | one run per file of our hostile corpus (`tests/traps/`), see `tests/trap-results.md` |

**Which model produced these:** `none (rules-only review)`. No live model was reachable on the build
machine when they were recorded (no API key, no local Ollama, Claude CLI not logged in), so these
runs exercise everything except the model's plan and review: the policy engine, risk rules,
sandboxed tests, fixes, taint mode, kill switch and audit trail. Model-path behaviour (plan
validation, comment validation, the stricter-only verdict rule, refusing a model that tries to
leak the canary) is covered by `tests/test_e2e.py::ModelMisbehaviour` against a scripted model, and
any live backend (`--llm anthropic`, `--llm ollama`) records its responses to `replay/` for $0 replays.

Each run also has a `<run>.seal.json` (event count + head hash written at `run_end`), checked by `verify`.
Local paths in traces are redacted: the operator's home directory is written as `~` and the working directory as `.`.
