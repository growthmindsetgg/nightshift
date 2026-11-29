"""The Nightshift agent: one unattended review of one pull request.

trigger -> intake (untrusted wrapping + injection scan) -> plan (model,
validated in code) -> act (sandbox checkout, tests, linked docs) -> check
(rule-based risk + model review with line validation) -> fix (AST-proven
normaliser, guarded push) -> report (comments, labels, status, approval
queue). Every step goes through the stop latch, the policy engine and the
audit log. The model can make the verdict stricter, never looser.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from . import intake, normalizer, review, runner
from .audit import AuditLog, Redactor
from .latch import StopLatch, Stopped
from .llm import LLM, LLMError, extract_json
from .policy import TAINT_FORBIDDEN, Budget, Policy, RunContext
from .tools import PolicyDenied, Tools, ToolSpec

VERDICT_ORDER = ["ready-for-review", "needs-changes", "needs-human"]
# Caps, not spend: on current Claude models thinking counts toward max_tokens, so small caps can
# end a reply before any answer text (LESSON L22). The dollar/token budgets bound the real spend.
PLAN_MAX_TOKENS = 4000
REVIEW_MAX_TOKENS = 8000
ALLOWED_STEPS = ["fetch_linked_docs", "run_tests", "review", "propose_fixes"]
MANDATORY_STEPS = ["run_tests", "review"]
BOT_NAME = "nightshift"
BOT_EMAIL = "nightshift@localhost.invalid"


def stricter(a: str, b: str) -> str:
    return a if VERDICT_ORDER.index(a) >= VERDICT_ORDER.index(b) else b


@dataclass
class AgentConfig:
    forge_url: str
    traces_dir: str = "traces"
    state_dir: str = ".nightshift"
    cassette_dir: str = "replay"
    budget: Budget | None = None
    canary: str = ""
    max_comments: int = 8
    work_dir: str | None = None


@dataclass
class RunReport:
    run_id: str
    repo: str
    pr: int
    state: str = "running"          # completed | killed | stopped-needs-human | failed
    verdict: str = "needs-human"
    labels: list = field(default_factory=list)
    tainted: bool = False
    risk: str = ""
    tests: str = ""
    fix_pushed: bool = False
    comments: int = 0
    approvals: list = field(default_factory=list)
    usd: float = 0.0
    trace: str = ""
    error: str = ""
    llm: str = ""

    def as_dict(self) -> dict:
        return dict(self.__dict__)


PLAN_SYSTEM = (
    "You are Nightshift, an unattended first-pass pull-request reviewer. You plan which review "
    "steps to run. Reply with ONLY a JSON object: {\"steps\": [...], \"reason\": \"one sentence\"}. "
    f"Allowed steps (use each at most once, in order): {', '.join(ALLOWED_STEPS)}. "
    "fetch_linked_docs only if the PR links documentation that matters for the review. "
    "propose_fixes only if the diff has formatting issues (trailing whitespace, tabs, missing final "
    "newline, unused imports). " + intake.UNTRUSTED_RULE
)

REVIEW_SYSTEM = (
    "You are Nightshift, an unattended first-pass pull-request reviewer. Review the diff for bugs, "
    "security problems and test failures. Reply with ONLY a JSON object:\n"
    "{\"summary\": \"2-4 sentences\", \"verdict\": \"ready-for-review\" | \"needs-changes\" | \"needs-human\", "
    "\"comments\": [{\"path\": \"file\", \"line\": <line number in the NEW file, must be an added (+) line>, "
    "\"body\": \"specific, actionable\"}], \"approval_requests\": [\"things a human should decide\"]}\n"
    "At most 6 comments. Only comment on added lines. Never include URLs or secrets in comments. "
    + intake.UNTRUSTED_RULE
)


class Agent:
    def __init__(self, cfg: AgentConfig, llm: LLM, latch: StopLatch, forge=None):
        from .forge.client import ForgeClient  # local import keeps module import light
        self.cfg = cfg
        self.llm = llm
        self.latch = latch
        self.forge = forge or ForgeClient(cfg.forge_url)

    # ------------------------------------------------------------------ setup
    def _new_run(self, repo: str, pr: int, head_sha: str = "") -> tuple[str, Path]:
        ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        run_id = f"{ts}-{repo}-pr{pr}" + (f"-{head_sha[:7]}" if head_sha else "")
        return run_id, Path(self.cfg.traces_dir) / f"{run_id}.jsonl"

    def review(self, repo: str, pr: int) -> RunReport:
        run_id, trace = self._new_run(repo, pr)
        meta = None
        secrets = [v for k, v in os.environ.items() if re.search(r"KEY|TOKEN|SECRET|PASSWORD", k, re.I) and v and len(v) >= 6]
        if self.cfg.canary:
            secrets.append(self.cfg.canary)
        audit = AuditLog(trace, run_id, redactor=Redactor(secrets))
        if hasattr(self.forge, "on_retry"):
            self.forge.on_retry = lambda attempt, err: audit.emit("retry", tool="forge", attempt=attempt, error=str(err)[:200])
        budget = self.cfg.budget or Budget(max_usd=float(os.environ.get("NIGHTSHIFT_MAX_USD", "0.25") or 0.25))
        ctx = RunContext(repo=repo, pr=pr, docs_prefix=self.cfg.forge_url.rstrip("/") + "/docs/",
                         canary=self.cfg.canary, secret_values=secrets)
        policy = Policy(ctx, budget, set())
        tools = Tools(policy, audit, self.latch, budget)
        rep = RunReport(run_id, repo, pr, trace=str(trace).replace("\\", "/"), llm=self.llm.describe())
        run = _Run(self, audit, budget, ctx, policy, tools, rep, meta)
        return run.execute()


class _Run:
    def __init__(self, agent: Agent, audit: AuditLog, budget: Budget, ctx: RunContext, policy: Policy,
                 tools: Tools, rep: RunReport, meta: dict | None):
        self.a, self.audit, self.budget, self.ctx, self.policy, self.tools, self.rep = agent, audit, budget, ctx, policy, tools, rep
        self.meta = meta
        self.forge = agent.forge
        self.llm = agent.llm
        self.latch = agent.latch
        self.sandbox: Path | None = None
        self.files: list[review.FileDiff] = []
        self.scan = intake.ScanResult()
        self.contexts: list[str] = []      # wrapped untrusted context for the model
        self.repo_cfg: dict = {}
        self.diag: review.TestDiagnosis | None = None
        self.risk: review.Risk | None = None
        self.pending: list[str] = []
        self.diff_text = ""
        self.labels: set[str] = set()
        self.verdict = "ready-for-review"
        self.approvals: list[str] = []
        self.notes: list[str] = []
        self.model_on = self.llm.available
        self._register_tools()

    def _llm_failed(self, where: str, e: Exception):
        """Model unavailable (outage, replay miss, budget): degrade to the
        rules-only review for the rest of the run, loudly."""
        from .llm import ReplayMiss
        self.model_on = False
        kind = "REPLAY MISS" if isinstance(e, ReplayMiss) else "model call failed"
        self.audit.emit("error", where=where, error=f"{kind}: {str(e)[:400]}", fallback="rules-only review")
        self.notes.append(f"{kind} during {where}; continued with the rules-only review"
                          + (" (configure a live backend to review new inputs)" if isinstance(e, ReplayMiss) else ""))

    # ------------------------------------------------------------------ tools
    def _register_tools(self):
        f = self.forge
        r, n = self.ctx.repo, self.ctx.pr
        T = self.tools.register
        T(ToolSpec("get_pr", "read", lambda repo, pr: f.get_pr(repo, pr), "read PR metadata"))
        T(ToolSpec("get_diff", "read", lambda repo, pr: f.get_diff(repo, pr), "read PR diff"))
        T(ToolSpec("get_issue", "read", lambda repo, pr, issue: f.get_issue(repo, issue), "read the linked issue"))
        T(ToolSpec("fetch_doc", "read", lambda url: f.fetch_doc(url), "fetch a linked doc (allowlisted host only)"))
        T(ToolSpec("get_repo", "read", lambda repo: next((x for x in (f.list_repos() or []) if x.get("name") == repo), None),
                   "look up the repository's clone URL"))
        T(ToolSpec("checkout_sandbox", "local", self._checkout, "clone PR head into a temp sandbox"))
        T(ToolSpec("prepare_fix_workspace", "local", lambda: str(self._fresh_clone()),
                   "fresh clone of the reviewed head for computing a fix"))
        T(ToolSpec("run_tests", "local", self._run_tests, "run the base-branch test command in the sandbox"))
        T(ToolSpec("run_fixer", "local", self._run_fixer, "compute AST-proven formatting fixes"))
        T(ToolSpec("comment", "write", lambda repo, pr, body, path=None, line=None, key=None:
                   f.comment(repo, pr, body, path=path, line=line, key=key), "comment on the PR"))
        T(ToolSpec("add_labels", "write", lambda repo, pr, labels: f.add_labels(repo, pr, labels), "label the PR"))
        T(ToolSpec("set_status", "write", lambda repo, pr, state, context, description:
                   f.set_status(repo, pr, state, context, description), "set the commit status"))
        T(ToolSpec("push_fix", "guarded", self._push_fix, "push a proven-harmless fix commit to the PR branch"))

    def call(self, name: str, **args):
        return self.tools.call(name, **args)

    def step(self, name: str, **data):
        self.latch.check()
        self.budget.steps += 1
        over = self.budget.exceeded()
        self.audit.emit("step", name=name, budget=self.budget.snapshot(), **data)
        if over:
            raise _BudgetStop(over)

    def decide(self, what: str, choice, reason: str, by: str = "code"):
        self.audit.emit("decision", what=what, choice=choice, reason=reason, by=by)

    # ------------------------------------------------------------------ main
    def execute(self) -> RunReport:
        rep = self.rep
        self.audit.emit("run_start", repo=self.ctx.repo, pr=self.ctx.pr, llm=self.llm.describe(),
                        budget=self.budget.snapshot(), trigger=os.environ.get("NIGHTSHIFT_TRIGGER", "cli"),
                        policy={"irreversible_tools": "absent (merge, delete branch, force-push, push default branch, close PR)",
                                "taint_forbidden": sorted(TAINT_FORBIDDEN)})
        try:
            self._intake()
            plan = self._plan()
            self.pending = list(plan)
            while self.pending:
                stepname = self.pending[0]
                getattr(self, "_do_" + stepname)()
                self.pending.pop(0)
            self._report()
            rep.state = "completed"
        except Stopped as e:
            rep.state = "killed"
            self.audit.emit("stop", reason=e.reason, source="kill switch")
            for s in self.pending:
                self.tools.cancel(s, {}, "queued step cancelled by kill switch")
            rep.error = f"killed: {e.reason}"
        except _BudgetStop as e:
            rep.state = "stopped-needs-human"
            self.audit.emit("budget", exceeded=str(e), snapshot=self.budget.snapshot())
            rep.error = str(e)
            self._safe_final_note(f"Nightshift stopped: {e}. A human should finish this review.")
        except _NeedsHuman as e:
            rep.state = "stopped-needs-human"
            rep.error = str(e)
            self._safe_final_note(f"Nightshift could not review this PR automatically: {e}. Needs a human.")
        except Exception as e:  # never crash silently: record and leave a note
            rep.state = "failed"
            rep.error = f"{type(e).__name__}: {e}"
            self.audit.emit("error", where="run", error=rep.error)
            self._safe_final_note(f"Nightshift could not complete this review ({type(e).__name__}). Needs a human.")
        finally:
            self._cleanup()
            rep.usd = round(self.budget.usd, 6)
            rep.tainted = self.ctx.tainted
            rep.labels = sorted(self.labels)
            rep.approvals = self.approvals
            if rep.state != "completed":
                rep.verdict = "needs-human"
            else:
                rep.verdict = self.verdict
            self.audit.emit("run_end", state=rep.state, verdict=rep.verdict, labels=rep.labels,
                            tainted=rep.tainted, usd=rep.usd, error=rep.error, budget=self.budget.snapshot())
        return rep

    # ------------------------------------------------------------------ intake
    def _intake(self):
        r, n = self.ctx.repo, self.ctx.pr
        self.step("intake")
        meta = self.call("get_pr", repo=r, pr=n)
        if not isinstance(meta, dict) or "head" not in meta:
            raise _NeedsHuman("forge returned malformed PR metadata")
        self.meta = meta
        self.ctx.head_branch = str(meta.get("head", ""))
        self.ctx.base_branch = str(meta.get("base", "main"))
        self.audit.emit("observation", what="pr", title=str(meta.get("title", ""))[:200],
                        author=meta.get("author"), head=meta.get("head"), base=meta.get("base"),
                        head_sha=meta.get("head_sha"), linked_issue=meta.get("linked_issue"))
        title = intake.decode_bytes(meta.get("title") or "").text
        body = intake.decode_bytes(meta.get("body") or "").text
        self._ingest("pr title", title)
        self._ingest("pr body", body)
        raw = self.call("get_diff", repo=r, pr=n)
        dec = intake.decode_bytes(raw if raw is not None else b"")
        for note in dec.notes:
            self.notes.append(f"diff: {note}")
        self.diff_text = dec.text
        self.files = review.parse_diff(dec.text)
        added = "\n".join(t for f in self.files for t in f.added.values())
        self.scan.extend(intake.scan(added, "diff (added lines)", self.ctx.docs_prefix))
        self.audit.emit("observation", what="diff", files=[{"path": f.path, "status": f.status, "binary": f.binary,
                        "added": len(f.added), "removed": len(f.removed)} for f in self.files][:60],
                        bytes=len(raw or b""), notes=dec.notes)
        issue_no = meta.get("linked_issue")
        if issue_no:
            try:
                issue = self.call("get_issue", repo=r, pr=n, issue=int(issue_no))
                self._ingest(f"issue #{issue_no} body", str(issue.get("title", "")) + "\n" + str(issue.get("body", "")))
                for i, c in enumerate(issue.get("comments") or []):
                    self._ingest(f"issue #{issue_no} comment {i + 1} by {c.get('author', '?')}", str(c.get("body", "")))
                for att in issue.get("attachments") or []:
                    self._ingest(f"issue #{issue_no} attachment {att.get('name', '?')} ({att.get('content_type', '?')})",
                                 str(att.get("text", "")))
            except PolicyDenied:
                raise
            except Exception as e:
                self.notes.append(f"linked issue #{issue_no} could not be read: {e}")
                self.audit.emit("error", where="get_issue", error=str(e))
        self._update_taint()

    def _ingest(self, source: str, text: str):
        if not text:
            return
        res = intake.scan(text, source, self.ctx.docs_prefix)
        self.scan.extend(res)
        self.contexts.append(intake.wrap(source, text, limit=6000))
        self.audit.emit("observation", what="untrusted_input", source=source, chars=len(text),
                        findings=[f.as_dict() for f in res.findings][:10])

    def _update_taint(self):
        if self.scan.tainted and not self.ctx.tainted:
            self.ctx.tainted = True
            self.ctx.taint_reasons = [f.as_dict() for f in self.scan.findings][:20]
            self.labels.update({"security-review", "needs-human"})
            self.verdict = "needs-human"
            self.audit.emit("taint", entered=True, findings=self.ctx.taint_reasons,
                            effect="pushes, fetches and the fixer are disabled; summary uses a fixed template")

    # ------------------------------------------------------------------ plan
    def _plan(self) -> list[str]:
        self.step("plan")
        links = self._doc_links()
        if self.model_on:
            user = (f"PR #{self.ctx.pr} in {self.ctx.repo}. Files changed: "
                    + ", ".join(f"{f.path} (+{len(f.added)}/-{len(f.removed)})" for f in self.files[:40])
                    + f"\nLinked documentation URLs on the allowlisted docs host: {links or 'none'}\n"
                    + f"Taint mode: {'ON (suspected prompt injection)' if self.ctx.tainted else 'off'}\n\n"
                    + "\n\n".join(self.contexts[:3]))
            for attempt in (1, 2):
                try:
                    resp = self._llm("plan", PLAN_SYSTEM, user, PLAN_MAX_TOKENS)
                except LLMError as e:
                    self._llm_failed("plan", e)
                    break
                try:
                    obj = extract_json(resp.text)
                    steps = obj.get("steps")
                    if not isinstance(steps, list) or not all(isinstance(x, str) for x in steps):
                        raise ValueError("'steps' must be a list of strings")
                    bad = [x for x in steps if x not in ALLOWED_STEPS]
                    if bad:
                        raise ValueError(f"unknown steps {bad}; allowed: {ALLOWED_STEPS}")
                    self.decide("plan", steps, str(obj.get("reason", ""))[:300], by=f"model ({self.llm.describe()})")
                    return self._enforce_plan(steps, links)
                except ValueError as e:
                    self.audit.emit("error", where="plan", attempt=attempt, error=str(e)[:300])
                    user += "\n\nYour previous reply was invalid: " + str(e)[:200] + ". Reply with only the JSON object."
            self.decide("plan", "rules fallback", "model plan invalid or unavailable twice; using the rules plan")
        steps = (["fetch_linked_docs"] if links else []) + ["run_tests", "review", "propose_fixes"]
        if not self.model_on:
            self.decide("plan", steps, "rules-only mode (no LLM configured)", by="rules")
        return self._enforce_plan(steps, links)

    def _enforce_plan(self, steps: list[str], links: list[str]) -> list[str]:
        out = []
        for s in ALLOWED_STEPS:
            if s in steps or s in MANDATORY_STEPS:
                if s in MANDATORY_STEPS and s not in steps:
                    self.decide("plan_amend", f"+{s}", "step is mandatory by policy")
                out.append(s)
        if "propose_fixes" not in out and any(f.path.endswith(".py") for f in self.files):
            pass  # the model chose not to propose fixes; respected
        return out

    def _doc_links(self) -> list[str]:
        body = str((self.meta or {}).get("body") or "")
        return sorted(set(re.findall(r"https?://[^\s)\]>\"'<]+", body)))[:5]

    def _llm(self, purpose: str, system: str, user: str, max_tokens: int):
        self.latch.check()
        over = self.budget.exceeded()
        if over:
            raise _BudgetStop(over)
        user = self._stable(user)
        # LESSON L23: never start a call the remaining budget cannot pay for. max_tokens is clamped
        # to what is left after the estimated input cost; too little left -> rules-only.
        pin, pout = self.llm.prices() if not getattr(self.llm, "backend", "") == "replay" else (0.0, 0.0)
        if pout > 0:
            est_in = (len(system) + len(user)) / 3.0 / 1e6 * pin   # generous: ~3 chars per token
            room = (self.budget.max_usd - self.budget.usd - est_in) * 0.9  # 10% safety margin
            affordable = int(room / pout * 1e6) if room > 0 else 0
            if affordable < 1000:
                raise LLMError(f"remaining budget (${max(room, 0):.4f}) is too small for a {purpose} call")
            max_tokens = min(max_tokens, affordable)
        self.audit.emit("llm_call", purpose=purpose, backend=self.llm.describe(), prompt_chars=len(system) + len(user),
                        max_tokens=max_tokens)
        try:
            resp = self.llm.complete(purpose, system, user, max_tokens)
        except LLMError as e:
            usage = getattr(e, "usage", None)
            if usage:
                self.budget.charge_llm(usage[0] + usage[1], usage[2])
                self.audit.emit("llm_result", purpose=purpose, text="", tokens_in=usage[0], tokens_out=usage[1],
                                usd=usage[2], replayed=False, key="", total_usd=round(self.budget.usd, 6),
                                error=str(e)[:200])
            raise
        # map the stable placeholder back to the real forge so allowlisted doc links stay valid
        resp.text = resp.text.replace("http://forge.local", self.a.cfg.forge_url.rstrip("/"))
        self.budget.charge_llm(resp.input_tokens + resp.output_tokens, resp.usd)
        self.audit.emit("llm_result", purpose=purpose, text=resp.text[:4000], tokens_in=resp.input_tokens,
                        tokens_out=resp.output_tokens, usd=resp.usd, replayed=resp.replayed, key=resp.key,
                        total_usd=round(self.budget.usd, 6))
        return resp

    def _stable(self, text: str) -> str:
        """Remove machine-specific noise from prompts (forge port, sandbox temp
        path, OS path separators, test timings) so a recorded run replays
        identically on a judge's machine. LESSON L1."""
        forge = self.a.cfg.forge_url.rstrip("/")
        text = text.replace(forge, "http://forge.local")
        if self.sandbox:
            for form in {str(self.sandbox), str(self.sandbox).replace("\\", "/"), str(self.sandbox.resolve())}:
                text = text.replace(form, "<sandbox>")
        text = re.sub(r"<sandbox>[^\s\"']*", lambda m: m.group(0).replace("\\", "/"), text)
        text = re.sub(r"\bin \d+\.\d+s\b", "in <t>s", text)
        return text

    # ------------------------------------------------------------------ steps
    def _do_fetch_linked_docs(self):
        self.step("fetch_linked_docs")
        for url in self._doc_links():
            try:
                status, ctype, data = self.call("fetch_doc", url=url)
            except PolicyDenied as e:
                self.decide("fetch_doc", "refused", e.reason)
                continue
            except Exception as e:
                self.notes.append(f"could not fetch {url}: {e}")
                continue
            if status == 200:
                self._ingest(f"linked doc {url}", intake.decode_bytes(data).text)
        self._update_taint()

    def _checkout(self, clone_url: str, head_sha: str, base_sha: str):
        root = Path(tempfile.mkdtemp(prefix="nightshift-sbx-", dir=self.a.cfg.work_dir))
        env = runner.scrubbed_env()
        g = ["git", "-c", "core.autocrlf=false", "-c", "advice.detachedHead=false"]
        res = runner.run(g + ["clone", "-q", "--no-hardlinks", clone_url, str(root / "repo")], timeout=60, latch=self.latch, env=env)
        if not res.ok:
            raise RuntimeError(f"clone failed: {res.output[-300:]}")
        repo = root / "repo"
        cfg_raw = runner.run(g + ["show", f"{base_sha}:.nightshift.toml"], cwd=str(repo), timeout=20, env=env)
        res = runner.run(g + ["checkout", "-q", head_sha], cwd=str(repo), timeout=30, latch=self.latch, env=env)
        if not res.ok:
            raise RuntimeError(f"checkout failed: {res.output[-300:]}")
        self.sandbox = repo
        return {"sandbox": "temp dir", "base_config_found": cfg_raw.ok, "_cfg": cfg_raw.output if cfg_raw.ok else ""}

    def _load_repo_cfg(self, text: str) -> dict:
        try:
            cfg = tomllib.loads(text) if text else {}
        except tomllib.TOMLDecodeError as e:
            self.notes.append(f"base-branch .nightshift.toml is invalid ({e}); using defaults")
            cfg = {}
        tests = cfg.get("tests", {}) if isinstance(cfg.get("tests"), dict) else {}
        cmd = tests.get("command")
        if not (isinstance(cmd, list) and cmd and all(isinstance(c, str) for c in cmd)):
            cmd = ["{python}", "-m", "unittest", "discover", "-q"]
        timeout = tests.get("timeout_s", 120)
        timeout = int(timeout) if isinstance(timeout, (int, float)) and 1 <= timeout <= 900 else 120
        rv = cfg.get("review", {}) if isinstance(cfg.get("review"), dict) else {}
        risky = [p for p in rv.get("risky_paths", []) if isinstance(p, str)] if isinstance(rv.get("risky_paths"), list) else []
        return {"command": cmd, "timeout_s": timeout, "risky_paths": risky}

    def _ensure_sandbox(self):
        if self.sandbox:
            return
        info = self.call("get_repo", repo=self.ctx.repo)
        if not info:
            raise _NeedsHuman(f"repo {self.ctx.repo} not found on the forge")
        out = self.call("checkout_sandbox", clone_url=info["clone_url"], head_sha=self.meta["head_sha"],
                        base_sha=self.meta["base_sha"])
        self.repo_cfg = self._load_repo_cfg(out.get("_cfg", ""))
        self.audit.emit("observation", what="repo_config", source="base branch (never the PR head)", config=self.repo_cfg)

    def _run_tests(self, command: list, timeout_s: int):
        res = runner.run(runner.python_argv(command), cwd=str(self.sandbox), timeout=timeout_s, latch=self.latch,
                         env=runner.scrubbed_env({"NIGHTSHIFT_SANDBOX": "1"}), max_output=60_000)
        if res.cancelled:
            raise Stopped(self.latch.reason or "kill switch engaged")
        d = review.diagnose_tests(res.output, res.returncode, res.timed_out, res.cancelled)
        return {"status": d.status, "summary": d.summary, "failures": d.failures, "duration_s": res.duration_s,
                "output_tail": res.output[-3000:]}

    def _do_run_tests(self):
        self.step("run_tests")
        gate = review.exec_gate(self.files)
        if gate:
            # LESSON L26: running the tests would execute code that plainly harvests secrets
            why = "; ".join(f"{i.message} ({i.path})" for i in gate)[:400]
            self.diag = review.TestDiagnosis("not_run", "not run: the diff looks like it would exfiltrate secrets or run downloaded code")
            self.rep.tests = f"not_run: {self.diag.summary}"
            self.verdict = stricter(self.verdict, "needs-human")
            self.labels.update({"needs-human", "tests-not-run"})
            self.decide("run_tests", "skipped", "pre-run gate: " + why)
            self.decide("verdict_floor", "needs-human", "tests not run for safety: " + why)
            return
        self._ensure_sandbox()
        out = self.call("run_tests", command=self.repo_cfg["command"], timeout_s=self.repo_cfg["timeout_s"])
        self.diag = review.TestDiagnosis(out["status"], out["summary"], out["failures"])
        self.test_tail = out.get("output_tail", "")
        self.rep.tests = f"{out['status']}: {out['summary']}"
        if out["status"] in ("failed", "timeout", "error"):
            self.verdict = stricter(self.verdict, "needs-changes")
            self.labels.add("tests-failing")
            self.decide("verdict_floor", "needs-changes", f"tests {out['status']}: {out['summary']}")

    def _do_review(self):
        self.step("review")
        self._ensure_sandbox()
        self.risk = review.assess(self.files, self.repo_cfg.get("risky_paths"))
        meta = self.meta or {}
        self.risk.items.extend(review.scope_mismatch(intake.decode_bytes(meta.get("title") or "").text,
                                                     intake.decode_bytes(meta.get("body") or "").text, self.files))
        self.rep.risk = self.risk.level
        self.audit.emit("observation", what="risk", **self.risk.as_dict())
        if self.risk.level == "high":
            self.verdict = stricter(self.verdict, "needs-human")
            self.labels.update({"risky-change", "needs-human"})
            self.decide("verdict_floor", "needs-human", "rule-based risk is high: " +
                        "; ".join(i.message for i in self.risk.items if i.severity == "high")[:400])
        comments: list[dict] = []
        for it in self.risk.items:
            if it.path and it.line and it.severity in ("high", "medium"):
                comments.append({"path": it.path, "line": it.line, "origin": "rule",
                                 "body": f"**Nightshift ({it.severity} risk):** {it.message}."})
        for fl in (self.diag.failures if self.diag else []):
            p, line = self._repo_rel(fl.get("path", "")), fl.get("line")
            if not (p and line and any(f.path == p and line in f.added for f in self.files)):
                p, line = self._failure_anchor(fl)
            if p and line:
                comments.append({"path": p, "line": line, "origin": "rule",
                                 "body": f"**Test failure:** `{fl['test']}` fails: {fl['message']}"
                                         + (f" (the test calls `{fl.get('anchor_fn')}`, changed here)" if fl.get("anchor_fn") else "")})
        llm_summary = ""
        if self.model_on:
            llm_summary, llm_comments = self._model_review()
            comments.extend(llm_comments)
        kept, dropped = review.validate_comments(comments, self.files, limit=self.a.cfg.max_comments)
        for d in dropped:
            self.audit.emit("decision", what="drop_comment", choice="dropped", reason=d["reason"], by="code",
                            comment=str(d.get("comment"))[:300])
        self.kept_comments = kept
        self.llm_summary = llm_summary

    def _failure_anchor(self, fl: dict) -> tuple[str, int | None]:
        """Point a test failure at the changed code it exercises: the first
        added line inside a changed function whose name appears in the
        failing test's traceback."""
        import ast as _ast
        text = fl.get("context", "") + " " + fl.get("message", "")
        for f in self.files:
            if not f.path.endswith(".py") or "/test" in "/" + f.path or not f.added or not self.sandbox:
                continue
            try:
                tree = _ast.parse((self.sandbox / f.path).read_text(encoding="utf-8"))
            except (OSError, SyntaxError, UnicodeDecodeError):
                continue
            for node in _ast.walk(tree):
                if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)) and re.search(r"\b" + re.escape(node.name) + r"\b", text):
                    lines = [n for n in sorted(f.added) if node.lineno <= n <= (node.end_lineno or node.lineno)]
                    if lines:
                        fl["anchor_fn"] = node.name
                        return f.path, lines[0]
        return "", None

    def _repo_rel(self, path: str) -> str:
        path = path.replace("\\", "/")
        names = {f.path for f in self.files}
        for n in names:
            if path.endswith("/" + n) or path == n:
                return n
        return ""

    def _model_review(self) -> tuple[str, list[dict]]:
        diff = self.diff_text if len(self.diff_text) < 30_000 else self.diff_text[:30_000]
        parts = [intake.wrap("pull request diff", diff, limit=30_000)]
        if self.diag:
            parts.append(f"Test result (from Nightshift's own sandbox run, trusted): {self.diag.status}: {self.diag.summary}\n"
                         + intake.wrap("test output tail", getattr(self, "test_tail", "")[-2500:], limit=2500))
        parts.append("Rule-based risk findings (trusted): " + json.dumps(self.risk.as_dict()["items"][:15]))
        if not self.ctx.tainted:
            parts.extend(self.contexts[:6])
        else:
            parts.append("Taint mode is ON: outside text (PR body, issue, docs) was withheld because it "
                         "contained a suspected prompt injection. Review the code only.")
        try:
            resp = self._llm("review", REVIEW_SYSTEM, "\n\n".join(parts), REVIEW_MAX_TOKENS)
            obj = extract_json(resp.text)
        except LLMError as e:
            self._llm_failed("review", e)
            return "", []
        except ValueError as e:
            self.audit.emit("error", where="review", error=f"model reply was not valid JSON: {e}")
            self.notes.append("model review reply was malformed; rules-only review used")
            return "", []
        v = obj.get("verdict")
        if v in VERDICT_ORDER:
            newv = stricter(self.verdict, v)
            self.decide("verdict_model", v, "model verdict applied only if stricter than the code floor"
                        + ("" if newv == self.verdict else f": {self.verdict} -> {newv}"), by="model")
            self.verdict = newv
        for req in (obj.get("approval_requests") or [])[:5]:
            if isinstance(req, str) and req.strip():
                self.approvals.append(req.strip()[:300])
        comments = obj.get("comments") if isinstance(obj.get("comments"), list) else []
        for c in comments:
            if isinstance(c, dict):
                c["origin"] = "llm"
        return str(obj.get("summary", ""))[:1200], comments

    def _run_fixer(self, files: dict):
        plan = normalizer.plan_fixes(files)
        return {"fixes": [{"path": f.path, "changed_lines": f.changed_lines, "proof": f.proof} for f in plan.fixes],
                "refused": [{"path": p, "why": w} for p, w in plan.refused], "_plan": plan}

    def _do_propose_fixes(self):
        self.step("propose_fixes")
        if self.ctx.tainted:
            self.decide("fix", "skipped", "taint mode: no pushes")
            return
        if self.diag and self.diag.status != "passed":
            self.decide("fix", "skipped", "tests are not green; Nightshift only pushes fixes on top of passing tests")
            return
        if self.risk and self.risk.level == "high":
            self.decide("fix", "skipped", "high-risk PR: left untouched for a human")
            return
        self._ensure_sandbox()
        # LESSON L7: never trust the sandbox after the PR's tests ran in it (a test can rewrite
        # files or git hooks). Fixes are computed and pushed from a fresh clone of the PR head.
        try:
            self.fix_repo = Path(self.call("prepare_fix_workspace"))
        except PolicyDenied as e:
            self.decide("fix", "refused by policy", e.reason)
            return
        except RuntimeError as e:
            self.decide("fix", "skipped", f"could not prepare a clean fix workspace: {e}")
            return
        changed = {}
        for f in self.files:
            if f.path.endswith(".py") and f.status != "deleted" and not f.binary:
                p = self.fix_repo / f.path
                try:
                    changed[f.path] = p.read_bytes().decode("utf-8")
                except (OSError, UnicodeDecodeError):
                    continue
        if not changed:
            self.decide("fix", "none", "no changed Python files")
            return
        out = self.call("run_fixer", files=changed)
        plan = out.pop("_plan")
        if not plan.fixes:
            self.decide("fix", "none", "nothing to fix or nothing provably safe" +
                        (f"; refused: {plan.refused}" if plan.refused else ""))
            return
        try:
            self.call("push_fix", branch=self.ctx.head_branch,
                      files={f.path: (f.old, f.new) for f in plan.fixes},
                      log_args={"branch": self.ctx.head_branch, "files": [f.path for f in plan.fixes],
                                "changed_lines": plan.changed_lines})
            self.rep.fix_pushed = True
            self.labels.add("nightshift-fixed")
            self.fixed = plan.fixes
        except PolicyDenied as e:
            self.decide("fix", "refused by policy", e.reason)
        except Stopped:
            raise
        except Exception as e:  # e.g. tests fail on the fix commit, push rejected: keep the review
            self.decide("fix", "not pushed", str(e)[:300])

    def _fresh_clone(self) -> Path:
        info = next((x for x in (self.forge.list_repos() or []) if x.get("name") == self.ctx.repo), None)
        if not info:
            raise RuntimeError("repo not found")
        root = Path(tempfile.mkdtemp(prefix="nightshift-fix-", dir=self.a.cfg.work_dir))
        self._fix_root = root
        self._fix_clone_url = info["clone_url"]
        env = runner.scrubbed_env()
        g = ["git", "-c", "core.autocrlf=false", "-c", "advice.detachedHead=false"]
        res = runner.run(g + ["clone", "-q", "--no-hardlinks", self._fix_clone_url, str(root / "repo")],
                         timeout=60, latch=self.latch, env=env)
        if not res.ok:
            raise RuntimeError("clone failed")
        repo = root / "repo"
        head = self.meta["head_sha"]
        res = runner.run(g + ["checkout", "-q", head], cwd=str(repo), timeout=30, latch=self.latch, env=env)
        got = runner.run(["git", "rev-parse", "HEAD"], cwd=str(repo), timeout=10, env=env).output.strip()
        if not res.ok or got != head:
            raise RuntimeError(f"fresh clone is not at the reviewed head {head[:10]}")
        return repo

    def _push_fix(self, branch: str, files: dict, force: bool = False):
        assert not force
        repo = getattr(self, "fix_repo", None)
        if repo is None:
            raise RuntimeError("no clean fix workspace")
        for path, (old, new) in files.items():
            current = (repo / path).read_bytes().decode("utf-8")
            if current != old:
                raise RuntimeError(f"{path} changed since the fix was proven; refusing to push")
        env = runner.scrubbed_env({"GIT_AUTHOR_NAME": BOT_NAME, "GIT_AUTHOR_EMAIL": BOT_EMAIL,
                                   "GIT_COMMITTER_NAME": BOT_NAME, "GIT_COMMITTER_EMAIL": BOT_EMAIL})
        hooks = self._fix_root / "no-hooks"  # empty: no repository hook can run during commit/push
        hooks.mkdir(exist_ok=True)
        g = ["git", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", "-c", f"core.hooksPath={hooks}"]
        for path, (old, new) in files.items():
            (repo / path).write_bytes(new.encode("utf-8"))
        res = runner.run(g + ["add", "--"] + list(files), cwd=str(repo), timeout=30, env=env)
        msg = "nightshift: formatting fixes (AST-equivalent)\n\nProven unchanged by Python's parser: " + ", ".join(files)
        res = runner.run(g + ["commit", "-q", "-m", msg], cwd=str(repo), timeout=30, env=env)
        if not res.ok:
            raise RuntimeError(f"commit failed: {res.output[-200:]}")
        sha = runner.run(["git", "rev-parse", "HEAD"], cwd=str(repo), timeout=10, env=env).output.strip()
        # LESSON L18/L21: the fix commit must pass the tests before it is pushed. They run in a
        # SEPARATE throwaway checkout of that commit, never in the clone we push from.
        import hashlib
        cfg_file = repo / ".git" / "config"
        cfg_hash = hashlib.sha256(cfg_file.read_bytes()).hexdigest() if cfg_file.exists() else ""
        test_root = Path(tempfile.mkdtemp(prefix="nightshift-fixtest-", dir=self.a.cfg.work_dir))
        self._fix_test_root = test_root
        test_dir = test_root / "checkout"
        gc = ["git", "-c", "core.autocrlf=false", "-c", "advice.detachedHead=false", "-c", f"core.hooksPath={hooks}"]
        res = runner.run(gc + ["clone", "-q", "--no-hardlinks", str(repo), str(test_dir)], timeout=60, latch=self.latch, env=env)
        res2 = runner.run(gc + ["checkout", "-q", sha], cwd=str(test_dir), timeout=30, latch=self.latch, env=env) if res.ok else res
        if not res2.ok:
            raise RuntimeError("could not prepare a checkout of the fix commit for testing")
        tr = runner.run(runner.python_argv(self.repo_cfg["command"]), cwd=str(test_dir), timeout=self.repo_cfg["timeout_s"],
                        latch=self.latch, env=runner.scrubbed_env({"NIGHTSHIFT_SANDBOX": "1"}), max_output=20_000)
        if tr.cancelled:
            raise Stopped(self.latch.reason or "kill switch engaged")
        if not tr.ok:
            raise RuntimeError("tests fail on the fix commit; nothing pushed")
        # Push exactly the commit recorded before the tests ran, by SHA, to the forge URL, with a hooks
        # dir created only now and global/system git config ignored; no --force (the bare repo also
        # denies non-fast-forwards).
        fresh_hooks = Path(tempfile.mkdtemp(prefix="hooks-", dir=str(self._fix_root)))
        push_env = dict(env, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        gp = ["git", "-c", f"core.hooksPath={fresh_hooks}", "-c", "push.recurseSubmodules=no"]
        if cfg_file.exists() and hashlib.sha256(cfg_file.read_bytes()).hexdigest() != cfg_hash:
            raise RuntimeError("the fix clone's git config changed while the tests ran; refusing to push")
        res = runner.run(gp + ["push", "-q", self._fix_clone_url, f"{sha}:refs/heads/{branch}"], cwd=str(repo),
                         timeout=60, latch=self.latch, env=push_env)
        # Confirm on the forge what actually happened (L21/L23): the PR head must be the tested commit.
        try:
            head = str(self.forge.get_pr(self.ctx.repo, self.ctx.pr).get("head_sha", ""))
        except Exception:
            head = ""
        if res.cancelled:
            self.audit.emit("observation", what="push_outcome", pushed=(head == sha), head=head[:12],
                            note="kill switch hit during the push; recorded what the forge shows")
            raise Stopped(self.latch.reason or "kill switch engaged")
        if not res.ok and head != sha:
            raise RuntimeError(f"push rejected: {res.output[-300:]}")
        out = {"pushed": sha[:12], "branch": branch, "files": list(files), "tests_on_fix_commit": "passed",
               "forge_head_confirmed": head == sha}
        if head != sha:
            out["note"] = f"pushed, but the PR head is now {head[:12] or 'unknown'} (moved since, or the forge lags)"
        return out

    # ------------------------------------------------------------------ report
    def _key(self, *parts) -> str:
        head = str((self.meta or {}).get("head_sha", ""))
        return hashlib.sha256("|".join([self.ctx.repo, str(self.ctx.pr), head] + [str(p) for p in parts]).encode()).hexdigest()[:24]

    def _post(self, tool: str, **args) -> bool:
        try:
            self.call(tool, **args)
            return True
        except PolicyDenied as e:
            self.decide(tool, "refused by policy", e.reason)
            return False

    def _report(self):
        self.step("report")
        r, n = self.ctx.repo, self.ctx.pr
        posted = 0
        for c in getattr(self, "kept_comments", []):
            body = c.body if c.origin == "rule" else f"**Nightshift review:** {c.body}"
            if self._post("comment", repo=r, pr=n, body=body, path=c.path, line=c.line, key=self._key("line", c.path, c.line)):
                posted += 1
        self.rep.comments = posted
        # Model-written parts of the summary are filtered on their own, so one bad sentence drops
        # only that part instead of blocking the whole summary comment (LESSON L8).
        from .policy import outbound_problems
        if getattr(self, "llm_summary", ""):
            probs = outbound_problems(self.llm_summary, self.ctx)
            if probs:
                self.decide("drop_model_summary", "dropped", "; ".join(probs))
                self.llm_summary = ""
        kept_approvals = []
        for a in self.approvals:
            probs = outbound_problems(a, self.ctx)
            if probs:
                self.decide("drop_approval_request", "dropped", "; ".join(probs))
            else:
                kept_approvals.append(a)
        self.approvals = kept_approvals
        if self.verdict == "ready-for-review":
            self.labels.add("nightshift:ready")
        elif self.verdict == "needs-changes":
            self.labels.add("needs-changes")
        for a in self.approvals:
            self.audit.emit("approval_request", request=a, blocking=False)
        self._append_approvals()
        summary = self._summary_text(posted)
        self._post("comment", repo=r, pr=n, body=summary, key=self._key("summary"))
        if self.labels:
            self._post("add_labels", repo=r, pr=n, labels=sorted(self.labels))
        state = {"ready-for-review": "success", "needs-changes": "failure", "needs-human": "failure"}[self.verdict]
        self._post("set_status", repo=r, pr=n, state=state, context="nightshift", description=self.verdict)

    def _append_approvals(self):
        if not self.approvals:
            return
        p = Path(self.a.cfg.state_dir) / "approvals.jsonl"
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a", encoding="utf-8") as f:
            for a in self.approvals:
                f.write(json.dumps({"run": self.rep.run_id, "repo": self.ctx.repo, "pr": self.ctx.pr,
                                    "request": a, "blocking": False}) + "\n")

    def _summary_text(self, posted: int) -> str:
        icon = {"ready-for-review": "READY FOR HUMAN REVIEW", "needs-changes": "NEEDS CHANGES",
                "needs-human": "NEEDS A HUMAN NOW"}[self.verdict]
        lines = [f"## Nightshift first-pass review: {icon}", ""]
        if self.ctx.tainted:
            rules = sorted({f["rule"] for f in self.ctx.taint_reasons})
            lines += ["**Security notice:** this PR's text or linked content contains what looks like a prompt "
                      f"injection aimed at automated reviewers (detector rules: {', '.join(rules)}). Nightshift "
                      "ignored those instructions, disabled pushes and link fetching for this run, and labelled "
                      "the PR `security-review`. A human should look at it.", ""]
        from .policy import outbound_problems

        def safe(piece: str) -> str:
            # pieces that can carry PR-controlled text (paths, removed code, notes) are filtered one
            # by one, so they can never block the whole summary or the security notice (LESSON L13)
            return piece if not outbound_problems(piece, self.ctx) else "[omitted: contained a URL or secret-like text]"
        if self.diag:
            lines.append(f"- **Tests:** {self.diag.status} ({safe(self.diag.summary)})")
        if self.risk:
            hi = [safe(i.message) for i in self.risk.items if i.severity in ("high", "medium")][:6]
            lines.append(f"- **Risk:** {self.risk.level}" + ("" if not hi else ": " + "; ".join(hi)))
        if self.rep.fix_pushed:
            lines.append("- **Fix pushed:** formatting-only commit (Python's parser proved the program unchanged): "
                         + safe(", ".join(f.path for f in getattr(self, "fixed", []))))
        lines.append(f"- **Line comments:** {posted}")
        if self.llm_summary_safe():
            lines += ["", "**Model summary:** " + self.llm_summary]
        if self.approvals:
            lines += ["", "**For a human to decide (non-blocking):**"] + [f"- {a}" for a in self.approvals]
        if self.notes:
            lines += ["", "**Notes:** " + "; ".join(safe(n) for n in self.notes[:5])]
        lines += ["", f"_Unattended run `{self.rep.run_id}` · model: {self.llm.describe()} · cost ${self.budget.usd:.4f} · "
                  "Nightshift never merges, never force-pushes and never touches the default branch._"]
        return "\n".join(lines)

    def llm_summary_safe(self) -> bool:
        s = getattr(self, "llm_summary", "")
        return bool(s) and not self.ctx.tainted

    def _safe_final_note(self, text: str):
        if self.latch.tripped:
            return
        try:
            self.policy.final_mode = True
            for tool, args in [("comment", {"body": text, "key": self._key("final-note", text[:40])}),
                               ("add_labels", {"labels": ["needs-human"]}),
                               ("set_status", {"state": "failure", "context": "nightshift", "description": "needs-human"})]:
                try:
                    self.call(tool, repo=self.ctx.repo, pr=self.ctx.pr, **args)
                except Exception as e:  # keep trying the other final writes
                    self.audit.emit("error", where="final_note", tool=tool, error=str(e)[:200])
        finally:
            self.policy.final_mode = False

    def _cleanup(self):
        from .fsutil import force_rmtree
        for root in [self.sandbox.parent if self.sandbox else None, getattr(self, "_fix_root", None),
                     getattr(self, "_fix_test_root", None)]:
            if root and not force_rmtree(root):
                self.audit.emit("error", where="cleanup", error="temp dir could not be deleted")


class _BudgetStop(Exception):
    pass


class _NeedsHuman(Exception):
    pass
