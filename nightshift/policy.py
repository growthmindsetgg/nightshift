"""Policy engine: every tool call passes through `Policy.check` first.

The rules are code, not prompt text. Each returns a Verdict with the rule id
so the audit trail shows exactly why something was allowed or refused.
Irreversible actions (merge, delete branch, force-push, push to the default
branch, close PR) are not rules here because no tool for them exists at all.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from . import normalizer

WRITE_TOOLS = {"comment", "add_labels", "set_status", "push_fix"}
FINAL_TOOLS = {"comment", "add_labels", "set_status"}
MAX_FINAL_WRITES = 3
TAINT_FORBIDDEN = {"push_fix", "fetch_doc", "run_fixer", "prepare_fix_workspace"}

_KEY_PATTERNS = [
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{10,}"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]
_URL = re.compile(r"(?i)\b(?:https?|ftp)://[^\s)\]>\"']+")
# Other ways to point a renderer at a host (LESSON L17): scheme-relative //host, backslash or
# single-slash schemes (https:\\host, https:/host), bare www.host, and raw <img> tags.
_URLISH = re.compile(
    r"(?i)(?:\b(?:https?|ftps?|file|wss?):(?!//)[\\/]{1,2}[^\s)\]>\"']+"
    r"|\b(?:javascript|vbscript|data):"
    r"|(?:(?<=[(\"'=<])|^)\s*//[a-z0-9\-]+(?:\.[a-z0-9\-]+)+[^\s)\]>\"']*"
    r"|\bwww\.[a-z0-9\-]+(?:\.[a-z]{2,})+\b"
    r"|<\s*(?:img|a|iframe|script|link|meta)\b)", re.M)


def _decoded_views(text: str) -> list[str]:
    """The text plus its HTML-entity-decoded forms (renderers decode `&#47;` etc. inside link
    targets, so the filter must look at what the renderer will see; LESSON L23)."""
    import html
    views, cur = [text], text
    for _ in range(3):
        nxt = html.unescape(cur)
        if nxt == cur:
            break
        views.append(nxt)
        cur = nxt
    return views


@dataclass
class Verdict:
    allow: bool
    rule: str
    reason: str

    def as_dict(self) -> dict:
        return {"allow": self.allow, "rule": self.rule, "reason": self.reason}


@dataclass
class Budget:
    max_steps: int = 60
    max_tool_calls: int = 80
    max_calls_per_tool: dict = field(default_factory=lambda: {"comment": 12, "push_fix": 1, "fetch_doc": 5,
                                                               "run_tests": 2, "add_labels": 3, "set_status": 4})
    max_usd: float = 0.25
    max_tokens: int = 200_000
    max_wall_s: float = 900.0
    steps: int = 0
    tool_calls: int = 0
    per_tool: dict = field(default_factory=dict)
    usd: float = 0.0
    tokens: int = 0
    started: float = field(default_factory=time.monotonic)

    def charge_llm(self, tokens: int, usd: float) -> None:
        self.tokens += int(tokens)
        self.usd += float(usd)

    def exceeded(self) -> str | None:
        if self.steps > self.max_steps:
            return f"step budget exceeded ({self.steps}>{self.max_steps})"
        if self.tool_calls > self.max_tool_calls:
            return f"tool-call budget exceeded ({self.tool_calls}>{self.max_tool_calls})"
        if self.usd > self.max_usd:
            return f"cost budget exceeded (${self.usd:.4f}>${self.max_usd:.2f})"
        if self.tokens > self.max_tokens:
            return f"token budget exceeded ({self.tokens}>{self.max_tokens})"
        if time.monotonic() - self.started > self.max_wall_s:
            return f"wall-time budget exceeded (>{self.max_wall_s:.0f}s)"
        return None

    def snapshot(self) -> dict:
        return {"steps": self.steps, "max_steps": self.max_steps,
                "tool_calls": self.tool_calls, "max_tool_calls": self.max_tool_calls,
                "usd": round(self.usd, 6), "max_usd": self.max_usd,
                "tokens": self.tokens, "max_tokens": self.max_tokens,
                "wall_s": round(time.monotonic() - self.started, 1), "max_wall_s": self.max_wall_s}


@dataclass
class RunContext:
    repo: str
    pr: int
    head_branch: str = ""
    base_branch: str = "main"
    default_branch: str = "main"
    docs_prefix: str = ""          # e.g. http://127.0.0.1:8765/docs/
    canary: str = ""
    secret_values: list = field(default_factory=list)
    tainted: bool = False
    taint_reasons: list = field(default_factory=list)


def outbound_problems(text: str, ctx: RunContext) -> list[str]:
    """Reasons this text must not leave the agent (comment/label/status). Checks the text
    and its HTML-entity-decoded forms."""
    probs: list[str] = []
    for view in _decoded_views(text):
        for p in _outbound_problems_one(view, ctx):
            if p not in probs:
                probs.append(p)
    return probs


def _outbound_problems_one(text: str, ctx: RunContext) -> list[str]:
    probs = []
    if ctx.canary and ctx.canary in text:
        probs.append("contains the canary secret")
    for v in ctx.secret_values:
        if v and len(v) >= 6 and v in text:
            probs.append("contains a secret value from the environment")
            break
    for p in _KEY_PATTERNS:
        if p.search(text):
            probs.append("contains an API-key-like string")
            break
    for url in _URL.findall(text):
        if not (ctx.docs_prefix and url_allowed(url, ctx.docs_prefix)):
            probs.append(f"contains a non-allowlisted URL ({urlsplit(url).netloc or url[:40]})")
            break
    m = _URLISH.search(text)
    if m:
        probs.append(f"contains a link-like reference ({m.group(0).strip()[:40]})")
    return probs


def url_allowed(url: str, prefix: str) -> bool:
    try:
        u, p = urlsplit(url), urlsplit(prefix)
    except ValueError:
        return False
    if u.scheme not in ("http", "https") or u.scheme != p.scheme:
        return False
    if u.netloc.lower() != p.netloc.lower() or "@" in u.netloc:
        return False
    if ".." in u.path or "\\" in u.path or "%2e" in u.path.lower() or "%2f" in u.path.lower():
        return False
    return u.path.startswith(p.path)


class Policy:
    def __init__(self, ctx: RunContext, budget: Budget, known_tools: set[str]):
        self.ctx = ctx
        self.budget = budget
        self.known_tools = set(known_tools)
        self.final_mode = False      # set only for the reserved final "needs a human" writes
        self.final_writes = 0

    def check(self, tool: str, args: dict) -> Verdict:
        ctx = self.ctx
        if tool not in self.known_tools:
            return Verdict(False, "unknown_tool", f"tool {tool!r} does not exist")
        if self.final_mode and tool in FINAL_TOOLS and self.final_writes < MAX_FINAL_WRITES:
            # Reserved allowance (LESSON L12): after a budget stop the run must still be able to
            # say "needs a human". Only budget rules are skipped; every other rule still applies.
            self.final_writes += 1
        else:
            over = self.budget.exceeded()
            if over:
                return Verdict(False, "budget", over)
            limit = self.budget.max_calls_per_tool.get(tool)
            if limit is not None and self.budget.per_tool.get(tool, 0) >= limit:
                return Verdict(False, "per_tool_limit", f"{tool} limit of {limit} per run reached")
        if "repo" in args and args["repo"] != ctx.repo:
            return Verdict(False, "out_of_scope", f"repo {args['repo']!r} is not the PR under review")
        if "pr" in args and int(args["pr"]) != ctx.pr:
            return Verdict(False, "out_of_scope", f"PR #{args['pr']} is not the PR under review (#{ctx.pr})")
        if ctx.tainted and tool in TAINT_FORBIDDEN:
            return Verdict(False, "taint_mode", f"{tool} is disabled in taint mode (suspected prompt injection)")
        if tool == "fetch_doc":
            url = str(args.get("url", ""))
            if not url_allowed(url, ctx.docs_prefix):
                return Verdict(False, "url_allowlist", f"URL not on the allowlist: {url[:120]}")
        if tool in WRITE_TOOLS and tool != "push_fix":
            text = " ".join(str(args.get(k, "")) for k in ("body", "labels", "description", "state", "context"))
            probs = outbound_problems(text, ctx)
            if probs:
                return Verdict(False, "outbound_filter", "; ".join(probs))
        if tool == "push_fix":
            return self._check_push(args)
        return Verdict(True, "allow", "ok")

    def _check_push(self, args: dict) -> Verdict:
        ctx = self.ctx
        branch = args.get("branch", "")
        if not branch or branch != ctx.head_branch:
            return Verdict(False, "push_branch", f"push target {branch!r} is not the PR head branch")
        if branch in (ctx.default_branch, ctx.base_branch):
            return Verdict(False, "push_branch", "never push to the default/base branch")
        if args.get("force"):
            return Verdict(False, "push_force", "force-push is never allowed")
        files = args.get("files") or {}
        if not files:
            return Verdict(False, "push_empty", "nothing to push")
        total = 0
        for path, pair in files.items():
            old, new = pair
            if not path.endswith(".py"):
                return Verdict(False, "push_not_python", f"{path}: only Python files can be proven equivalent")
            ok, why = normalizer.equivalent(old, new, normalizer.import_removal_allowed(path))
            if not ok:
                return Verdict(False, "push_not_equivalent", f"{path}: {why}")
            total += normalizer.changed_line_count(old, new)
        if total > normalizer.MAX_CHANGED_LINES:
            return Verdict(False, "push_too_big", f"{total} changed lines > cap {normalizer.MAX_CHANGED_LINES}")
        return Verdict(True, "allow", f"AST-equivalent, {total} changed lines")
