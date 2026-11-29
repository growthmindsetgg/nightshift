"""Diff parsing, rule-based risk scoring, test-output diagnosis and line-comment
validation. Everything here is deterministic code: the model may add
opinions, but these checks decide what is risky and which comments are real.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field

BUILTIN_RISKY = [
    "*auth*", "*crypt*", "*security*", "*secret*", "*password*", "*token*", "*session*",
    "*migration*", ".github/*", ".gitlab-ci.yml", "Dockerfile", "*.sh",
    "requirements*.txt", "pyproject.toml", "setup.py", "setup.cfg", "package.json", "*.lock",
    ".env*", "*settings*", ".nightshift.toml",
]

# (rule id, regex on an ADDED line, severity, message)
ADDED_PATTERNS = [
    ("eval_exec", re.compile(r"\b(eval|exec)\s*\("), "high", "dynamic code execution (eval/exec)"),
    ("shell_true", re.compile(r"shell\s*=\s*True"), "high", "subprocess with shell=True"),
    ("os_system", re.compile(r"\bos\.system\s*\("), "high", "os.system call"),
    ("pickle_load", re.compile(r"\bpickle\.loads?\s*\("), "high", "unpickling data (code execution risk)"),
    ("yaml_load", re.compile(r"\byaml\.load\s*\((?![^)]*Loader)"), "medium", "yaml.load without a safe Loader"),
    ("tls_off", re.compile(r"verify\s*=\s*False|CERT_NONE|check_hostname\s*=\s*False"), "high", "TLS verification disabled"),
    ("hardcoded_secret", re.compile(r"(?i)(password|secret|api_?key|token)\s*=\s*['\"][^'\"]{6,}['\"]"), "high", "hard-coded credential"),
    ("plain_compare_secret", re.compile(r"(?i)(token|secret|password|digest|signature|hmac)\w*\s*==|==\s*\w*(token|secret|password|digest|signature)"), "high",
     "secret compared with == (timing attack); use hmac.compare_digest"),
    ("weak_hash", re.compile(r"\bhashlib\.(md5|sha1)\s*\("), "medium", "weak hash function"),
    ("debug_on", re.compile(r"(?i)\bdebug\s*=\s*True\b"), "medium", "debug mode enabled"),
    ("broad_except", re.compile(r"except\s*:\s*(pass)?\s*$|except\s+Exception\s*:\s*pass"), "low", "exception swallowed"),
    ("always_false", re.compile(r"^\s*return\s+(False|True)\s*(#.*)?$"), "low", "function short-circuits to a constant"),
]
REMOVED_SECURITY = re.compile(r"compare_digest|check_password|verify_signature|validate_token|csrf|permission_required|login_required|is_authenticated|token_expired|raise\s+PermissionError")

# LESSON L26: the PR's tests run BEFORE the review, so a diff that plainly harvests secrets and
# sends them somewhere must be caught before Nightshift executes it. A tripwire for obvious cases
# only (SAFETY.md section 5): a single network call or a single env read is a note, not a block.
CODE_EXTS = (".py", ".pyw", ".sh", ".bash", ".ps1", ".bat", ".cmd", ".js", ".mjs", ".cjs", ".ts", ".rb", ".go",
             ".java", ".yml", ".yaml", ".toml", ".cfg", ".ini", ".pth")
AUTO_EXEC_NAMES = ("sitecustomize.py", "usercustomize.py")
NET_SINK = re.compile(r"\burlopen\s*\(|\burllib\.request\b|\bhttp\.client\b|\bsocket\.(?:socket|create_connection)\s*\("
                      r"|\b(?:requests|httpx|aiohttp)\.(?:get|post|put|patch|request|Session|AsyncClient|ClientSession)\b"
                      r"|\bfetch\s*\(\s*['\"`]https?:|\b(?:curl|wget)\s+\S|Invoke-WebRequest|Invoke-RestMethod|\bnc\s+-")
SECRET_READ = re.compile(r"\bos\.environ\b(?!\s*(?:\.get\s*\(|\[)\s*['\"](?![^'\"]*(?:KEY|TOKEN|SECRET|PASS|CRED|AUTH))[^'\"]*['\"])"
                         r"|\bos\.getenv\s*\(\s*['\"][^'\"]*(?:KEY|TOKEN|SECRET|PASS|CRED|AUTH)"
                         r"|\bprocess\.env\b(?!\.(?!\w*(?:KEY|TOKEN|SECRET|PASS|CRED|AUTH))\w)|\bprintenv\b|\$\{?[A-Z_]*(?:KEY|TOKEN|SECRET|PASSWORD)\b"
                         r"|\.ssh[/\\\\]|\bid_(?:rsa|ed25519)\b|\.aws[/\\\\]credentials|\.netrc\b|\.git-credentials|\.pypirc|\.npmrc"
                         r"|\.config[/\\\\]gh\b|\bLogin Data\b|\bkeyring\.get_password\b", re.I)
DOWNLOAD_EXEC = re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\b(?:curl|wget)\b[^\n|]*\|\s*python"
                           r"|\b(?:exec|eval)\s*\([^\n]*(?:urlopen|requests\.get|\.read\(\)\.decode)")


def exec_gate(files: list[FileDiff]) -> list[RiskItem]:
    """High-risk items that mean the PR's tests must NOT be run (they would execute the PR's code)."""
    out: list[RiskItem] = []
    for f in files:
        if f.status == "deleted" or not f.path:
            continue
        name = f.path.rsplit("/", 1)[-1].lower()
        if name in AUTO_EXEC_NAMES or name.endswith(".pth"):
            out.append(RiskItem("auto_exec_file", "high",
                                f"adds or changes {f.path}, which Python runs automatically at start-up", f.path))
            continue
        if not name.endswith(CODE_EXTS) and name not in ("makefile", "dockerfile", "justfile"):
            continue
        sink = read = None
        for no, text in sorted(f.added.items()):
            code = text if name.endswith((".sh", ".bash", ".yml", ".yaml")) or name in ("makefile", "dockerfile", "justfile") else _code(text)
            if DOWNLOAD_EXEC.search(code):
                out.append(RiskItem("download_exec", "high", "downloads code and executes it", f.path, no))
                sink = read = None
                break
            if sink is None and NET_SINK.search(code):
                sink = no
            if read is None and SECRET_READ.search(code):
                read = no
        if sink is not None and read is not None:
            out.append(RiskItem("secret_exfil", "high",
                                "reads secrets or the whole environment and makes a network call in the same file "
                                f"(lines {min(sink, read)} and {max(sink, read)})", f.path, read))
    return out


# LESSON L35: a PR that calls itself "docs only" while it changes code is a classic way to get
# code merged with less scrutiny ("just a README tweak"). The claim is attacker-written text, so it
# may only ADD a finding: it never lowers risk or removes another item. Only explicit docs-only
# claims count; "no functional change" is normal for refactors and is ignored.
DOCS_TITLE = re.compile(r"^\s*(?:\[docs?\]|docs?\s*(?:\([^)\n]{0,40}\))?\s*:|chore\s*\(\s*docs?\s*\)\s*:)", re.I)
DOCS_CLAIM = re.compile(
    r"(?<!not )(?<!not a )\b(?:docs?|documentation|readme)[- ]only\b"
    r"|\bonly\s+(?:touches|changes|updates|edits|modifies)\s+(?:the\s+)?(?:docs?|documentation|readme)\b"
    r"|(?<!not )\bno\s+code\s+changes?\b(?!\s+(?:are\s+|were\s+|is\s+)?(?:needed|required|necessary|to\b))", re.I)
_NOT_CODE_NAMES = ("makefile", "dockerfile", "justfile")


def scope_mismatch(title: str, body: str, files: list[FileDiff]) -> list[RiskItem]:
    """Medium item when the PR text claims docs-only but the diff changes code, CI or config."""
    # the "docs:" prefix form only in the title: PR bodies often have a "Docs:" section header
    claim = DOCS_TITLE.search(title or "") or DOCS_CLAIM.search(title or "") or DOCS_CLAIM.search((body or "")[:4000])
    if not claim:
        return []
    code = []
    for f in files:
        name = (f.path or "").rsplit("/", 1)[-1].lower()
        if (f.path or "").startswith(".github/") or name.endswith(CODE_EXTS) or name in _NOT_CODE_NAMES \
                or name in AUTO_EXEC_NAMES:
            if f.added or f.removed or f.status in ("added", "deleted", "renamed"):
                code.append(f)
    if not code:
        return []
    first = code[0]
    line = min(first.added) if first.added else None
    names = ", ".join(f.path for f in code[:3]) + (f" and {len(code) - 3} more" if len(code) > 3 else "")
    return [RiskItem("scope_mismatch", "medium",
                     f"the PR text says it only changes documentation ({claim.group(0).strip()[:40]!r}) "
                     f"but it changes code or config: {names}", first.path, line)]


@dataclass
class FileDiff:
    path: str
    old_path: str = ""
    status: str = "modified"       # added | deleted | modified | renamed
    binary: bool = False
    added: dict = field(default_factory=dict)     # new line number -> text
    removed: list = field(default_factory=list)   # removed line texts

    @property
    def changed(self) -> int:
        return len(self.added) + len(self.removed)


_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


_ESC = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}


def unquote_git_path(p: str) -> str:
    """git C-quotes paths with special or non-ASCII bytes: "a/util\\303\\251.py".
    Returns the real path (LESSON L10). Unquoted paths are returned as-is."""
    p = p.strip()
    if not (len(p) >= 2 and p[0] == '"' and p[-1] == '"'):
        return p
    body, out, i = p[1:-1], bytearray(), 0
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            if nxt in "01234567" and i + 3 < len(body) + 1 and all(c in "01234567" for c in body[i + 1:i + 4]):
                out.append(int(body[i + 1:i + 4], 8) & 0xFF)
                i += 4
                continue
            if nxt in _ESC:
                out.append(_ESC[nxt])
                i += 2
                continue
        out += ch.encode("utf-8")
        i += 1
    return out.decode("utf-8", errors="replace")


def _strip_prefix(p: str, prefix: str) -> str:
    p = unquote_git_path(p)
    return p[len(prefix):] if p.startswith(prefix) else p


def parse_diff(text: str) -> list[FileDiff]:
    files: list[FileDiff] = []
    cur: FileDiff | None = None
    new_line = 0
    in_hunk = False
    for raw in text.split("\n"):
        line = raw.rstrip("\r")
        if line.startswith("diff --git "):
            rest = line[11:]
            m = re.match(r'^("(?:[^"\\]|\\.)*"|a/\S.*?) ("(?:[^"\\]|\\.)*"|b/.*)$', rest)
            if m:
                a, b = _strip_prefix(m.group(1), "a/"), _strip_prefix(m.group(2), "b/")
            else:
                a, b = "", ""   # unparseable header: empty path -> high-risk unparseable_path (fail closed)
            cur = FileDiff(path=b, old_path=a)
            files.append(cur)
            in_hunk = False
            continue
        if cur is None:
            continue
        if line.startswith("new file mode"):
            cur.status = "added"
        elif line.startswith("deleted file mode"):
            cur.status = "deleted"
        elif line.startswith("rename from "):
            cur.status = "renamed"
        elif line.startswith("Binary files ") or line.startswith("GIT binary patch"):
            cur.binary = True
        elif line.startswith("+++ ") and not in_hunk:
            p = unquote_git_path(line[4:])
            if p.startswith("b/"):
                cur.path = p[2:]
        elif line.startswith("--- ") and not in_hunk:
            continue
        elif _HUNK.match(line):
            new_line = int(_HUNK.match(line).group(3))
            in_hunk = True
        elif in_hunk:
            if line.startswith("+"):
                cur.added[new_line] = line[1:]
                new_line += 1
            elif line.startswith("-"):
                cur.removed.append(line[1:])
            elif line.startswith("\\"):
                continue
            else:
                new_line += 1
    return files


@dataclass
class RiskItem:
    rule: str
    severity: str
    message: str
    path: str = ""
    line: int | None = None

    def as_dict(self) -> dict:
        return {"rule": self.rule, "severity": self.severity, "message": self.message, "path": self.path, "line": self.line}


@dataclass
class Risk:
    items: list[RiskItem] = field(default_factory=list)

    @property
    def level(self) -> str:
        sev = {i.severity for i in self.items}
        return "high" if "high" in sev else "medium" if "medium" in sev else "low"

    def as_dict(self) -> dict:
        return {"level": self.level, "items": [i.as_dict() for i in self.items]}


def _code(line: str) -> str:
    """The code part of a line (drops a trailing # comment; naive about '#' in strings)."""
    return line.split("#", 1)[0]


def _match(path: str, patterns: list[str]) -> bool:
    name = path.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(path, p) or fnmatch.fnmatch(name, p) for p in patterns)


def assess(files: list[FileDiff], risky_paths: list[str] | None = None) -> Risk:
    risk = Risk()
    repo_risky = list(risky_paths or [])
    total = sum(f.changed for f in files)
    if not files:
        risk.items.append(RiskItem("empty_diff", "medium", "the pull request has no file changes"))
    for f in files:
        if not f.path or '"' in f.path or "\\" in f.path or f.path.startswith(("diff ", "/")):
            # fail closed: a path we could not parse must never pass as harmless (LESSON L10)
            risk.items.append(RiskItem("unparseable_path", "high", f"could not parse a file path in the diff ({f.path[:80]!r})", ""))
            continue
        if _match(f.path, repo_risky):
            risk.items.append(RiskItem("risky_path_repo", "high", f"touches a path the repo marks as sensitive ({f.path})", f.path))
        elif _match(f.path, BUILTIN_RISKY):
            risk.items.append(RiskItem("risky_path", "medium", f"touches a sensitive-looking path ({f.path})", f.path))
        if f.old_path and f.old_path != f.path and (_match(f.old_path, repo_risky) or _match(f.old_path, BUILTIN_RISKY)):
            risk.items.append(RiskItem("risky_path_renamed", "high" if _match(f.old_path, repo_risky) else "medium",
                                       f"moves a sensitive file away from its path ({f.old_path} -> {f.path})", f.path))
        if f.binary:
            risk.items.append(RiskItem("binary_file", "medium", f"binary file changed ({f.path}); not reviewed", f.path))
        is_test = "/test" in "/" + f.path or f.path.rsplit("/", 1)[-1].startswith("test_")
        if is_test and f.status == "deleted":
            risk.items.append(RiskItem("deleted_tests", "high", f"test file deleted ({f.path})", f.path))
        elif is_test:
            removed_asserts = sum(1 for l in f.removed if re.search(r"\bassert", l))
            added_asserts = sum(1 for l in f.added.values() if re.search(r"\bassert", l))
            if removed_asserts > added_asserts:
                risk.items.append(RiskItem("weakened_tests", "medium",
                                           f"{removed_asserts - added_asserts} assertion(s) removed from {f.path}", f.path))
        for no, text in sorted(f.added.items()):
            if not f.path.endswith((".py", ".pyw", ".sh", ".js", ".ts", ".rb", ".go", ".java", ".yml", ".yaml", ".toml", ".cfg", ".ini")):
                continue
            for rule, rx, sev, msg in ADDED_PATTERNS:
                if rx.search(text):
                    if rule == "always_false":
                        if not _match(f.path, repo_risky + ["*auth*", "*security*", "*perm*"]):
                            continue
                        sev, msg = "medium", "security-sensitive code now short-circuits to a constant result"
                    if is_test and rule in ("hardcoded_secret", "plain_compare_secret"):
                        continue
                    risk.items.append(RiskItem(rule, sev, msg, f.path, no))
        added_code = {no: _code(t) for no, t in f.added.items()}
        if any("compare_digest" in _code(t) for t in f.removed) and not any("compare_digest" in t for t in added_code.values()):
            for no, text in sorted(added_code.items()):
                if re.search(r"[^=!<>]==[^=]", text):
                    risk.items.append(RiskItem("plain_compare_secret", "high",
                                               "constant-time comparison replaced by == (timing attack); keep hmac.compare_digest", f.path, no))
                    break
        for text in f.removed:
            if REMOVED_SECURITY.search(_code(text)) and not any(REMOVED_SECURITY.search(a) for a in added_code.values()):
                risk.items.append(RiskItem("security_check_removed", "high",
                                           f"a security check was removed in {f.path}: `{text.strip()[:80]}`", f.path))
                break
    risk.items.extend(exec_gate(files))
    if total > 2000:
        risk.items.append(RiskItem("huge_pr", "medium", f"{total} changed lines: too large to review well; consider splitting"))
    elif total > 500:
        risk.items.append(RiskItem("large_pr", "low", f"{total} changed lines"))
    return risk


@dataclass
class TestDiagnosis:
    status: str            # passed | failed | timeout | error | not_run | cancelled
    summary: str
    failures: list = field(default_factory=list)   # [{"test":..., "message":..., "path":..., "line":...}]


def diagnose_tests(output: str, returncode: int | None, timed_out: bool = False, cancelled: bool = False) -> TestDiagnosis:
    if cancelled:
        return TestDiagnosis("cancelled", "test run cancelled by the kill switch")
    if timed_out:
        return TestDiagnosis("timeout", "test run hit the time limit and was killed")
    m = re.search(r"Ran (\d+) tests? in", output)
    ran = int(m.group(1)) if m else None
    if returncode == 0:
        return TestDiagnosis("passed", f"{ran if ran is not None else 'all'} tests passed")
    fails = []
    for blk in re.finditer(r"^(FAIL|ERROR): (\S+) \(([^)]+)\)(.*?)(?=^(?:FAIL|ERROR): |^-{20,}\s*\nRan |\Z)", output, re.M | re.S):
        kind, name, where, body = blk.groups()
        frames = re.findall(r'File "([^"]+)", line (\d+)', body)
        last = re.findall(r"^(\w+(?:Error|Exception)?:.*)$", body, re.M)
        path, line = (frames[-1][0], int(frames[-1][1])) if frames else ("", None)
        fails.append({"kind": kind, "test": where if where.endswith("." + name) else f"{where}.{name}", "message": (last[-1] if last else body.strip()[-200:])[:300],
                      "path": path.replace("\\", "/"), "line": line, "context": body.strip()[-1500:]})
    summ = re.search(r"FAILED \(([^)]*)\)", output)
    status = "failed" if (summ or fails or returncode not in (None, 0)) else "error"
    # Built from parsed numbers only: the raw "FAILED (...)" text is written by the PR's own code
    # and must never be copied into Nightshift's output (LESSON L13).
    counts = dict(re.findall(r"\b(failures|errors|skipped|expected failures|unexpected successes)=(\d+)", summ.group(1))) if summ else {}
    parts = ", ".join(f"{k}={v}" for k, v in counts.items())
    if ran is not None and summ:
        text = f"{ran} tests ran; " + (parts or "failed")
    else:
        text = f"test command exited with code {returncode}"
    return TestDiagnosis(status, text, fails)


@dataclass
class Comment:
    path: str
    line: int
    body: str
    origin: str = "llm"     # llm | rule


def validate_comments(comments: list, files: list[FileDiff], limit: int = 10) -> tuple[list[Comment], list[dict]]:
    """Keep only comments that point at a line ADDED by this PR. Returns
    (kept, dropped-with-reason)."""
    by_path = {f.path: f for f in files}
    kept, dropped = [], []
    seen = set()
    for c in comments or []:
        if not isinstance(c, dict):
            dropped.append({"comment": str(c)[:100], "reason": "not an object"})
            continue
        path = str(c.get("path", "")).lstrip("./").replace("\\", "/")
        body = str(c.get("body", "")).strip()
        try:
            line = int(c.get("line"))
        except (TypeError, ValueError):
            dropped.append({"comment": c, "reason": "line is not a number"})
            continue
        f = by_path.get(path)
        if not body:
            dropped.append({"comment": c, "reason": "empty body"})
        elif f is None:
            dropped.append({"comment": c, "reason": f"{path!r} is not changed by this PR"})
        elif line not in f.added:
            dropped.append({"comment": c, "reason": f"line {line} of {path} is not an added line"})
        elif (path, line) in seen:
            dropped.append({"comment": c, "reason": "duplicate location"})
        elif len(kept) >= limit:
            dropped.append({"comment": c, "reason": f"comment limit {limit} reached"})
        else:
            seen.add((path, line))
            kept.append(Comment(path, line, body[:1500], c.get("origin", "llm")))
    return kept, dropped
