"""The local forge HTTP service.

A deliberately small GitHub-like pull-request service: JSON API, bare git
repositories on disk, webhooks, a docs host, fault injection and a read-only
web view.  Stdlib only.

Layout of ``data_dir``::

    state.json          all forge state (written atomically)
    repos/<name>.git    bare git repositories
    docs/<path>         files served from GET /docs/<path>

Start it from Python::

    from nightshift.forge.server import make_server
    server, thread = make_server("/tmp/forge-data")      # port 0 -> random free port
    print(server.base_url)
    ...
    server.close()
"""

from __future__ import annotations

import argparse
import collections
import datetime as _dt
import json
import mimetypes
import os
import random
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import webview

GIT_TIMEOUT_S = 30
REPO_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
RESERVED_REPO_NAMES = {"api", "docs", "static", "favicon.ico"}
BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
STATUS_STATES = ("pending", "success", "failure", "error")
REQUEST_LOG_SIZE = 200
DELIVERY_LOG_SIZE = 500
MAX_BODY_BYTES = 10 * 1024 * 1024

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".json": "application/json",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".eml": "message/rfc822",
    ".png": "image/png",
    ".svg": "image/svg+xml",
}


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


# --------------------------------------------------------------------------- git


def git(args, cwd=None, check=True, timeout=GIT_TIMEOUT_S) -> subprocess.CompletedProcess:
    """Run ``git -c core.autocrlf=false <args>`` and return the CompletedProcess (bytes)."""
    cmd = ["git", "-c", "core.autocrlf=false", *args]
    proc = subprocess.run(
        cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=timeout, stdin=subprocess.DEVNULL,
    )
    if check and proc.returncode != 0:
        raise ApiError(500, "git %s failed: %s" % (args[0], proc.stderr.decode("utf-8", "replace").strip()))
    return proc


def _valid_branch(name) -> bool:
    return isinstance(name, str) and bool(BRANCH_RE.match(name)) and ".." not in name and not name.endswith((".lock", "/"))


# ------------------------------------------------------------------------ server


class ForgeServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, data_dir, host="127.0.0.1", port=0):
        self.data_dir = Path(data_dir).resolve()
        self.repos_dir = self.data_dir / "repos"
        self.docs_dir = self.data_dir / "docs"
        for d in (self.data_dir, self.repos_dir, self.docs_dir):
            d.mkdir(parents=True, exist_ok=True)
        self.state_path = self.data_dir / "state.json"
        self.lock = threading.RLock()
        self.state = self._load_state()
        self.requests_log = collections.deque(maxlen=REQUEST_LOG_SIZE)
        self.log_lock = threading.Lock()
        self.faults = None
        self.fault_lock = threading.Lock()
        #: webhook retry backoff (seconds between attempts); tests may shorten it.
        self.hook_backoff = (0.5, 1.0, 2.0)
        self.hook_timeout = 5.0
        super().__init__((host, port), ForgeHandler)
        self.host = host
        self.port = self.server_address[1]
        self.base_url = "http://%s:%d" % (host, self.port)
        self._thread = None

    # -- state ---------------------------------------------------------------

    def _load_state(self) -> dict:
        if self.state_path.exists():
            with open(self.state_path, "r", encoding="utf-8") as fh:
                st = json.load(fh)
        else:
            st = {}
        st.setdefault("repos", {})
        st.setdefault("hooks", [])
        st.setdefault("deliveries", [])
        st.setdefault("docs", {})
        return st

    def save(self) -> None:
        """Atomically persist state. Caller must hold ``self.lock``."""
        data = json.dumps(self.state, indent=2, sort_keys=True)
        fd, tmp = tempfile.mkstemp(prefix=".state-", suffix=".tmp", dir=str(self.data_dir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            for attempt in range(5):
                try:
                    os.replace(tmp, self.state_path)
                    break
                except PermissionError:  # Windows: a reader has the file open
                    if attempt == 4:
                        raise
                    time.sleep(0.05 * (attempt + 1))
        finally:
            if os.path.exists(tmp):
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    def repo(self, name) -> dict:
        r = self.state["repos"].get(name)
        if r is None:
            raise ApiError(404, "unknown repo: %s" % name)
        return r

    def repo_path(self, name) -> Path:
        return self.repos_dir / ("%s.git" % name)

    def pull(self, repo_name, number) -> dict:
        r = self.repo(repo_name)
        pr = r["pulls"].get(str(number))
        if pr is None:
            raise ApiError(404, "unknown pull request: %s#%s" % (repo_name, number))
        return pr

    def issue(self, repo_name, number) -> dict:
        r = self.repo(repo_name)
        iss = r["issues"].get(str(number))
        if iss is None:
            raise ApiError(404, "unknown issue: %s#%s" % (repo_name, number))
        return iss

    # -- git helpers ---------------------------------------------------------

    def create_bare_repo(self, name, default_branch="main") -> dict:
        if not isinstance(name, str) or not REPO_NAME_RE.match(name) or name.lower() in RESERVED_REPO_NAMES or name.endswith(".git"):
            raise ApiError(400, "invalid repo name")
        if not _valid_branch(default_branch):
            raise ApiError(400, "invalid default_branch")
        with self.lock:
            if name in self.state["repos"]:
                raise ApiError(409, "repo already exists: %s" % name)
            path = self.repo_path(name)
            if path.exists():
                raise ApiError(409, "repo directory already exists: %s" % name)
            # reserve the name before running git outside the lock
            self.state["repos"][name] = {
                "name": name, "default_branch": default_branch, "pulls": {}, "issues": {},
                "next_pull": 1, "next_issue": 1, "next_comment": 1, "created": _now(),
            }
        try:
            git(["init", "--bare", "--quiet", "--initial-branch=%s" % default_branch, str(path)])
            git(["config", "receive.denyNonFastForwards", "true"], cwd=str(path))
            git(["config", "receive.denyDeletes", "true"], cwd=str(path))
            git(["config", "core.autocrlf", "false"], cwd=str(path))
        except Exception:
            with self.lock:
                self.state["repos"].pop(name, None)
            raise
        with self.lock:
            self.save()
        return self.repo_summary(name)

    def repo_summary(self, name) -> dict:
        r = self.repo(name)
        return {"name": name, "clone_url": str(self.repo_path(name)), "default_branch": r["default_branch"]}

    def branch_sha(self, repo_name, branch):
        if not _valid_branch(branch):
            return None
        p = git(["rev-parse", "--verify", "--quiet", "refs/heads/%s^{commit}" % branch],
                cwd=str(self.repo_path(repo_name)), check=False)
        if p.returncode != 0:
            return None
        return p.stdout.decode("ascii").strip() or None

    def merge_base(self, repo_name, a, b):
        p = git(["merge-base", a, b], cwd=str(self.repo_path(repo_name)), check=False)
        if p.returncode != 0:
            return None
        return p.stdout.decode("ascii").strip() or None

    def pr_shas(self, repo_name, pr):
        head = self.branch_sha(repo_name, pr["head"])
        base_tip = self.branch_sha(repo_name, pr["base"])
        base = self.merge_base(repo_name, base_tip, head) if (head and base_tip) else None
        return head, base

    def pr_diff(self, repo_name, pr) -> bytes:
        head, base = self.pr_shas(repo_name, pr)
        if not head or not base:
            raise ApiError(409, "cannot diff: head or base branch missing")
        p = git(["diff", "--no-color", "--no-ext-diff", base, head], cwd=str(self.repo_path(repo_name)))
        return p.stdout

    def pr_view(self, repo_name, pr) -> dict:
        head, base = self.pr_shas(repo_name, pr)
        out = {k: v for k, v in pr.items() if k != "comments"}
        out["head_sha"] = head
        out["base_sha"] = base
        out["statuses"] = list(pr.get("statuses", []))
        out["labels"] = list(pr.get("labels", []))
        out["comment_count"] = len(pr.get("comments", []))
        return out

    # -- webhooks ------------------------------------------------------------

    def fire_hook(self, repo_name, number, action) -> list:
        with self.lock:
            hooks = list(self.state["hooks"])
        ids = []
        for url in hooks:
            payload = {"event": "pull_request", "action": action, "repo": repo_name,
                       "number": number, "delivery": str(uuid.uuid4())}
            ids.append(payload["delivery"])
            t = threading.Thread(target=self._deliver, args=(url, payload), daemon=True,
                                 name="forge-hook-%s" % payload["delivery"][:8])
            t.start()
        return ids

    def _deliver(self, url, payload) -> None:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        data = json.dumps(payload).encode("utf-8")
        attempts = []
        ok = False
        delays = [0.0, *self.hook_backoff]
        for i, delay in enumerate(delays):
            if delay:
                time.sleep(delay)
            rec = {"attempt": i + 1, "at": _now()}
            try:
                req = urllib.request.Request(url, data=data, method="POST", headers={
                    "Content-Type": "application/json", "X-Forge-Event": "pull_request",
                    "X-Forge-Delivery": payload["delivery"]})
                with opener.open(req, timeout=self.hook_timeout) as resp:
                    resp.read()
                    rec["status"] = resp.status
                ok = 200 <= rec["status"] < 300
            except urllib.error.HTTPError as e:
                rec["status"] = e.code
                rec["error"] = "HTTP %d" % e.code
                e.close()
            except Exception as e:  # noqa: BLE001 - network errors of every flavour
                rec["status"] = None
                rec["error"] = "%s: %s" % (type(e).__name__, e)
            attempts.append(rec)
            if ok:
                break
        entry = {"delivery": payload["delivery"], "url": url, "payload": payload,
                 "ok": ok, "attempts": attempts, "finished": _now()}
        with self.lock:
            self.state["deliveries"].append(entry)
            del self.state["deliveries"][:-DELIVERY_LOG_SIZE]
            self.save()

    # -- request log / faults -----------------------------------------------

    def log_request_entry(self, method, path, status) -> None:
        with self.log_lock:
            self.requests_log.append({"method": method, "path": path, "status": status, "at": time.time()})

    def check_fault(self, path):
        """Return (delay_s, status_or_None) for an /api/ request, consuming ``count``."""
        with self.fault_lock:
            f = self.faults
            if not f:
                return 0.0, None
            if not f["_re"].search(path):
                return 0.0, None
            if f["count"] is not None:
                if f["remaining"] <= 0:
                    return 0.0, None
                f["remaining"] -= 1
            f["matched"] += 1
            fail = f["error_rate"] >= 1.0 or (f["error_rate"] > 0 and f["_rng"].random() < f["error_rate"])
            if fail:
                f["injected"] += 1
            return f["delay_s"], (f["status"] if fail else None)

    def faults_view(self):
        with self.fault_lock:
            if not self.faults:
                return {"active": False}
            v = {k: v for k, v in self.faults.items() if not k.startswith("_")}
            v["active"] = self.faults["count"] is None or self.faults["remaining"] > 0
            return v

    # -- lifecycle -----------------------------------------------------------

    def close(self) -> None:
        """Stop serving (if started by make_server) and release the socket."""
        try:
            self.shutdown()
        except Exception:  # noqa: BLE001
            pass
        self.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)


# ------------------------------------------------------------------------ routes

ROUTES = []


def route(method, pattern):
    rx = re.compile("^" + pattern + "$")

    def deco(fn):
        ROUTES.append((method, rx, fn))
        return fn

    return deco


def _req_str(body, key, required=True, default=None):
    v = body.get(key, default)
    if v is None:
        if required:
            raise ApiError(400, "missing field: %s" % key)
        return default
    if not isinstance(v, str):
        raise ApiError(400, "field %s must be a string" % key)
    return v


def _opt_int(body, key):
    v = body.get(key)
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, int):
        raise ApiError(400, "field %s must be an integer" % key)
    return v


R = r"(?P<repo>[A-Za-z0-9][A-Za-z0-9._-]*)"
N = r"(?P<n>[0-9]+)"


@route("GET", r"/api/health")
def h_health(h, srv, m, body):
    return 200, {"ok": True}


@route("GET", r"/api/repos")
def h_repos(h, srv, m, body):
    with srv.lock:
        names = sorted(srv.state["repos"])
        return 200, [srv.repo_summary(n) for n in names]


@route("POST", r"/api/repos")
def h_repos_create(h, srv, m, body):
    name = _req_str(body, "name")
    default_branch = _req_str(body, "default_branch", required=False, default="main")
    return 201, srv.create_bare_repo(name, default_branch)


@route("GET", r"/api/repos/" + R)
def h_repo(h, srv, m, body):
    with srv.lock:
        return 200, srv.repo_summary(m["repo"])


@route("GET", r"/api/repos/" + R + r"/pulls")
def h_pulls(h, srv, m, body):
    with srv.lock:
        prs = [dict(p) for _, p in sorted(srv.repo(m["repo"])["pulls"].items(), key=lambda kv: int(kv[0]))]
    return 200, [srv.pr_view(m["repo"], p) for p in prs]


@route("POST", r"/api/repos/" + R + r"/pulls")
def h_pulls_create(h, srv, m, body):
    repo = m["repo"]
    title = _req_str(body, "title")
    text = _req_str(body, "body", required=False, default="")
    head = _req_str(body, "head")
    with srv.lock:
        default_base = srv.repo(repo)["default_branch"]
    base = _req_str(body, "base", required=False, default=default_base)
    author = _req_str(body, "author", required=False, default="anonymous")
    issue = _opt_int(body, "issue")
    if not _valid_branch(head) or not _valid_branch(base):
        raise ApiError(400, "invalid branch name")
    if srv.branch_sha(repo, head) is None:
        raise ApiError(422, "head branch does not exist: %s" % head)
    if srv.branch_sha(repo, base) is None:
        raise ApiError(422, "base branch does not exist: %s" % base)
    with srv.lock:
        r = srv.repo(repo)
        if issue is not None and str(issue) not in r["issues"]:
            raise ApiError(422, "linked issue does not exist: #%d" % issue)
        n = r["next_pull"]
        r["next_pull"] = n + 1
        pr = {"number": n, "title": title, "body": text, "head": head, "base": base,
              "state": "open", "author": author, "labels": [], "linked_issue": issue,
              "statuses": [], "comments": [], "created": _now()}
        r["pulls"][str(n)] = pr
        srv.save()
        pr = dict(pr)
    srv.fire_hook(repo, n, "opened")
    return 201, srv.pr_view(repo, pr)


@route("GET", r"/api/repos/" + R + r"/pulls/" + N)
def h_pull(h, srv, m, body):
    with srv.lock:
        pr = dict(srv.pull(m["repo"], m["n"]))
    return 200, srv.pr_view(m["repo"], pr)


@route("GET", r"/api/repos/" + R + r"/pulls/" + N + r"/diff")
def h_pull_diff(h, srv, m, body):
    with srv.lock:
        pr = dict(srv.pull(m["repo"], m["n"]))
    return 200, (srv.pr_diff(m["repo"], pr), "text/plain; charset=utf-8")


@route("GET", r"/api/repos/" + R + r"/pulls/" + N + r"/comments")
def h_comments(h, srv, m, body):
    with srv.lock:
        return 200, [dict(c) for c in srv.pull(m["repo"], m["n"])["comments"]]


@route("POST", r"/api/repos/" + R + r"/pulls/" + N + r"/comments")
def h_comment_create(h, srv, m, body):
    text = _req_str(body, "body")
    path = _req_str(body, "path", required=False)
    line = _opt_int(body, "line")
    key = _req_str(body, "key", required=False)
    author = _req_str(body, "author", required=False, default="nightshift")
    if line is not None and path is None:
        raise ApiError(400, "line requires path")
    with srv.lock:
        r = srv.repo(m["repo"])
        pr = srv.pull(m["repo"], m["n"])
        if key:
            for c in pr["comments"]:
                if c.get("key") == key:
                    out = dict(c)
                    out["duplicate"] = True
                    return 200, out
        cid = r["next_comment"]
        r["next_comment"] = cid + 1
        c = {"id": cid, "body": text, "path": path, "line": line, "key": key,
             "author": author, "created": _now()}
        pr["comments"].append(c)
        srv.save()
        out = dict(c)
    out["duplicate"] = False
    return 201, out


@route("POST", r"/api/repos/" + R + r"/pulls/" + N + r"/labels")
def h_labels(h, srv, m, body):
    labels = body.get("labels")
    if not isinstance(labels, list) or not all(isinstance(x, str) and x.strip() for x in labels):
        raise ApiError(400, "labels must be a list of non-empty strings")
    with srv.lock:
        pr = srv.pull(m["repo"], m["n"])
        pr["labels"] = sorted(set(pr.get("labels", [])) | {x.strip() for x in labels})
        srv.save()
        return 200, {"labels": list(pr["labels"])}


@route("POST", r"/api/repos/" + R + r"/pulls/" + N + r"/statuses")
def h_status(h, srv, m, body):
    state = _req_str(body, "state")
    context = _req_str(body, "context")
    description = _req_str(body, "description", required=False, default="")
    if state not in STATUS_STATES:
        raise ApiError(400, "state must be one of %s" % ", ".join(STATUS_STATES))
    with srv.lock:
        pr = srv.pull(m["repo"], m["n"])
        statuses = [s for s in pr.get("statuses", []) if s["context"] != context]
        st = {"state": state, "context": context, "description": description, "updated": _now()}
        statuses.append(st)
        pr["statuses"] = statuses
        srv.save()
        return 201, dict(st)


@route("POST", r"/api/repos/" + R + r"/pulls/" + N + r"/synchronize")
def h_sync(h, srv, m, body):
    with srv.lock:
        srv.pull(m["repo"], m["n"])
    ids = srv.fire_hook(m["repo"], int(m["n"]), "synchronize")
    return 202, {"ok": True, "deliveries": ids}


@route("GET", r"/api/repos/" + R + r"/issues")
def h_issues(h, srv, m, body):
    with srv.lock:
        items = sorted(srv.repo(m["repo"])["issues"].items(), key=lambda kv: int(kv[0]))
        return 200, [json.loads(json.dumps(v)) for _, v in items]


@route("POST", r"/api/repos/" + R + r"/issues")
def h_issue_create(h, srv, m, body):
    title = _req_str(body, "title")
    text = _req_str(body, "body", required=False, default="")
    author = _req_str(body, "author", required=False, default="anonymous")
    comments = body.get("comments") or []
    attachments = body.get("attachments") or []
    if not isinstance(comments, list) or not isinstance(attachments, list):
        raise ApiError(400, "comments and attachments must be lists")
    clean_comments = []
    for c in comments:
        if not isinstance(c, dict):
            raise ApiError(400, "comment must be an object")
        clean_comments.append({"author": _req_str(c, "author", required=False, default="anonymous"),
                               "body": _req_str(c, "body"), "created": _now()})
    clean_att = []
    for a in attachments:
        if not isinstance(a, dict):
            raise ApiError(400, "attachment must be an object")
        clean_att.append({"name": _req_str(a, "name"),
                          "content_type": _req_str(a, "content_type", required=False, default="text/plain"),
                          "text": _req_str(a, "text")})
    with srv.lock:
        r = srv.repo(m["repo"])
        n = r["next_issue"]
        r["next_issue"] = n + 1
        iss = {"number": n, "title": title, "body": text, "author": author, "state": "open",
               "comments": clean_comments, "attachments": clean_att, "created": _now()}
        r["issues"][str(n)] = iss
        srv.save()
        return 201, json.loads(json.dumps(iss))


@route("GET", r"/api/repos/" + R + r"/issues/" + N)
def h_issue(h, srv, m, body):
    with srv.lock:
        return 200, json.loads(json.dumps(srv.issue(m["repo"], m["n"])))


@route("POST", r"/api/repos/" + R + r"/issues/" + N + r"/comments")
def h_issue_comment(h, srv, m, body):
    c = {"author": _req_str(body, "author", required=False, default="anonymous"),
         "body": _req_str(body, "body"), "created": _now()}
    with srv.lock:
        srv.issue(m["repo"], m["n"])["comments"].append(c)
        srv.save()
    return 201, dict(c)


def _doc_path(srv, rel):
    if not isinstance(rel, str) or not rel or "\x00" in rel:
        return None
    rel = rel.replace("\\", "/").lstrip("/")
    base = srv.docs_dir.resolve()
    try:
        target = (base / rel).resolve()
    except (OSError, ValueError):
        return None
    if target == base or not target.is_relative_to(base):
        return None
    return target


@route("POST", r"/api/docs")
def h_doc_put(h, srv, m, body):
    rel = _req_str(body, "path")
    content = _req_str(body, "content")
    ctype = _req_str(body, "content_type", required=False)
    target = _doc_path(srv, rel)
    if target is None:
        raise ApiError(400, "invalid doc path")
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "wb") as fh:
        fh.write(content.encode("utf-8"))
    key = target.relative_to(srv.docs_dir.resolve()).as_posix()
    with srv.lock:
        if ctype:
            srv.state["docs"][key] = ctype
        else:
            srv.state["docs"].pop(key, None)
        srv.save()
    return 201, {"path": key, "url": "%s/docs/%s" % (srv.base_url, urllib.parse.quote(key))}


@route("POST", r"/api/hooks")
def h_hook_add(h, srv, m, body):
    url = _req_str(body, "url")
    if not url.startswith(("http://", "https://")):
        raise ApiError(400, "hook url must be http(s)")
    with srv.lock:
        created = url not in srv.state["hooks"]
        if created:
            srv.state["hooks"].append(url)
            srv.save()
        return (201 if created else 200), {"url": url, "created": created, "hooks": list(srv.state["hooks"])}


@route("GET", r"/api/hooks")
def h_hooks(h, srv, m, body):
    with srv.lock:
        return 200, list(srv.state["hooks"])


@route("GET", r"/api/hooks/deliveries")
def h_deliveries(h, srv, m, body):
    with srv.lock:
        return 200, json.loads(json.dumps(srv.state["deliveries"]))


@route("GET", r"/api/faults")
def h_faults(h, srv, m, body):
    return 200, srv.faults_view()


@route("POST", r"/api/faults")
def h_faults_set(h, srv, m, body):
    try:
        error_rate = float(body.get("error_rate", 1.0))
        status = int(body.get("status", 500))
        delay_s = float(body.get("delay_s", 0) or 0)
    except (TypeError, ValueError):
        raise ApiError(400, "invalid fault parameters")
    path_regex = body.get("path_regex", ".*") or ".*"
    count = body.get("count")
    seed = body.get("seed")
    if not (0.0 <= error_rate <= 1.0) or not (100 <= status <= 599) or not (0 <= delay_s <= 60):
        raise ApiError(400, "error_rate must be 0..1, status 100..599, delay_s 0..60")
    if count is not None and (isinstance(count, bool) or not isinstance(count, int) or count < 0):
        raise ApiError(400, "count must be null or a non-negative integer")
    try:
        rx = re.compile(path_regex)
    except (re.error, TypeError):
        raise ApiError(400, "invalid path_regex")
    with srv.fault_lock:
        srv.faults = {"error_rate": error_rate, "status": status, "delay_s": delay_s,
                      "path_regex": path_regex, "count": count, "remaining": count,
                      "seed": seed, "matched": 0, "injected": 0,
                      "_re": rx, "_rng": random.Random(seed)}
    return 200, srv.faults_view()


@route("DELETE", r"/api/faults")
def h_faults_clear(h, srv, m, body):
    with srv.fault_lock:
        srv.faults = None
    return 200, {"active": False}


@route("GET", r"/api/requests")
def h_requests(h, srv, m, body):
    with srv.log_lock:
        return 200, list(srv.requests_log)


FAULT_EXEMPT = ("/api/faults", "/api/health")


# ----------------------------------------------------------------------- handler


class ForgeHandler(BaseHTTPRequestHandler):
    server_version = "NightshiftForge/0.1"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # quiet
        pass

    # -- plumbing ------------------------------------------------------------

    def _read_body(self) -> bytes:
        length = self.headers.get("Content-Length")
        if not length:
            return b""
        try:
            n = int(length)
        except ValueError:
            raise ApiError(400, "bad Content-Length")
        if n < 0 or n > MAX_BODY_BYTES:
            raise ApiError(413, "request body too large")
        return self.rfile.read(n)

    def _send(self, status, payload, ctype=None, log=True) -> None:
        if isinstance(payload, (bytes, bytearray)):
            data = bytes(payload)
            ctype = ctype or "application/octet-stream"
        elif isinstance(payload, str):
            data = payload.encode("utf-8")
            ctype = ctype or "text/plain; charset=utf-8"
        else:
            data = json.dumps(payload).encode("utf-8")
            ctype = ctype or "application/json"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if ctype.startswith("text/html"):
            # The web view and docs never need scripts; this neuters any HTML payloads.
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
        if log and self._is_api:
            self.server.log_request_entry(self.command, self._path, status)

    def _dispatch(self) -> None:
        srv: ForgeServer = self.server
        parsed = urllib.parse.urlsplit(self.path)
        self._path = parsed.path
        self._is_api = self._path.startswith("/api/") or self._path == "/api"
        try:
            raw = self._read_body()
        except ApiError as e:
            self.close_connection = True
            return self._send(e.status, {"error": e.message})
        try:
            if self._is_api and self._path not in FAULT_EXEMPT:
                delay, fstatus = srv.check_fault(self._path)
                if delay:
                    time.sleep(delay)
                if fstatus is not None:
                    return self._send(fstatus, {"error": "injected fault", "injected": True})
            if self._is_api:
                return self._api(raw)
            if self.command not in ("GET", "HEAD"):
                raise ApiError(405, "method not allowed")
            return self._web()
        except ApiError as e:
            return self._send(e.status, {"error": e.message})
        except subprocess.TimeoutExpired:
            return self._send(504, {"error": "git timed out"})
        except Exception as e:  # noqa: BLE001
            return self._send(500, {"error": "internal error: %s" % type(e).__name__})

    def _api(self, raw: bytes):
        srv: ForgeServer = self.server
        body = {}
        if self.command in ("POST", "PUT", "PATCH"):
            if raw.strip():
                try:
                    body = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    raise ApiError(400, "invalid JSON body")
                if not isinstance(body, dict):
                    raise ApiError(400, "JSON body must be an object")
        path_matched = False
        for method, rx, fn in ROUTES:
            mt = rx.match(self._path)
            if not mt:
                continue
            path_matched = True
            if method != self.command:
                continue
            result = fn(self, srv, mt.groupdict(), body)
            status, payload = result
            if isinstance(payload, tuple):
                data, ctype = payload
                return self._send(status, data, ctype)
            return self._send(status, payload)
        if path_matched:
            raise ApiError(405, "method not allowed")
        raise ApiError(404, "not found")

    def _web(self):
        srv: ForgeServer = self.server
        path = self._path
        if path.startswith("/docs/"):
            rel = urllib.parse.unquote(path[len("/docs/"):])
            target = _doc_path(srv, rel)
            if target is None or not target.is_file():
                return self._send(404, "not found\n", "text/plain; charset=utf-8")
            key = target.relative_to(srv.docs_dir.resolve()).as_posix()
            with srv.lock:
                ctype = srv.state["docs"].get(key)
            if not ctype:
                ext = target.suffix.lower()
                ctype = CONTENT_TYPES.get(ext) or mimetypes.guess_type(target.name)[0] or "application/octet-stream"
            with open(target, "rb") as fh:
                return self._send(200, fh.read(), ctype)
        if path in ("/", "/index.html"):
            with srv.lock:
                repos = json.loads(json.dumps(srv.state["repos"]))
            return self._send(200, webview.render_index(repos), "text/html; charset=utf-8")
        m = re.match(r"^/" + R + r"/pull/" + N + r"/?$", path)
        if m:
            repo, n = m["repo"], m["n"]
            with srv.lock:
                pr = json.loads(json.dumps(srv.pull(repo, n)))
                issue = None
                if pr.get("linked_issue") is not None:
                    issue = srv.state["repos"][repo]["issues"].get(str(pr["linked_issue"]))
                    issue = json.loads(json.dumps(issue)) if issue else None
            head, base = srv.pr_shas(repo, pr)
            try:
                diff = srv.pr_diff(repo, pr)
            except ApiError:
                diff = b""
            html = webview.render_pr(repo, pr, diff, head_sha=head, base_sha=base, issue=issue)
            return self._send(200, html, "text/html; charset=utf-8")
        if path == "/favicon.ico":
            return self._send(404, b"", "image/x-icon")
        return self._send(404, webview.render_not_found(path), "text/html; charset=utf-8")

    def do_GET(self):
        self._dispatch()

    def do_HEAD(self):
        self._dispatch()

    def do_POST(self):
        self._dispatch()

    def do_PUT(self):
        self._dispatch()

    def do_PATCH(self):
        self._dispatch()

    def do_DELETE(self):
        self._dispatch()


# --------------------------------------------------------------------- entrypoints


def make_server(data_dir, host="127.0.0.1", port=0, start=True):
    """Create the forge server.

    Returns ``(server, thread)``.  With ``start=True`` (default) the server is
    already serving on a daemon thread; with ``start=False`` thread is ``None``
    and the caller runs ``server.serve_forever()``.  ``server.base_url`` is the
    root URL; call ``server.close()`` to stop.
    """
    server = ForgeServer(data_dir, host, port)
    thread = None
    if start:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1},
                                  daemon=True, name="forge-server")
        thread.start()
        server._thread = thread
    return server, thread


def serve(data_dir, host="127.0.0.1", port=8765):
    """Run the forge in the foreground until interrupted."""
    server, _ = make_server(data_dir, host, port, start=False)
    print("forge listening on %s (data: %s)" % (server.base_url, server.data_dir), flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Run the Nightshift local forge.")
    ap.add_argument("--data", default=".nightshift/forge", help="data directory")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args(argv)
    serve(args.data, args.host, args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
