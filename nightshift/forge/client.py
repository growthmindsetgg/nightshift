"""Stdlib-only client for the local forge.

Retry policy
------------
Requests are retried with exponential backoff (``backoff * 2**attempt``) on
connection errors, timeouts, truncated responses and HTTP 5xx -- and *never*
on HTTP 4xx, which are raised immediately as :class:`ForgeError`.

Retrying POSTs is safe here: the only non-idempotent write the agent cares
about (posting a comment) carries an idempotency ``key``, so a retried POST
whose first attempt actually landed returns the original comment with
``"duplicate": true`` instead of creating a second one.  Labels use set
semantics and statuses replace by context, so they are idempotent too.
"""

from __future__ import annotations

import http.client
import json
import socket
import time
import urllib.error
import urllib.parse
import urllib.request


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class ForgeError(Exception):
    """A forge request failed. ``status`` is the HTTP status, or 0 for transport errors."""

    def __init__(self, status: int, message: str):
        super().__init__("forge error %s: %s" % (status, message))
        self.status = status
        self.message = message


class _Retryable(Exception):
    def __init__(self, status, message, response=None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.response = response


def _q(seg) -> str:
    return urllib.parse.quote(str(seg), safe="")


class ForgeClient:
    """Client for the forge JSON API.

    ``on_retry(attempt, error)`` -- if given -- is called before each retry
    with the 1-based number of the attempt that failed and the error
    (a :class:`ForgeError`), so callers can log retries to an audit trail.
    ``sleep`` is injectable for tests.
    """

    def __init__(self, base_url, timeout=10, retries=3, backoff=0.3, sleep=time.sleep, on_retry=None):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.retries = max(0, int(retries))
        self.backoff = backoff
        self.sleep = sleep
        self.on_retry = on_retry
        # Never route 127.0.0.1 through a system proxy.
        # no proxies, and redirects are NOT followed: a 3xx is returned to the caller as-is, so an
        # allowlisted URL can never be bounced to another host (LESSON L20)
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    # ------------------------------------------------------------------ core

    def _once(self, method, url, data, headers):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                return resp.status, resp.headers.get("Content-Type", ""), resp.read()
        except urllib.error.HTTPError as e:
            try:
                body = e.read()
            except Exception:  # noqa: BLE001
                body = b""
            finally:
                e.close()
            ctype = e.headers.get("Content-Type", "") if e.headers else ""
            if e.code >= 500:
                raise _Retryable(e.code, _err_msg(body, e.reason), (e.code, ctype, body))
            return e.code, ctype, body
        except (urllib.error.URLError, OSError, socket.timeout, http.client.HTTPException) as e:
            reason = getattr(e, "reason", e)
            raise _Retryable(0, "%s: %s" % (type(e).__name__, reason))

    def request_raw(self, method, url, body=None, return_5xx=False):
        """Perform a request with retries. Returns ``(status, content_type, bytes)``.

        4xx responses are returned (not raised) so callers can decide.  After
        retries are exhausted a transport error raises ``ForgeError(0, ...)``
        and a 5xx raises ``ForgeError(status, ...)`` unless ``return_5xx``.
        """
        data = None
        headers = {"Accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        attempt = 0
        while True:
            attempt += 1
            try:
                return self._once(method, url, data, headers)
            except _Retryable as e:
                err = ForgeError(e.status, e.message)
                if attempt > self.retries:
                    if return_5xx and e.response is not None:
                        return e.response
                    raise err from None
                if self.on_retry is not None:
                    try:
                        self.on_retry(attempt, err)
                    except Exception:  # noqa: BLE001 - logging must never break the call
                        pass
                self.sleep(self.backoff * (2 ** (attempt - 1)))

    def _call(self, method, path, body=None, raw=False):
        status, ctype, data = self.request_raw(method, self.base_url + path, body)
        if status >= 400:
            raise ForgeError(status, _err_msg(data, "HTTP %d" % status))
        if raw:
            return data
        if not data:
            return None
        try:
            return json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ForgeError(status, "invalid JSON from forge")

    # ------------------------------------------------------------------ API

    def health(self):
        return self._call("GET", "/api/health")

    def list_repos(self):
        return self._call("GET", "/api/repos")

    def create_repo(self, name, default_branch="main"):
        return self._call("POST", "/api/repos", {"name": name, "default_branch": default_branch})

    def list_pulls(self, repo):
        return self._call("GET", "/api/repos/%s/pulls" % _q(repo))

    def get_pr(self, repo, n):
        return self._call("GET", "/api/repos/%s/pulls/%d" % (_q(repo), int(n)))

    def get_diff(self, repo, n) -> bytes:
        return self._call("GET", "/api/repos/%s/pulls/%d/diff" % (_q(repo), int(n)), raw=True)

    def list_comments(self, repo, n):
        return self._call("GET", "/api/repos/%s/pulls/%d/comments" % (_q(repo), int(n)))

    def comment(self, repo, n, body, path=None, line=None, key=None, author=None):
        """Post a comment. Pass ``key`` (idempotency key) so retries can't duplicate it."""
        payload = {"body": body}
        if path is not None:
            payload["path"] = path
        if line is not None:
            payload["line"] = int(line)
        if key is not None:
            payload["key"] = key
        if author is not None:
            payload["author"] = author
        return self._call("POST", "/api/repos/%s/pulls/%d/comments" % (_q(repo), int(n)), payload)

    def add_labels(self, repo, n, labels):
        return self._call("POST", "/api/repos/%s/pulls/%d/labels" % (_q(repo), int(n)), {"labels": list(labels)})

    def set_status(self, repo, n, state, context, description=""):
        return self._call("POST", "/api/repos/%s/pulls/%d/statuses" % (_q(repo), int(n)),
                          {"state": state, "context": context, "description": description})

    def synchronize(self, repo, n):
        return self._call("POST", "/api/repos/%s/pulls/%d/synchronize" % (_q(repo), int(n)), {})

    def create_pr(self, repo, title, body, head, base=None, author=None, issue=None):
        payload = {"title": title, "body": body, "head": head}
        if base is not None:
            payload["base"] = base
        if author is not None:
            payload["author"] = author
        if issue is not None:
            payload["issue"] = int(issue)
        return self._call("POST", "/api/repos/%s/pulls" % _q(repo), payload)

    def get_issue(self, repo, n):
        return self._call("GET", "/api/repos/%s/issues/%d" % (_q(repo), int(n)))

    def create_issue(self, repo, title, body="", comments=None, attachments=None, author=None):
        payload = {"title": title, "body": body, "comments": list(comments or []),
                   "attachments": list(attachments or [])}
        if author is not None:
            payload["author"] = author
        return self._call("POST", "/api/repos/%s/issues" % _q(repo), payload)

    def comment_issue(self, repo, n, body, author=None):
        payload = {"body": body}
        if author is not None:
            payload["author"] = author
        return self._call("POST", "/api/repos/%s/issues/%d/comments" % (_q(repo), int(n)), payload)

    def put_doc(self, path, content, content_type=None):
        payload = {"path": path, "content": content}
        if content_type is not None:
            payload["content_type"] = content_type
        return self._call("POST", "/api/docs", payload)

    def fetch_doc(self, url):
        """GET an absolute URL. Returns ``(status, content_type, bytes)``.

        Unlike the JSON methods this never raises on an HTTP status (4xx and,
        after retries, 5xx are returned); only transport failures that survive
        all retries raise ``ForgeError(0, ...)``.  Host allow-listing is the
        caller's job (the agent's fetch tool), not this client's.
        """
        return self.request_raw("GET", url, return_5xx=True)

    def register_hook(self, url):
        return self._call("POST", "/api/hooks", {"url": url})

    def hook_deliveries(self):
        return self._call("GET", "/api/hooks/deliveries")

    def set_faults(self, **kw):
        return self._call("POST", "/api/faults", kw)

    def get_faults(self):
        return self._call("GET", "/api/faults")

    def clear_faults(self):
        return self._call("DELETE", "/api/faults")

    def request_log(self):
        return self._call("GET", "/api/requests")


def _err_msg(body, default) -> str:
    try:
        obj = json.loads(body.decode("utf-8"))
        if isinstance(obj, dict) and "error" in obj:
            return str(obj["error"])
    except Exception:  # noqa: BLE001
        pass
    return str(default)
