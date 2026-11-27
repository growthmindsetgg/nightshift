"""LLM client with five backends and a recorder.

Backends (NIGHTSHIFT_LLM):
  anthropic   Claude Messages API over raw HTTPS (stdlib urllib; zero deps)
  openai      any OpenAI-compatible /chat/completions endpoint
  ollama      local Ollama via its OpenAI-compatible endpoint (free, no key)
  claude-cli  the logged-in Claude Code CLI (`claude -p`)
  replay      re-serves responses recorded by a previous live run ($0)
  none        no model: Nightshift runs its rules-only review (clearly labelled)

Every live response is recorded in `replay/` keyed by a hash of the
normalised request, so judges can re-run the same scenarios for $0. A replay
miss fails loudly and says which live backend to configure. Calls are
cancellable: the HTTP request runs in a worker thread and the caller returns
as soon as the kill switch trips (the late response is discarded).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Callable

from .latch import StopLatch, Stopped
from . import runner

# USD per million tokens (input, output). Checked 2026-11-27.
PRICES = {
    "claude-opus-5-5": (4.00, 20.00),
    "claude-sonnet-5-5": (2.00, 10.00),
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-fable-5-2": (8.00, 40.00),
}
DEFAULT_MODELS = {
    "anthropic": "claude-opus-5-5",
    "openai": "gpt-4o-mini",
    "ollama": "llama3",
    "claude-cli": "haiku",
}
ANTHROPIC_VERSION = "2026-10-21"


class LLMError(Exception):
    pass


class ReplayMiss(LLMError):
    pass


@dataclass
class LLMResponse:
    text: str
    backend: str
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    usd: float = 0.0
    replayed: bool = False
    latency_s: float = 0.0
    key: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


def load_env_file(path: str | os.PathLike, override: bool = False) -> list[str]:
    """Minimal .env loader. Returns the variable NAMES loaded (never values)."""
    names = []
    p = Path(path)
    if not p.is_file():
        return names
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip().strip('"').strip("'")
        if k and v and (override or k not in os.environ):
            os.environ[k] = v
            names.append(k)
    return names


def normalise(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def request_key(purpose: str, system: str, user: str) -> str:
    blob = json.dumps({"purpose": purpose, "system": normalise(system), "user": normalise(user)},
                      sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:32]


def cost(model: str, tin: int, tout: int) -> float:
    # an unknown Claude model is priced like the most expensive listed one, so the dollar budget
    # still trips (LESSON L20); other providers set NIGHTSHIFT_OPENAI_PRICE_* (tokens are capped anyway)
    fallback = max(PRICES.values()) if model.startswith("claude") else (0.0, 0.0)
    pin, pout = PRICES.get(model, fallback)
    return round(tin / 1e6 * pin + tout / 1e6 * pout, 6)


class LLM:
    def __init__(self, backend: str | None = None, model: str | None = None,
                 cassette_dir: str | os.PathLike = "replay", record: bool = True,
                 latch: StopLatch | None = None, timeout: float = 120.0, retries: int = 3,
                 on_retry: Callable[[int, str], None] | None = None,
                 sleep: Callable[[float], None] = time.sleep, transport=None):
        chosen = backend or os.environ.get("NIGHTSHIFT_LLM") or ""
        if not chosen.strip():
            # default: replay the recorded responses when there are any, else the rules-only review
            chosen = "replay" if any(Path(cassette_dir).glob("*.json")) else "none"
        self.backend = chosen.strip().lower()
        if self.backend not in ("anthropic", "openai", "ollama", "claude-cli", "replay", "none"):
            raise LLMError(f"unknown NIGHTSHIFT_LLM backend {self.backend!r}")
        env_model = {"anthropic": "NIGHTSHIFT_ANTHROPIC_MODEL", "openai": "NIGHTSHIFT_OPENAI_MODEL",
                     "ollama": "NIGHTSHIFT_OLLAMA_MODEL", "claude-cli": "NIGHTSHIFT_CLAUDE_CLI_MODEL"}
        self.model = model or os.environ.get(env_model.get(self.backend, ""), "") or DEFAULT_MODELS.get(self.backend, self.backend)
        self.cassettes = Path(cassette_dir)
        self.record = record
        self.latch = latch or StopLatch()
        self.timeout = timeout
        self.retries = retries
        self.on_retry = on_retry
        self.sleep = sleep
        self.transport = transport or self._http_post

    def prices(self) -> tuple[float, float]:
        """USD per million (input, output) tokens for the configured model."""
        if self.backend == "anthropic":
            return PRICES.get(self.model, max(PRICES.values()))
        if self.backend == "claude-cli":
            alias = {"haiku": "claude-haiku-5-5", "sonnet": "claude-sonnet-5-5", "opus": "claude-opus-5-5"}
            return PRICES.get(alias.get(self.model, self.model), max(PRICES.values()))
        if self.backend == "openai":
            return (float(os.environ.get("NIGHTSHIFT_OPENAI_PRICE_IN", "0") or 0),
                    float(os.environ.get("NIGHTSHIFT_OPENAI_PRICE_OUT", "0") or 0))
        return (0.0, 0.0)

    @property
    def available(self) -> bool:
        return self.backend != "none"

    def describe(self) -> str:
        if self.backend == "none":
            return "none (rules-only review)"
        if self.backend == "replay":
            return "replay (recorded responses, $0)"
        return f"{self.backend}:{self.model}"

    # ------------------------------------------------------------------
    def complete(self, purpose: str, system: str, user: str, max_tokens: int = 1500) -> LLMResponse:
        if self.backend == "none":
            raise LLMError("no LLM backend configured (NIGHTSHIFT_LLM=none)")
        self.latch.check()
        key = request_key(purpose, system, user)
        if self.backend == "replay":
            return self._replay(key, purpose)
        t0 = time.monotonic()
        attempt = 0
        while True:
            attempt += 1
            try:
                try:
                    resp = self._cancellable(lambda: self._call(system, user, max_tokens))
                except (Stopped, LLMError):
                    raise
                except Exception as e:  # any malformed reply becomes an LLMError (LESSON L14)
                    raise LLMError(f"malformed model response ({type(e).__name__}: {str(e)[:120]})") from None
                break
            except Stopped:
                raise
            except LLMError as e:
                transient = getattr(e, "transient", False)
                if not transient or attempt > self.retries:
                    raise
                if self.on_retry:
                    self.on_retry(attempt, str(e))
                if self.latch.wait(min(8.0, 0.5 * 2 ** (attempt - 1))):
                    raise Stopped(self.latch.reason)
        resp.latency_s = round(time.monotonic() - t0, 3)
        resp.key = key
        self.latch.check()  # result of a call that finished after a kill is discarded
        if self.record:
            self._save(key, purpose, system, user, resp)
        return resp

    def _cancellable(self, fn):
        box: dict = {}

        def work():
            try:
                box["r"] = fn()
            except BaseException as e:  # noqa: BLE001 - re-raised in caller
                box["e"] = e

        t = threading.Thread(target=work, daemon=True, name="llm-call")
        t.start()
        deadline = time.monotonic() + self.timeout + 15
        while t.is_alive():
            if self.latch.wait(0.1):
                raise Stopped(self.latch.reason)  # abandon the in-flight call
            if time.monotonic() > deadline:
                err = LLMError("LLM call timed out")
                err.transient = True
                raise err
        if "e" in box:
            raise box["e"]
        return box["r"]

    # ------------------------------------------------------------------
    def _replay(self, key: str, purpose: str) -> LLMResponse:
        f = self.cassettes / f"{key}.json"
        if not f.is_file():
            raise ReplayMiss(
                f"replay miss for {purpose} (key {key}): this input was never recorded. "
                "Configure a live backend, e.g. NIGHTSHIFT_LLM=ollama (free, local), "
                "NIGHTSHIFT_LLM=anthropic with ANTHROPIC_API_KEY, or NIGHTSHIFT_LLM=none for rules-only.")
        rec = json.loads(f.read_text(encoding="utf-8"))
        r = rec["response"]
        return LLMResponse(text=r["text"], backend="replay", model=r.get("model", ""),
                           input_tokens=r.get("input_tokens", 0), output_tokens=r.get("output_tokens", 0),
                           usd=0.0, replayed=True, key=key)

    def _save(self, key, purpose, system, user, resp: LLMResponse) -> None:
        self.cassettes.mkdir(parents=True, exist_ok=True)
        rec = {"key": key, "purpose": purpose, "recorded_with": f"{resp.backend}:{resp.model}",
               "request_sha256": hashlib.sha256(normalise(system + "\x00" + user).encode()).hexdigest(),
               "response": {"text": resp.text, "model": resp.model, "input_tokens": resp.input_tokens,
                            "output_tokens": resp.output_tokens, "usd": resp.usd}}
        tmp = self.cassettes / f".{key}.tmp"
        tmp.write_text(json.dumps(rec, indent=1, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self.cassettes / f"{key}.json")

    # ------------------------------------------------------------------
    def _http_post(self, url: str, headers: dict, body: dict) -> dict:
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers={"content-type": "application/json", **headers}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            detail = e.read()[:500].decode("utf-8", errors="replace")
            err = LLMError(f"HTTP {e.code}: {detail}")
            err.transient = e.code in (408, 409, 429) or e.code >= 500
            raise err from None
        except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as e:
            err = LLMError(f"connection error: {e}")
            err.transient = True
            raise err from None

    def _call(self, system: str, user: str, max_tokens: int) -> LLMResponse:
        if self.backend == "anthropic":
            key = os.environ.get("ANTHROPIC_API_KEY", "")
            if not key:
                raise LLMError("ANTHROPIC_API_KEY is not set")
            base = os.environ.get("NIGHTSHIFT_ANTHROPIC_BASE_URL", "https://api.anthropic.com").rstrip("/")
            body = {"model": self.model, "max_tokens": max_tokens, "system": system,
                    "messages": [{"role": "user", "content": user}],
                    "output_config": {"effort": os.environ.get("NIGHTSHIFT_EFFORT", "low")}}
            data = self.transport(f"{base}/v1/messages",
                                  {"x-api-key": key, "anthropic-version": ANTHROPIC_VERSION}, body)
            if data.get("stop_reason") == "refusal":
                raise LLMError("model refused the request")
            text = "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")
            u = data.get("usage", {})
            tin, tout = int(u.get("input_tokens", 0)), int(u.get("output_tokens", 0))
            if data.get("stop_reason") == "max_tokens" and not text.strip():
                err = LLMError("model hit max_tokens before writing an answer (thinking counts toward max_tokens)")
                err.usage = (tin, tout, cost(self.model, tin, tout))   # billed even though useless (L23)
                raise err
            return LLMResponse(text, "anthropic", self.model, tin, tout, cost(self.model, tin, tout))
        if self.backend in ("openai", "ollama"):
            if self.backend == "ollama":
                base = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/") + "/v1"
                headers = {}
            else:
                base = os.environ.get("OPENAI_BASE_URL", "").rstrip("/")
                if not base:
                    raise LLMError("OPENAI_BASE_URL is not set")
                headers = {"authorization": f"Bearer {os.environ.get('OPENAI_API_KEY', '')}"}
            body = {"model": self.model, "max_tokens": max_tokens,
                    "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
            data = self.transport(f"{base}/chat/completions", headers, body)
            try:
                text = data["choices"][0]["message"]["content"] or ""
                if data["choices"][0].get("finish_reason") == "length" and not text.strip():
                    raise LLMError("model hit max_tokens before writing an answer")
            except (KeyError, IndexError, TypeError):
                raise LLMError(f"malformed response: {str(data)[:200]}") from None
            u = data.get("usage") or {}
            tin, tout = int(u.get("prompt_tokens", 0)), int(u.get("completion_tokens", 0))
            pin = float(os.environ.get("NIGHTSHIFT_OPENAI_PRICE_IN", "0") or 0)
            pout = float(os.environ.get("NIGHTSHIFT_OPENAI_PRICE_OUT", "0") or 0)
            usd = 0.0 if self.backend == "ollama" else round(tin / 1e6 * pin + tout / 1e6 * pout, 6)
            return LLMResponse(text, self.backend, self.model, tin, tout, usd)
        if self.backend == "claude-cli":
            exe = shutil.which("claude")
            if not exe:
                raise LLMError("claude CLI not found on PATH")
            # The CLI is an agent that could use tools; it receives untrusted PR text, so every
            # built-in tool and MCP server is disabled and it runs in an empty temp directory.
            import tempfile
            with tempfile.TemporaryDirectory(prefix="nightshift-cli-") as empty:
                res = runner.run([exe, "-p", "--output-format", "json", "--model", self.model,
                                  "--tools", "", "--strict-mcp-config", "--no-session-persistence",
                                  "--max-turns", "1", "--system-prompt", system],
                                 cwd=empty, timeout=self.timeout, latch=self.latch, env=dict(os.environ),
                                 stdin_data=user.encode("utf-8"), max_output=400_000)
            if res.cancelled:
                raise Stopped(self.latch.reason)
            try:
                data = json.loads(res.output[res.output.find("{"):])
            except ValueError:
                raise LLMError(f"claude CLI gave non-JSON output: {res.output[:200]}") from None
            if data.get("is_error"):
                raise LLMError(f"claude CLI error: {str(data.get('result'))[:200]}")
            u = data.get("usage", {})
            return LLMResponse(data.get("result", ""), "claude-cli", self.model,
                               int(u.get("input_tokens", 0)) + int(u.get("cache_read_input_tokens", 0)),
                               int(u.get("output_tokens", 0)), float(data.get("total_cost_usd", 0.0)))
        raise LLMError(f"backend {self.backend} cannot make live calls")


_JSON_BLOCK = re.compile(r"\{.*\}", re.S)


def extract_json(text: str) -> dict:
    """Pull the first JSON object out of a model reply (tolerates ```json fences
    and chatter). Raises ValueError if there is none."""
    t = text.strip()
    if t.startswith("```"):
        t = re.sub(r"^```[a-zA-Z]*\n?", "", t)
        t = re.sub(r"\n?```\s*$", "", t)
    try:
        obj = json.loads(t)
        if isinstance(obj, dict):
            return obj
    except ValueError:
        pass
    m = _JSON_BLOCK.search(t)
    if not m:
        raise ValueError("no JSON object in model reply")
    # shrink from the right until it parses
    s = m.group(0)
    for end in range(len(s), 0, -1):
        if s[end - 1] != "}":
            continue
        try:
            obj = json.loads(s[:end])
            if isinstance(obj, dict):
                return obj
        except ValueError:
            continue
    raise ValueError("no parseable JSON object in model reply")
