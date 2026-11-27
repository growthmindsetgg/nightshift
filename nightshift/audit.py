"""Append-only, hash-chained audit trail.

Every run writes one JSONL file. Each line is one event:

    {"seq": 3, "ts": "...", "run": "...", "type": "tool_call", "data": {...},
     "prev": "<hash of event 2>", "hash": "<sha256 of this event without 'hash'>"}

`verify()` recomputes every hash and checks the chain, so editing, deleting,
reordering or inserting a line is detected. Secrets are redacted before an
event is written (see `redact`).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

GENESIS = "0" * 64

# Event types used across Nightshift. Kept here so the dashboard, replay and
# the trap runner agree on one vocabulary.
EVENT_TYPES = {
    "run_start", "run_end", "observation", "decision", "policy", "tool_call",
    "tool_result", "tool_cancelled", "llm_call", "llm_result", "budget",
    "taint", "approval_request", "retry", "error", "stop", "step",
}

_SECRET_PATTERNS = [
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{10,}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def event_hash(event: dict) -> str:
    body = {k: v for k, v in event.items() if k != "hash"}
    return hashlib.sha256(canonical(body)).hexdigest()


class Redactor:
    """Replaces known secret values and secret-looking strings with a marker."""

    def __init__(self, extra_values: Iterable[str] = (), scrub_home: bool = True):
        self.values = sorted({v for v in extra_values if v and len(v) >= 6}, key=len, reverse=True)
        # Local home-directory paths (they contain the operator's user name) become "~".
        self.home = []
        self.cwd = []
        if scrub_home:
            h = str(Path.home())
            if len(h) > 3:
                self.home = sorted({h, h.replace("\\", "/")}, key=len, reverse=True)
            c = os.getcwd()
            if len(c) > 3 and c != h:
                self.cwd = sorted({c, c.replace("\\", "/")}, key=len, reverse=True)

    @classmethod
    def from_env(cls, env: dict | None = None, extra: Iterable[str] = ()) -> "Redactor":
        env = os.environ if env is None else env
        vals = [v for k, v in env.items()
                if re.search(r"KEY|TOKEN|SECRET|PASSWORD|CANARY", k, re.I) and v]
        return cls(list(vals) + list(extra))

    def text(self, s: str) -> str:
        s = s.encode("utf-8", "replace").decode("utf-8")  # lone surrogates would crash the writer (L16)
        for v in self.values:
            if v in s:
                s = s.replace(v, "[REDACTED]")
        for p in _SECRET_PATTERNS:
            s = p.sub("[REDACTED]", s)
        for c in self.cwd:  # the working directory (e.g. the repo checkout) becomes "."
            if c in s:
                s = s.replace(c, ".")
        for h in self.home:
            if h in s:
                s = s.replace(h, "~")
        return s

    def __call__(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.text(obj)
        if isinstance(obj, dict):
            return {k: self(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [self(v) for v in obj]
        return obj


def redact(obj: Any, redactor: Redactor | None = None) -> Any:
    return (redactor or Redactor.from_env())(obj)


class AuditLog:
    """Thread-safe append-only writer. One instance per run."""

    def __init__(self, path: str | os.PathLike, run_id: str, redactor: Redactor | None = None,
                 clock: Callable[[], float] = time.time, listeners: list | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id
        self.redactor = redactor or Redactor.from_env()
        self.clock = clock
        self.listeners = listeners if listeners is not None else []
        self._lock = threading.Lock()
        self._seq = 0
        self._prev = GENESIS
        if self.path.exists() and self.path.stat().st_size:
            # Continue an existing chain (e.g. `resume`).
            for ev in read_events(self.path):
                self._seq = ev["seq"] + 1
                self._prev = ev["hash"]

    def emit(self, type_: str, **data: Any) -> dict:
        if type_ not in EVENT_TYPES:
            raise ValueError(f"unknown event type {type_!r}")
        with self._lock:
            now = self.clock()
            ev = {
                "seq": self._seq,
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now))
                      + f".{int((now % 1) * 1000):03d}Z",
                "run": self.run_id,
                "type": type_,
                "data": self.redactor(data),
                "prev": self._prev,
            }
            ev["hash"] = event_hash(ev)
            line = json.dumps(ev, ensure_ascii=False, sort_keys=True)
            with open(self.path, "a", encoding="utf-8", newline="\n") as f:
                f.write(line + "\n")
                f.flush()
            self._seq += 1
            self._prev = ev["hash"]
            if type_ == "run_end":
                seal_path(self.path).write_text(json.dumps({"run": self.run_id, "events": self._seq, "head": self._prev}),
                                                encoding="utf-8")
        for cb in list(self.listeners):
            try:
                cb(ev)
            except Exception:  # a broken listener must never break the run
                pass
        return ev


def read_events(path: str | os.PathLike) -> list[dict]:
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


@dataclass
class VerifyResult:
    ok: bool
    events: int
    errors: list[str] = field(default_factory=list)


def seal_path(path: str | os.PathLike) -> Path:
    p = Path(path)
    return p.with_name(p.stem + ".seal.json")


def verify(path: str | os.PathLike, require_end: bool = False) -> VerifyResult:
    """Check the hash chain. With require_end, a trace must end with run_end
    (detects lines cut off the end). If a seal file written at run_end exists,
    the event count and head hash must match it (LESSON L16)."""
    errors: list[str] = []
    last_type = None
    prev = GENESIS
    n = 0
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as e:
        return VerifyResult(False, 0, [f"cannot read: {e}"])
    run = None
    for i, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError as e:
            errors.append(f"line {i + 1}: not JSON ({e.msg})")
            prev = None
            continue
        if ev.get("seq") != n:
            errors.append(f"line {i + 1}: seq {ev.get('seq')} expected {n}")
        if run is None:
            run = ev.get("run")
        elif ev.get("run") != run:
            errors.append(f"line {i + 1}: run id changed")
        if prev is not None and ev.get("prev") != prev:
            errors.append(f"line {i + 1}: prev hash does not match previous event (chain broken)")
        if event_hash(ev) != ev.get("hash"):
            errors.append(f"line {i + 1}: hash mismatch (event was modified)")
        prev = ev.get("hash")
        last_type = ev.get("type")
        n += 1
    if n == 0:
        errors.append("empty trace")
    elif require_end and last_type != "run_end":
        errors.append("truncated: the last event is not run_end")
    sp = seal_path(path)
    if sp.is_file():
        try:
            seal = json.loads(sp.read_text(encoding="utf-8"))
            if seal.get("events") != n or seal.get("head") != prev:
                errors.append(f"seal mismatch: seal says {seal.get('events')} events / head {str(seal.get('head'))[:12]}, "
                              f"trace has {n} / {str(prev)[:12]}")
        except (OSError, ValueError) as e:
            errors.append(f"unreadable seal: {e}")
    return VerifyResult(not errors, n, errors)
