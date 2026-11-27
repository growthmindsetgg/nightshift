"""The kill switch: one stop latch, four ways in.

* dashboard Kill button  -> writes the STOP file
* `nightshift kill`      -> writes the STOP file
* a STOP file created by hand (`touch .nightshift/STOP`)
* Ctrl+C                 -> sets the latch in-process

A watcher thread polls the STOP file. When the latch trips it runs every
registered cancel callback (kill subprocess trees, abandon LLM calls). The
agent calls `latch.check()` before every step and every tool call; it raises
`Stopped`. The STOP file stays until `nightshift resume` removes it, so a
killed agent cannot be restarted by accident (e.g. by the next webhook).
"""
from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from typing import Callable


class Stopped(Exception):
    """Raised when the kill switch is engaged."""

    def __init__(self, reason: str = "kill switch engaged"):
        super().__init__(reason)
        self.reason = reason


class StopLatch:
    def __init__(self, stop_file: str | os.PathLike | None = None, poll_s: float = 0.1):
        self.stop_file = Path(stop_file) if stop_file else None
        self.poll_s = poll_s
        self._event = threading.Event()
        self._reason = ""
        self._callbacks: dict[int, Callable[[], None]] = {}
        self._next_id = 0
        self._lock = threading.Lock()
        self._watcher: threading.Thread | None = None
        self._closed = threading.Event()
        if self.stop_file and self.stop_file.exists():
            self._trip(self._file_reason())

    # ---- state -----------------------------------------------------------
    @property
    def tripped(self) -> bool:
        if not self._event.is_set() and self.stop_file and self.stop_file.exists():
            self._trip(self._file_reason())
        return self._event.is_set()

    @property
    def reason(self) -> str:
        return self._reason

    def check(self) -> None:
        if self.tripped:
            raise Stopped(self._reason)

    def wait(self, timeout: float) -> bool:
        """Sleep up to `timeout` seconds; returns True early if tripped."""
        return self._event.wait(timeout)

    # ---- tripping --------------------------------------------------------
    def trip(self, reason: str = "kill switch engaged", persist: bool = True) -> None:
        if persist and self.stop_file:
            write_stop_file(self.stop_file, reason)
        self._trip(reason)

    def _file_reason(self) -> str:
        try:
            txt = self.stop_file.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            txt = ""
        return txt or "STOP file present"

    def _trip(self, reason: str) -> None:
        with self._lock:
            if self._event.is_set():
                return
            self._reason = reason
            self._event.set()
            callbacks = list(self._callbacks.values())
        for cb in callbacks:
            try:
                cb()
            except Exception:
                pass

    # ---- cancel callbacks ------------------------------------------------
    def on_trip(self, cb: Callable[[], None]) -> int:
        """Register a cancel callback. Runs immediately if already tripped."""
        with self._lock:
            token = self._next_id
            self._next_id += 1
            self._callbacks[token] = cb
            already = self._event.is_set()
        if already:
            try:
                cb()
            except Exception:
                pass
        return token

    def remove(self, token: int) -> None:
        with self._lock:
            self._callbacks.pop(token, None)

    # ---- watcher ---------------------------------------------------------
    def start_watcher(self) -> "StopLatch":
        if self.stop_file and not self._watcher:
            self._watcher = threading.Thread(target=self._watch, name="stop-latch", daemon=True)
            self._watcher.start()
        return self

    def _watch(self) -> None:
        while not self._closed.is_set() and not self._event.is_set():
            if self.stop_file.exists():
                self._trip(self._file_reason())
                return
            self._closed.wait(self.poll_s)

    def close(self) -> None:
        self._closed.set()


def write_stop_file(path: str | os.PathLike, reason: str = "kill switch engaged") -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(f"{reason} @ {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n", encoding="utf-8")
    os.replace(tmp, p)


def clear_stop_file(path: str | os.PathLike) -> bool:
    p = Path(path)
    if p.exists():
        p.unlink()
        return True
    return False
