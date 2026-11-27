"""Cancellable, time-limited, output-capped subprocess runner.

Every child runs in its own process group (POSIX: new session; Windows: new
process group) so the kill switch and timeouts can kill the whole tree, not
just the direct child. The environment is scrubbed: only an allowlist of
harmless variables is passed through, so API keys never reach PR code.
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass

from .latch import StopLatch

SAFE_ENV_KEYS = {
    "PATH", "SYSTEMROOT", "SystemRoot", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP",
    "TMPDIR", "HOME", "USERPROFILE", "LANG", "LC_ALL", "TZ", "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE", "LOCALAPPDATA", "APPDATA", "HOMEDRIVE", "HOMEPATH",
}


def scrubbed_env(extra: dict | None = None, base: dict | None = None) -> dict:
    base = os.environ if base is None else base
    env = {k: v for k, v in base.items() if k in SAFE_ENV_KEYS}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["GIT_TERMINAL_PROMPT"] = "0"
    if extra:
        env.update(extra)
    return env


@dataclass
class RunResult:
    returncode: int | None
    output: str
    timed_out: bool = False
    cancelled: bool = False
    truncated: bool = False
    duration_s: float = 0.0

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out and not self.cancelled


class _ProcessGroup:
    """Everything a run starts dies when the run ends (LESSON L19).

    Windows: a Job Object with KILL_ON_JOB_CLOSE; processes spawned by the child stay in the
    job even after the child exits or detaches. POSIX: the child's own session/process group,
    killed with SIGKILL at the end (a process that calls setsid() itself can still escape)."""

    def __init__(self, proc: subprocess.Popen):
        self.proc = proc
        self.job = None
        self.pgid = None
        self.lock = threading.Lock()   # kill_all can race between the latch callback and finally
        if os.name == "nt":
            try:
                self.job = _win_job_for(proc)
            except Exception:
                self.job = None
        else:
            try:
                self.pgid = os.getpgid(proc.pid)
            except OSError:
                self.pgid = None

    def kill_all(self) -> None:
        with self.lock:
            self._kill_all()

    def _kill_all(self) -> None:
        if os.name == "nt":
            if self.job:
                import ctypes
                k32 = ctypes.windll.kernel32
                k32.TerminateJobObject(self.job, 1)
                k32.CloseHandle(self.job)
                self.job = None
            kill_tree(self.proc)
        elif self.pgid:
            try:
                os.killpg(self.pgid, signal.SIGKILL)
            except OSError:
                pass


def _win_job_for(proc: subprocess.Popen):
    import ctypes
    from ctypes import wintypes

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [(n, ctypes.c_ulonglong) for n in ("r_ops", "w_ops", "o_ops", "r_bytes", "w_bytes", "o_bytes")]

    class BASIC(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
                    ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD), ("SchedulingClass", wintypes.DWORD)]

    class EXTENDED(ctypes.Structure):
        _fields_ = [("Basic", BASIC), ("Io", IO_COUNTERS), ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t)]

    k32 = ctypes.windll.kernel32
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    job = k32.CreateJobObjectW(None, None)
    if not job:
        return None
    info = EXTENDED()
    info.Basic.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):  # 9 = extended limits
        k32.CloseHandle(job)
        return None
    if not k32.AssignProcessToJobObject(job, wintypes.HANDLE(int(proc._handle))):
        k32.CloseHandle(job)
        return None
    return job


def kill_tree(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        pass
    try:
        proc.kill()
    except Exception:
        pass


def run(argv: list[str], cwd: str | None = None, timeout: float = 60.0,
        latch: StopLatch | None = None, env: dict | None = None,
        max_output: int = 64_000, stdin_data: bytes | None = None) -> RunResult:
    """Run argv (never through a shell). Returns a RunResult; never raises on
    timeout or cancellation."""
    if latch is not None and latch.tripped:
        return RunResult(None, "", cancelled=True)
    kwargs: dict = {}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | getattr(subprocess, "CREATE_NO_WINDOW", 0)
    else:
        kwargs["start_new_session"] = True
    start = time.monotonic()
    proc = subprocess.Popen(
        argv, cwd=cwd, env=env if env is not None else scrubbed_env(),
        stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **kwargs)
    group = _ProcessGroup(proc)
    chunks: list[bytes] = []
    size = [0]
    truncated = [False]

    def reader():
        assert proc.stdout is not None
        for block in iter(lambda: proc.stdout.read(4096), b""):
            if size[0] < max_output:
                chunks.append(block[: max_output - size[0]])
            if size[0] + len(block) > max_output:
                truncated[0] = True
            size[0] += len(block)

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    if stdin_data is not None:
        try:
            proc.stdin.write(stdin_data)
            proc.stdin.close()
        except OSError:
            pass
    cancelled = False
    token = latch.on_trip(group.kill_all) if latch is not None else None
    timed_out = False
    try:
        while True:
            try:
                proc.wait(timeout=0.1)
                break
            except subprocess.TimeoutExpired:
                pass
            if latch is not None and latch.tripped:
                cancelled = True
                group.kill_all()
                break
            if time.monotonic() - start > timeout:
                timed_out = True
                group.kill_all()
                break
    finally:
        if token is not None:
            latch.remove(token)
        group.kill_all()  # whatever the run left behind dies with it (LESSON L19)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass
    t.join(timeout=5)
    for stream in (proc.stdout, proc.stdin):
        try:
            if stream:
                stream.close()
        except OSError:
            pass
    if latch is not None and latch.tripped and proc.returncode not in (0,):
        cancelled = True
    out = b"".join(chunks).decode("utf-8", errors="replace")
    return RunResult(None if (timed_out or cancelled) else proc.returncode, out,
                     timed_out=timed_out, cancelled=cancelled, truncated=truncated[0],
                     duration_s=round(time.monotonic() - start, 3))


def python_argv(template: list[str]) -> list[str]:
    """Replace the `{python}` placeholder with this interpreter (never `python`
    by name: on Windows that may be the Store stub, on Linux it may not exist)."""
    return [sys.executable if a == "{python}" else a for a in template]
