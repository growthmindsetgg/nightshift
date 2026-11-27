"""Filesystem helpers."""
from __future__ import annotations

import os
import shutil
import stat
import sys
import time
from pathlib import Path


def _make_writable_and_retry(func, path, _exc):
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
        func(path)
    except OSError:
        pass


def force_rmtree(path, attempts: int = 3) -> bool:
    """Delete a directory tree even when it contains read-only files (git
    marks its object files read-only, which makes plain rmtree fail on
    Windows; LESSON L6). Returns True when the path is gone."""
    p = Path(path)
    for i in range(attempts):
        if not p.exists():
            return True
        if sys.version_info >= (3, 12):
            shutil.rmtree(p, onexc=_make_writable_and_retry)
        else:  # pragma: no cover - 3.11
            shutil.rmtree(p, onerror=_make_writable_and_retry)
        if not p.exists():
            return True
        time.sleep(0.3 * (i + 1))
    return not p.exists()
