# -*- coding: utf-8 -*-
"""Cross-platform sidecar file locking helper (`<path>.lock`).

License: Apache-2.0 (see LICENSE and NOTICE).

Locking a dedicated sidecar file ensures concurrent readers on Windows never
fail with `PermissionError` while a writer holds an exclusive append lock.
"""
from __future__ import annotations

import contextlib
import os
import sys
import time


@contextlib.contextmanager
def _sidecar_file_lock(path: str):
    """Acquire an exclusive lock on `<path>.lock` without locking `<path>` itself."""
    lock_path = f"{path}.lock"
    parent_dir = os.path.dirname(os.path.abspath(lock_path))
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    with open(lock_path, "a+b") as lock_file:
        if sys.platform == "win32":
            import msvcrt

            deadline = time.monotonic() + 30.0
            while True:
                lock_file.seek(0)
                try:
                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.005)
        else:
            import fcntl

            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            yield lock_file
        finally:
            if sys.platform == "win32":
                import msvcrt

                lock_file.seek(0)
                try:
                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            else:
                import fcntl

                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
    if sys.platform != "win32":
        try:
            os.chmod(lock_path, 0o600)
        except OSError:
            pass
