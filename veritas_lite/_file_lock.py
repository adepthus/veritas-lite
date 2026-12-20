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
from typing import Union


def reject_symlink_path(path: Union[str, os.PathLike]) -> str:
    """Fail closed if ``path`` itself is a symbolic link."""
    p = os.fspath(path)
    if os.path.islink(p):
        raise OSError(f"Refusing symlink path: {p!r}")
    return p


def fsync_parent_dir(path: Union[str, os.PathLike]) -> None:
    """Flush parent directory entry to disk on POSIX (no-op on Windows)."""
    if sys.platform == "win32" or not hasattr(os, "O_RDONLY"):
        return
    parent = os.path.dirname(os.path.abspath(os.fspath(path))) or "."
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    dir_fd = os.open(parent, flags)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


@contextlib.contextmanager
def open_read_no_symlink(path: Union[str, os.PathLike]):
    """Open an existing file for binary reading without following symlinks."""
    p = reject_symlink_path(path)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(p, flags)
    with os.fdopen(fd, "rb") as handle:
        yield handle


@contextlib.contextmanager
def open_append_no_symlink(path: Union[str, os.PathLike], *, mode: int = 0o600):
    """Open a file for binary read/append without following symlinks; fsync parent dir on creation."""
    p = reject_symlink_path(path)
    parent_dir = os.path.dirname(os.path.abspath(p))
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    existed = os.path.lexists(p)
    flags = (
        os.O_RDWR
        | os.O_CREAT
        | os.O_APPEND
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    fd = os.open(p, flags, mode)
    with os.fdopen(fd, "a+b") as handle:
        yield handle
    if not existed:
        fsync_parent_dir(p)
    if sys.platform != "win32":
        try:
            os.chmod(p, mode)
        except OSError:
            pass


@contextlib.contextmanager
def _sidecar_file_lock(path: str):
    """Acquire an exclusive lock on `<path>.lock` without locking `<path>` itself."""
    target_path = reject_symlink_path(path)
    lock_path = reject_symlink_path(f"{target_path}.lock")
    parent_dir = os.path.dirname(os.path.abspath(lock_path))
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    lock_existed = os.path.lexists(lock_path)
    flags = (
        os.O_RDWR
        | os.O_CREAT
        | os.O_APPEND
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    fd = os.open(lock_path, flags, 0o600)
    with os.fdopen(fd, "a+b") as lock_file:
        if not lock_existed:
            fsync_parent_dir(lock_path)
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
