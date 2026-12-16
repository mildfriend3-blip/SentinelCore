"""Filesystem durability and cross-process locking helpers."""

from __future__ import annotations

import errno
import fcntl
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


class DirectorySyncError(OSError):
    """Raised when directory durability synchronization (fsync) fails."""


def fsync_dir(dir_path: Path) -> None:
    """Fsync a directory descriptor, raising DirectorySyncError on failure."""
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    try:
        dfd = os.open(str(dir_path), flags)
    except OSError as exc:
        raise DirectorySyncError(exc.errno, f"Failed to open directory for fsync ({dir_path}): {exc.strerror}") from exc
    try:
        os.fsync(dfd)
    except OSError as exc:
        if os.environ.get("SENTINELCORE_ALLOW_UNSYNCED_DIR") == "1" and exc.errno in (errno.EINVAL, errno.ENOTSUP):
            return
        raise DirectorySyncError(exc.errno, f"Directory fsync failed ({dir_path}): {exc.strerror}") from exc
    finally:
        os.close(dfd)


@contextmanager
def file_lock(lock_path: Path, exclusive: bool = True) -> Iterator[None]:
    """Acquire an advisory POSIX flock across threads and processes."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        fcntl.flock(fd, mode)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def atomic_write_bytes(target_path: Path, data: bytes, crash_after_temp_hook: bool = False) -> None:
    """Write data to a sibling temp file, fsync it, atomically replace target, and fsync dir."""
    tmp_path = target_path.with_name(f".{target_path.name}.tmp.{os.getpid()}")
    with tmp_path.open("wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    if crash_after_temp_hook:
        os._exit(137)
    os.replace(tmp_path, target_path)
    fsync_dir(target_path.parent)
