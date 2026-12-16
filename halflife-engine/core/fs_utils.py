"""Filesystem durability helpers (fsync and atomic write-replace)."""

from __future__ import annotations

import os
from pathlib import Path


def fsync_dir(dir_path: Path) -> None:
    """Fsync a directory descriptor when supported by the OS/filesystem."""
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    try:
        dfd = os.open(str(dir_path), flags)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        os.close(dfd)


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
