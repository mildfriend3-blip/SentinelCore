"""Optional Linux FUSE mount adapter for HalfLifeFS (requires /dev/fuse + fusepy)."""

from __future__ import annotations

import errno
import os
import stat
import sys
import time
from pathlib import Path

ENGINE_ROOT = Path(__file__).resolve().parents[1]
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from core.engine import HalfLifeEngine, RecordExpiredError

try:
    from fuse import FUSE, FuseOSError, Operations  # type: ignore
except ImportError:
    FUSE = None
    FuseOSError = OSError
    Operations = object


class HalfLifeFuseFS(Operations):  # type: ignore[misc]
    """Exposes active HalfLifeFS records under /records/<record_id>."""

    def __init__(self, engine: HalfLifeEngine) -> None:
        self.engine = engine

    def _active_map(self) -> dict[str, dict]:
        return {
            r["record_id"]: r
            for r in self.engine.list_records()
            if r["status"] == "ACTIVE" and not r["key_destroyed"]
        }

    def getattr(self, path: str, fh=None):  # noqa: ANN001, ANN201
        now = time.time()
        if path in ("/", "/records"):
            return {
                "st_mode": (stat.S_IFDIR | 0o555),
                "st_nlink": 2,
                "st_ctime": now,
                "st_mtime": now,
                "st_atime": now,
            }
        if path.startswith("/records/"):
            rid = path.split("/", 2)[2]
            rec = self._active_map().get(rid)
            if not rec:
                raise FuseOSError(errno.ENOENT)
            return {
                "st_mode": (stat.S_IFREG | 0o444),
                "st_nlink": 1,
                "st_size": rec["plaintext_size"],
                "st_ctime": rec["created_at"],
                "st_mtime": rec["created_at"],
                "st_atime": now,
            }
        raise FuseOSError(errno.ENOENT)

    def readdir(self, path: str, fh):  # noqa: ANN001, ANN201
        if path == "/":
            return [".", "..", "records"]
        if path == "/records":
            return [".", "..", *sorted(self._active_map().keys())]
        return [".", ".."]

    def open(self, path: str, flags: int) -> int:
        if not path.startswith("/records/"):
            raise FuseOSError(errno.ENOENT)
        if (flags & os.O_ACCMODE) != os.O_RDONLY:
            raise FuseOSError(errno.EACCES)
        rid = path.split("/", 2)[2]
        if rid not in self._active_map():
            raise FuseOSError(errno.EACCES)
        return 0

    def read(self, path: str, size: int, offset: int, fh) -> bytes:  # noqa: ANN001
        rid = path.split("/", 2)[2]
        try:
            data = self.engine.read_record(rid, actor="fuse-mount")
        except (KeyError, RecordExpiredError) as exc:
            raise FuseOSError(errno.EACCES) from exc
        return data[offset : offset + size]


def mount_halflife_fuse(data_dir: str, mount_point: str, foreground: bool = True) -> None:
    """Mount HalfLifeFS on Linux systems with /dev/fuse and fusepy installed."""
    if FUSE is None:
        raise RuntimeError("fusepy is not installed. Run `pip install fusepy` on a Linux host.")
    if not os.path.exists("/dev/fuse"):
        raise RuntimeError("/dev/fuse is not available in this environment.")
    engine = HalfLifeEngine(data_dir)
    FUSE(HalfLifeFuseFS(engine), mount_point, nothreads=True, foreground=foreground)
