"""Independent, idempotent checkpoint storage sinks (local separate dir or remote HTTP)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from core.fs_utils import file_lock, fsync_dir


class CheckpointConflictError(RuntimeError):
    """Raised when an external sink already holds a conflicting entry_hash for a seq."""


class CheckpointSink:
    """Abstract idempotent sink for externally anchored audit checkpoints."""

    sink_type: str = "base"
    location: str = ""
    is_independent: bool = False

    def append(self, checkpoint: dict[str, Any]) -> None:
        raise NotImplementedError

    def fetch_all(self) -> list[dict[str, Any]]:
        raise NotImplementedError

    def exists(self) -> bool:
        raise NotImplementedError


class FileCheckpointSink(CheckpointSink):
    """Idempotent append-only file sink stored outside DB and config directories."""

    sink_type = "independent-file"

    def __init__(self, path: Path, protected_dirs: tuple[Path, ...] = ()) -> None:
        self.path = path.resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock_path = self.path.with_name(f".{self.path.name}.lock")
        self.location = str(self.path)
        parent = self.path.parent
        self.is_independent = all(parent != d.resolve() for d in protected_dirs)

    def exists(self) -> bool:
        return self.path.exists()

    def _read_unlocked(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        entries = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                entries.append(json.loads(line))
        return entries

    def append(self, checkpoint: dict[str, Any]) -> None:
        seq = int(checkpoint["seq"])
        entry_hash = checkpoint["entry_hash"]
        with file_lock(self.lock_path, exclusive=True):
            for existing in self._read_unlocked():
                if int(existing["seq"]) == seq:
                    if existing["entry_hash"] == entry_hash:
                        return  # Idempotent retry: exact checkpoint already persisted
                    raise CheckpointConflictError(
                        f"Conflicting checkpoint at seq={seq}: existing={existing['entry_hash']} new={entry_hash}"
                    )
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(checkpoint) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            fsync_dir(self.path.parent)

    def fetch_all(self) -> list[dict[str, Any]]:
        with file_lock(self.lock_path, exclusive=False):
            return self._read_unlocked()


class RemoteAppendCheckpointSink(CheckpointSink):
    """Idempotent remote append-only HTTP checkpoint sink with separate credentials."""

    sink_type = "remote-append-http"
    is_independent = True

    def __init__(self, url: str, auth_token: str | None = None, timeout: float = 5.0) -> None:
        self.url = url.rstrip("/")
        self.location = self.url
        self._auth_token = auth_token
        self._timeout = timeout

    def _headers(self, json_body: bool = False, idempotency_key: str | None = None) -> dict[str, str]:
        hdrs: dict[str, str] = {}
        if json_body:
            hdrs["Content-Type"] = "application/json"
        if idempotency_key:
            hdrs["Idempotency-Key"] = idempotency_key
        if self._auth_token:
            hdrs["Authorization"] = f"Bearer {self._auth_token}"
        return hdrs

    def exists(self) -> bool:
        try:
            req = urllib.request.Request(self.url, headers=self._headers(), method="GET")
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                return resp.status == 200
        except urllib.error.HTTPError as err:
            err.close()
            return False
        except urllib.error.URLError:
            return False

    def append(self, checkpoint: dict[str, Any]) -> None:
        idem_key = f"{checkpoint['seq']}-{checkpoint['entry_hash']}"
        data = json.dumps(checkpoint).encode("utf-8")
        req = urllib.request.Request(
            self.url,
            data=data,
            headers=self._headers(json_body=True, idempotency_key=idem_key),
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                if resp.status not in (200, 201, 204):
                    raise RuntimeError(f"Remote checkpoint sink returned HTTP {resp.status}")
        except urllib.error.HTTPError as err:
            code = err.code
            err.close()
            if code == 409:
                # Verify if the conflict is an idempotent duplicate or a true hash mismatch
                for existing in self.fetch_all():
                    if int(existing["seq"]) == int(checkpoint["seq"]):
                        if existing["entry_hash"] == checkpoint["entry_hash"]:
                            return
                        raise CheckpointConflictError(f"Remote checkpoint hash mismatch at seq={checkpoint['seq']}") from None
            raise RuntimeError(f"Remote checkpoint sink returned HTTP {code}") from None

    def fetch_all(self) -> list[dict[str, Any]]:
        req = urllib.request.Request(self.url, headers=self._headers(), method="GET")
        with urllib.request.urlopen(req, timeout=self._timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            if isinstance(payload, list):
                return payload
            return list(payload.get("checkpoints", []))
