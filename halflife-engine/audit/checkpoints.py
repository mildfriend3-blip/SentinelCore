"""Independent checkpoint storage sinks (local separate dir or remote append-only HTTP)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


class CheckpointSink:
    """Abstract sink for externally anchored audit checkpoints."""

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
    """Append-only file sink stored outside the DB and config directories."""

    sink_type = "independent-file"

    def __init__(self, path: Path, protected_dirs: tuple[Path, ...] = ()) -> None:
        self.path = path.resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.location = str(self.path)
        parent = self.path.parent
        self.is_independent = all(parent != d.resolve() for d in protected_dirs)

    def exists(self) -> bool:
        return self.path.exists()

    def append(self, checkpoint: dict[str, Any]) -> None:
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(checkpoint) + "\n")
            fh.flush()

    def fetch_all(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        entries = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                entries.append(json.loads(line))
        return entries


class RemoteAppendCheckpointSink(CheckpointSink):
    """Remote append-only HTTP checkpoint sink with separate access credentials."""

    sink_type = "remote-append-http"
    is_independent = True

    def __init__(self, url: str, auth_token: str | None = None, timeout: float = 5.0) -> None:
        self.url = url.rstrip("/")
        self.location = self.url
        self._auth_token = auth_token
        self._timeout = timeout

    def _headers(self, json_body: bool = False) -> dict[str, str]:
        hdrs: dict[str, str] = {}
        if json_body:
            hdrs["Content-Type"] = "application/json"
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
        data = json.dumps(checkpoint).encode("utf-8")
        req = urllib.request.Request(
            self.url,
            data=data,
            headers=self._headers(json_body=True),
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                if resp.status not in (200, 201, 204):
                    raise RuntimeError(f"Remote checkpoint sink returned HTTP {resp.status}")
        except urllib.error.HTTPError as err:
            code = err.code
            err.close()
            raise RuntimeError(f"Remote checkpoint sink returned HTTP {code}") from None

    def fetch_all(self) -> list[dict[str, Any]]:
        req = urllib.request.Request(self.url, headers=self._headers(), method="GET")
        with urllib.request.urlopen(req, timeout=self._timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            if isinstance(payload, list):
                return payload
            return list(payload.get("checkpoints", []))
