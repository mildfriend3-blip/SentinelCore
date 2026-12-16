"""Reference append-only HTTP checkpoint server enforcing Bearer auth & Idempotency-Key."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class IdempotentCheckpointStore:
    """Thread-safe append-only store enforcing unique seq & Idempotency-Key semantics."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.entries: list[dict[str, Any]] = []
        self._by_seq: dict[int, dict[str, Any]] = {}
        self._by_idem_key: dict[str, dict[str, Any]] = {}

    def put(self, cp: dict[str, Any], idem_key: str | None) -> tuple[int, dict[str, Any]]:
        if not idem_key:
            return 400, {"error": "Missing Idempotency-Key header"}
        if "seq" not in cp or "entry_hash" not in cp:
            return 400, {"error": "Checkpoint must include seq and entry_hash"}
        seq = int(cp["seq"])
        entry_hash = cp["entry_hash"]

        with self._lock:
            if idem_key in self._by_idem_key:
                prev = self._by_idem_key[idem_key]
                if int(prev["seq"]) == seq and prev["entry_hash"] == entry_hash:
                    return 200, {"status": "idempotent_replay", "seq": seq}
                return 409, {"error": "Idempotency-Key reused with different payload"}

            if seq in self._by_seq:
                existing = self._by_seq[seq]
                if existing["entry_hash"] == entry_hash:
                    self._by_idem_key[idem_key] = existing
                    return 200, {"status": "duplicate_accepted", "seq": seq}
                return 409, {"error": f"Conflicting entry_hash for seq={seq}"}

            self.entries.append(cp)
            self._by_seq[seq] = cp
            self._by_idem_key[idem_key] = cp
            return 201, {"status": "appended", "seq": seq}

    def list_all(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self.entries)


def start_reference_checkpoint_server(auth_token: str) -> tuple[ThreadingHTTPServer, IdempotentCheckpointStore, threading.Thread]:
    """Start a reference append-only HTTP checkpoint server on an ephemeral localhost port."""
    store = IdempotentCheckpointStore()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

        def _authed(self) -> bool:
            if self.headers.get("Authorization") != f"Bearer {auth_token}":
                self._send(401, {"error": "Unauthorized"})
                return False
            return True

        def _send(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if not self._authed():
                return
            self._send(200, {"checkpoints": store.list_all()})

        def do_POST(self) -> None:  # noqa: N802
            if not self._authed():
                return
            length = int(self.headers.get("Content-Length", "0"))
            cp = json.loads(self.rfile.read(length).decode("utf-8"))
            code, resp = store.put(cp, self.headers.get("Idempotency-Key"))
            self._send(code, resp)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, store, thread
