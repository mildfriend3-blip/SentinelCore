"""Persistent append-only HTTP checkpoint server enforcing Bearer auth & Idempotency-Key."""

from __future__ import annotations

import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


class IdempotentCheckpointStore:
    """SQLite-backed append-only store enforcing unique seq & Idempotency-Key across restarts."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._lock = threading.Lock()
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode = WAL;")
        self.conn.execute("PRAGMA synchronous = FULL;")
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS remote_checkpoints (
                seq INTEGER PRIMARY KEY,
                entry_hash TEXT NOT NULL,
                idempotency_key TEXT UNIQUE NOT NULL,
                payload_json TEXT NOT NULL
            )
            """
        )
        self.conn.commit()

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    def put(self, cp: dict[str, Any], idem_key: str | None) -> tuple[int, dict[str, Any]]:
        if not idem_key:
            return 400, {"error": "Missing Idempotency-Key header"}
        if "seq" not in cp or "entry_hash" not in cp:
            return 400, {"error": "Checkpoint must include seq and entry_hash"}
        seq = int(cp["seq"])
        entry_hash = cp["entry_hash"]

        with self._lock:
            by_key = self.conn.execute(
                "SELECT seq, entry_hash FROM remote_checkpoints WHERE idempotency_key = ?",
                (idem_key,),
            ).fetchone()
            if by_key:
                if int(by_key[0]) == seq and by_key[1] == entry_hash:
                    return 200, {"status": "idempotent_replay", "seq": seq}
                return 409, {"error": "Idempotency-Key reused with different payload"}

            by_seq = self.conn.execute(
                "SELECT entry_hash FROM remote_checkpoints WHERE seq = ?",
                (seq,),
            ).fetchone()
            if by_seq:
                if by_seq[0] == entry_hash:
                    return 200, {"status": "duplicate_accepted", "seq": seq}
                return 409, {"error": f"Conflicting entry_hash for seq={seq}"}

            self.conn.execute(
                """
                INSERT INTO remote_checkpoints (seq, entry_hash, idempotency_key, payload_json)
                VALUES (?, ?, ?, ?)
                """,
                (seq, entry_hash, idem_key, json.dumps(cp)),
            )
            self.conn.commit()
            return 201, {"status": "appended", "seq": seq}

    def list_all(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT payload_json FROM remote_checkpoints ORDER BY seq ASC"
            ).fetchall()
        return [json.loads(r[0]) for r in rows]


def start_reference_checkpoint_server(
    auth_token: str,
    db_path: str | Path = ":memory:",
) -> tuple[ThreadingHTTPServer, IdempotentCheckpointStore, threading.Thread]:
    """Start a persistent append-only HTTP checkpoint server on an ephemeral localhost port."""
    store = IdempotentCheckpointStore(db_path=db_path)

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
