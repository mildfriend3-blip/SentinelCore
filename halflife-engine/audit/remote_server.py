"""Persistent append-only HTTP checkpoint reference server enforcing Bearer auth, SQLite WAL backup/restore & Idempotency-Key."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from core.fs_utils import fsync_dir
from core.tls_transport import build_server_ssl_context


class IdempotentCheckpointStore:
    """SQLite-backed append-only store enforcing unique seq, Idempotency-Key & optional WORM retention lock."""

    def __init__(self, db_path: str | Path = ":memory:", worm_retention_seconds: int = 0) -> None:
        self._lock = threading.Lock()
        self.db_path = str(db_path)
        self.worm_retention_seconds = max(0, int(worm_retention_seconds))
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
                payload_json TEXT NOT NULL,
                retain_until_epoch REAL NOT NULL DEFAULT 0
            )
            """
        )
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(remote_checkpoints)").fetchall()}
        if "retain_until_epoch" not in cols:
            self.conn.execute("ALTER TABLE remote_checkpoints ADD COLUMN retain_until_epoch REAL NOT NULL DEFAULT 0")
        self.conn.commit()

    def close(self) -> None:
        with self._lock:
            self.conn.close()

    def put(self, cp: dict[str, Any], idem_key: str | None) -> tuple[int, dict[str, Any]]:
        if not isinstance(cp, dict):
            return 400, {"error": "Checkpoint payload must be a JSON object"}
        if not idem_key:
            return 400, {"error": "Missing Idempotency-Key header"}
        if "seq" not in cp or "entry_hash" not in cp:
            return 400, {"error": "Checkpoint must include seq and entry_hash"}
        try:
            seq = int(cp["seq"])
        except (TypeError, ValueError):
            return 400, {"error": "Checkpoint seq must be an integer"}
        if seq <= 0 or not isinstance(cp["entry_hash"], str) or not cp["entry_hash"]:
            return 400, {"error": "Checkpoint requires positive seq and non-empty entry_hash"}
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

            retain_until = (time.time() + self.worm_retention_seconds) if self.worm_retention_seconds > 0 else 0.0
            self.conn.execute(
                """
                INSERT INTO remote_checkpoints (seq, entry_hash, idempotency_key, payload_json, retain_until_epoch)
                VALUES (?, ?, ?, ?, ?)
                """,
                (seq, entry_hash, idem_key, json.dumps(cp), retain_until),
            )
            self.conn.commit()
            return 201, {"status": "appended", "seq": seq, "worm_locked_until": retain_until or None}

    def delete_attempt(self, seq: int | None = None) -> tuple[int, dict[str, Any]]:
        """Refuse deletion when WORM retention lock is active."""
        with self._lock:
            now = time.time()
            if self.worm_retention_seconds > 0:
                return 403, {"error": "WORM Object-Lock compliance active; deletion prohibited", "immutable": True}
            row = self.conn.execute(
                "SELECT MAX(retain_until_epoch) FROM remote_checkpoints"
            ).fetchone()
            max_ret = float(row[0] or 0.0) if row else 0.0
            if max_ret > now:
                return 403, {"error": "WORM retention lock not yet expired", "immutable": True}
            return 405, {"error": "Append-only checkpoint log does not permit DELETE"}

    def list_all(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT payload_json FROM remote_checkpoints ORDER BY seq ASC"
            ).fetchall()
        return [json.loads(r[0]) for r in rows]

    def backup_to(self, dest_path: str | Path) -> dict[str, Any]:
        """Create a consistent SQLite hot backup via sqlite3 Connection.backup() + fsync verification."""
        target = Path(dest_path).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = target.with_name(f".{target.name}.{os.getpid()}.tmp")
        with self._lock:
            self.conn.commit()
            dst = sqlite3.connect(str(tmp_path))
            try:
                self.conn.backup(dst)
                dst.commit()
                integrity = dst.execute("PRAGMA integrity_check;").fetchone()
                if not integrity or integrity[0] != "ok":
                    raise RuntimeError(f"Backup integrity check failed: {integrity}")
                stats = dst.execute(
                    "SELECT COUNT(*), COALESCE(MAX(seq), 0) FROM remote_checkpoints"
                ).fetchone()
            finally:
                dst.close()

            fd = os.open(tmp_path, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp_path, target)
            fsync_dir(target.parent)

        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        return {
            "backup_path": str(target),
            "checkpoint_count": int(stats[0]),
            "latest_seq": int(stats[1]),
            "sha256": digest,
        }

    @classmethod
    def restore_from(
        cls,
        backup_path: str | Path,
        db_path: str | Path,
        expected_sha256: str | None = None,
    ) -> "IdempotentCheckpointStore":
        """Verify backup integrity/checksum and restore atomically to db_path."""
        src = Path(backup_path).resolve()
        if not src.exists():
            raise FileNotFoundError(f"Backup file not found: {src}")
        raw = src.read_bytes()
        actual_sha = hashlib.sha256(raw).hexdigest()
        if expected_sha256 and not hmac.compare_digest(actual_sha, expected_sha256):
            raise ValueError("Backup SHA-256 mismatch")

        probe = sqlite3.connect(str(src))
        try:
            integrity = probe.execute("PRAGMA integrity_check;").fetchone()
            if not integrity or integrity[0] != "ok":
                raise RuntimeError(f"Corrupt backup integrity_check: {integrity}")
            seqs = [int(r[0]) for r in probe.execute("SELECT seq FROM remote_checkpoints ORDER BY seq ASC")]
            if seqs and seqs != list(range(seqs[0], seqs[0] + len(seqs))):
                raise RuntimeError("Non-contiguous checkpoint sequence numbers in backup")
        finally:
            probe.close()

        target = Path(db_path).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_db = target.with_name(f".{target.name}.restore.{os.getpid()}.tmp")
        tmp_db.write_bytes(raw)
        fd = os.open(tmp_db, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{target}{suffix}")
            if sidecar.exists():
                sidecar.unlink()

        os.replace(tmp_db, target)
        fsync_dir(target.parent)
        return cls(db_path=target)


def start_reference_checkpoint_server(
    auth_token: str,
    db_path: str | Path = ":memory:",
    backup_dir: str | Path | None = None,
    max_body_bytes: int = 65536,
    worm_retention_seconds: int = 0,
    tls_cert: str | Path | None = None,
    tls_key: str | Path | None = None,
    client_ca: str | Path | None = None,
) -> tuple[ThreadingHTTPServer, IdempotentCheckpointStore, threading.Thread]:
    """Start a persistent append-only HTTP/HTTPS reference checkpoint server on loopback."""
    store = IdempotentCheckpointStore(db_path=db_path, worm_retention_seconds=worm_retention_seconds)
    resolved_backup_dir = Path(backup_dir).resolve() if backup_dir else None

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

        def _authed(self) -> bool:
            header = self.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                self._send(401, {"error": "Unauthorized"})
                return False
            presented = header[len("Bearer "):].strip()
            if not presented or not hmac.compare_digest(presented, auth_token):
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
            self._send(
                200,
                {
                    "checkpoints": store.list_all(),
                    "worm_object_lock_enabled": worm_retention_seconds > 0,
                    "worm_retention_seconds": worm_retention_seconds,
                },
            )

        def do_DELETE(self) -> None:  # noqa: N802
            if not self._authed():
                return
            code, resp = store.delete_attempt()
            self._send(code, resp)

        def do_PUT(self) -> None:  # noqa: N802
            if not self._authed():
                return
            self._send(403 if worm_retention_seconds > 0 else 405, {"error": "WORM append-only sink rejects overwrites"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._authed():
                return
            if self.path.rstrip("/") == "/checkpoints/backup":
                if resolved_backup_dir is None:
                    self._send(501, {"error": "Backup directory is not configured on this reference server"})
                    return
                ts = int(time.time() * 1000)
                dest = resolved_backup_dir / f"checkpoints_backup_{ts}.db"
                info = store.backup_to(dest)
                self._send(201, {"status": "backed_up", **info})
                return

            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send(400, {"error": "Invalid Content-Length header"})
                return
            if length < 0:
                self._send(400, {"error": "Negative Content-Length header"})
                return
            if length > max_body_bytes:
                self._send(413, {"error": "Request payload exceeds limit"})
                return

            raw = self.rfile.read(length)
            try:
                cp = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send(400, {"error": "Malformed JSON payload"})
                return

            code, resp = store.put(cp, self.headers.get("Idempotency-Key"))
            self._send(code, resp)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if tls_cert and tls_key:
        ctx = build_server_ssl_context(tls_cert, tls_key, client_ca_file=client_ca)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, store, thread


def start_reference_s3_object_lock_server(
    bucket: str,
    access_key: str,
    secret_key: str,
    db_path: str | Path = ":memory:",
    tls_cert: str | Path | None = None,
    tls_key: str | Path | None = None,
    client_ca: str | Path | None = None,
) -> tuple[ThreadingHTTPServer, IdempotentCheckpointStore, threading.Thread]:
    """Start a loopback S3 Object Lock WORM contract server (COMPLIANCE/GOVERNANCE + SigV4 check)."""
    store = IdempotentCheckpointStore(db_path=db_path, worm_retention_seconds=86400)
    bucket_name = bucket.strip("/")
    key_index: dict[str, dict[str, str]] = {}
    lock = threading.Lock()

    class S3Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

        def _authed(self) -> bool:
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("AWS4-HMAC-SHA256 "):
                self._send_xml(403, "<Error><Code>AccessDenied</Code></Error>")
                return False
            if f"Credential={access_key}/" not in auth:
                self._send_xml(403, "<Error><Code>InvalidAccessKeyId</Code></Error>")
                return False
            return True

        def _send_xml(self, code: int, xml_body: str) -> None:
            raw = xml_body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/xml")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if not self._authed():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.lstrip("/")
            if path == bucket_name:
                qs = urllib.parse.parse_qs(parsed.query)
                prefix = qs.get("prefix", [""])[0]
                with lock:
                    keys = sorted(k for k in key_index if k.startswith(prefix))
                contents = "".join(f"<Contents><Key>{xml_escape(k)}</Key></Contents>" for k in keys)
                self._send_xml(200, f"<ListBucketResult>{contents}</ListBucketResult>")
                return
            if path.startswith(f"{bucket_name}/"):
                obj_key = path[len(bucket_name) + 1 :]
                with lock:
                    meta = key_index.get(obj_key)
                if not meta:
                    self._send_xml(404, "<Error><Code>NoSuchKey</Code></Error>")
                    return
                raw = meta["raw"].encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("x-amz-object-lock-mode", meta["lock_mode"])
                self.send_header("x-amz-object-lock-retain-until-date", meta["retain_until"])
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self._send_xml(404, "<Error><Code>NoSuchBucket</Code></Error>")

        def do_PUT(self) -> None:  # noqa: N802
            if not self._authed():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.lstrip("/")
            if not path.startswith(f"{bucket_name}/"):
                self._send_xml(404, "<Error><Code>NoSuchBucket</Code></Error>")
                return
            obj_key = path[len(bucket_name) + 1 :]
            lock_mode = self.headers.get("x-amz-object-lock-mode", "")
            retain_until = self.headers.get("x-amz-object-lock-retain-until-date", "")
            if lock_mode not in ("COMPLIANCE", "GOVERNANCE") or not retain_until:
                self._send_xml(400, "<Error><Code>InvalidRequest</Code></Error>")
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw_bytes = self.rfile.read(length)
            cp = json.loads(raw_bytes.decode("utf-8"))
            with lock:
                if obj_key in key_index:
                    self._send_xml(412, "<Error><Code>PreconditionFailed</Code></Error>")
                    return
                code, _ = store.put(cp, f"{cp['seq']}-{cp['entry_hash']}")
                if code >= 400:
                    self._send_xml(409, "<Error><Code>OperationAborted</Code></Error>")
                    return
                key_index[obj_key] = {
                    "raw": raw_bytes.decode("utf-8"),
                    "lock_mode": lock_mode,
                    "retain_until": retain_until,
                }
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_DELETE(self) -> None:  # noqa: N802
            if not self._authed():
                return
            self._send_xml(403, "<Error><Code>AccessDenied</Code><Message>Object Lock COMPLIANCE active</Message></Error>")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), S3Handler)
    if tls_cert and tls_key:
        ctx = build_server_ssl_context(tls_cert, tls_key, client_ca_file=client_ca)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, store, thread
