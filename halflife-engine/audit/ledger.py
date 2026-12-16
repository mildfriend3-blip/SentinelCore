"""Tamper-evident SHA-256 hash-chained & HMAC-checkpointed audit ledger with outbox reconciliation."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from audit.checkpoints import CheckpointSink, FileCheckpointSink

GENESIS_HASH = "0" * 64


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


class AuditLedger:
    """Thread-safe SQLite audit log with SHA-256 chains, HMAC tags, and durable checkpoint outbox."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        signing_key: bytes | None = None,
        checkpoint_path: Path | None = None,
        checkpoint_sink: CheckpointSink | None = None,
        lock: threading.RLock | None = None,
        strict_checkpoints: bool = False,
    ) -> None:
        self.conn = conn
        self._signing_key = signing_key
        self.strict_checkpoints = strict_checkpoints
        if checkpoint_sink is not None:
            self.checkpoint_sink: CheckpointSink | None = checkpoint_sink
        elif checkpoint_path is not None:
            self.checkpoint_sink = FileCheckpointSink(checkpoint_path)
        else:
            self.checkpoint_sink = None
        self._lock = lock or threading.RLock()

        with self._lock:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    org_id TEXT NOT NULL DEFAULT 'default',
                    record_id TEXT,
                    actor TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    hmac_tag TEXT NOT NULL DEFAULT ''
                )
                """
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS checkpoint_outbox (
                    seq INTEGER PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT NOT NULL DEFAULT ''
                )
                """
            )
            cols = {r[1] for r in self.conn.execute("PRAGMA table_info(audit_events)").fetchall()}
            if "hmac_tag" not in cols:
                self.conn.execute("ALTER TABLE audit_events ADD COLUMN hmac_tag TEXT NOT NULL DEFAULT ''")
            if "org_id" not in cols:
                self.conn.execute("ALTER TABLE audit_events ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default'")
            self.conn.commit()

    def _compute_hmac(self, entry_hash: str) -> str:
        if not self._signing_key:
            return ""
        return hmac.new(self._signing_key, entry_hash.encode("utf-8"), hashlib.sha256).hexdigest()

    def _last_hash(self) -> str:
        row = self.conn.execute(
            "SELECT entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return row[0] if row else GENESIS_HASH

    def pending_checkpoint_count(self) -> int:
        with self._lock:
            row = self.conn.execute("SELECT COUNT(*) FROM checkpoint_outbox").fetchone()
            return int(row[0]) if row else 0

    def reconcile_checkpoints(self) -> dict[str, Any]:
        """Flush pending outbox checkpoints in seq order; keeps failed entries queued for retry."""
        with self._lock:
            if not (self.checkpoint_sink and self._signing_key):
                return {"flushed": 0, "pending": self.pending_checkpoint_count(), "errors": []}

            rows = self.conn.execute(
                "SELECT seq, payload_json, attempts FROM checkpoint_outbox ORDER BY seq ASC"
            ).fetchall()
            flushed = 0
            errors: list[str] = []
            for seq, payload_json, attempts in rows:
                cp = json.loads(payload_json)
                try:
                    self.checkpoint_sink.append(cp)
                    if os.environ.get("SENTINELCORE_CRASH_HOOK") == "after_sink_append":
                        os._exit(137)
                    self.conn.execute("DELETE FROM checkpoint_outbox WHERE seq = ?", (seq,))
                    self.conn.commit()
                    flushed += 1
                except Exception as exc:  # noqa: BLE001
                    err_msg = str(exc)
                    errors.append(f"seq={seq}: {err_msg}")
                    self.conn.execute(
                        "UPDATE checkpoint_outbox SET attempts = ?, last_error = ? WHERE seq = ?",
                        (attempts + 1, err_msg, seq),
                    )
                    self.conn.commit()
                    break  # Preserve strict ordering on transient sink outage
            return {
                "flushed": flushed,
                "pending": self.pending_checkpoint_count(),
                "errors": errors,
            }

    def resync_missing_checkpoints(self) -> dict[str, Any]:
        """Re-ship committed audit events missing after a remote checkpoint backup rollback."""
        with self._lock:
            outbox_res = self.reconcile_checkpoints()
            if not (self.checkpoint_sink and self._signing_key):
                return {**outbox_res, "backfilled": 0}

            remote = {int(c["seq"]): c["entry_hash"] for c in self.checkpoint_sink.fetch_all()}
            rows = self.conn.execute(
                "SELECT seq, entry_hash, hmac_tag, timestamp FROM audit_events ORDER BY seq ASC"
            ).fetchall()
            backfilled = 0
            for seq, entry_hash, hmac_tag, ts in rows:
                s_id = int(seq)
                if s_id in remote:
                    if remote[s_id] != entry_hash:
                        raise RuntimeError(f"Remote checkpoint hash mismatch at seq={s_id}")
                    continue
                self.checkpoint_sink.append(
                    {"seq": s_id, "entry_hash": entry_hash, "hmac_tag": hmac_tag, "timestamp": ts}
                )
                backfilled += 1
            return {
                "flushed": outbox_res["flushed"],
                "backfilled": backfilled,
                "pending": self.pending_checkpoint_count(),
                "errors": outbox_res["errors"],
            }

    def append(
        self,
        event_type: str,
        record_id: str | None,
        actor: str,
        details: dict[str, Any] | None = None,
        timestamp: str | None = None,
        org_id: str = "default",
    ) -> dict[str, Any]:
        """Append a hash-chained + HMAC-signed event and enqueue/flush its external checkpoint."""
        with self._lock:
            ts = timestamp or datetime.now(timezone.utc).isoformat()
            details_obj = details or {}
            details_json = _canonical_json(details_obj)
            prev_hash = self._last_hash()

            body = {
                "timestamp": ts,
                "event_type": event_type,
                "org_id": org_id,
                "record_id": record_id,
                "actor": actor,
                "details": details_obj,
                "prev_hash": prev_hash,
            }
            entry_hash = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
            hmac_tag = self._compute_hmac(entry_hash)

            cur = self.conn.execute(
                """
                INSERT INTO audit_events (
                    timestamp, event_type, org_id, record_id, actor, details_json, prev_hash, entry_hash, hmac_tag
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, event_type, org_id, record_id, actor, details_json, prev_hash, entry_hash, hmac_tag),
            )
            seq = cur.lastrowid

            checkpoint_synced = True
            if self.checkpoint_sink and self._signing_key:
                cp = {"seq": seq, "entry_hash": entry_hash, "hmac_tag": hmac_tag, "timestamp": ts}
                # Step 1: Commit SQLite durability first so the external sink never sees an uncommitted seq
                self.conn.execute(
                    "INSERT INTO checkpoint_outbox (seq, payload_json, attempts, last_error) VALUES (?, ?, 0, '')",
                    (seq, json.dumps(cp)),
                )
                self.conn.commit()
                if os.environ.get("SENTINELCORE_CRASH_HOOK") == "after_sqlite_commit":
                    os._exit(137)

                # Step 2: Flush idempotently; in strict mode, compensate local DB on sink failure
                rec = self.reconcile_checkpoints()
                checkpoint_synced = rec["pending"] == 0
                if self.strict_checkpoints and not checkpoint_synced:
                    self.conn.execute("DELETE FROM checkpoint_outbox WHERE seq = ?", (seq,))
                    self.conn.execute("DELETE FROM audit_events WHERE seq = ?", (seq,))
                    self.conn.commit()
                    err_detail = "; ".join(rec["errors"]) if rec["errors"] else "sink unavailable"
                    raise RuntimeError(f"Strict checkpoint delivery failed: {err_detail}")
            else:
                self.conn.commit()

            return {
                "seq": seq,
                "timestamp": ts,
                "event_type": event_type,
                "org_id": org_id,
                "record_id": record_id,
                "actor": actor,
                "details": details_obj,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "hmac_tag": hmac_tag,
                "checkpoint_synced": checkpoint_synced,
            }

    def list_events(self, limit: int = 100, org_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if org_id is not None:
                rows = self.conn.execute(
                    """
                    SELECT seq, timestamp, event_type, org_id, record_id, actor, details_json, prev_hash, entry_hash, hmac_tag
                    FROM audit_events
                    WHERE org_id = ?
                    ORDER BY seq DESC
                    LIMIT ?
                    """,
                    (org_id, limit),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    """
                    SELECT seq, timestamp, event_type, org_id, record_id, actor, details_json, prev_hash, entry_hash, hmac_tag
                    FROM audit_events
                    ORDER BY seq DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
        return [
            {
                "seq": r[0],
                "timestamp": r[1],
                "event_type": r[2],
                "org_id": r[3],
                "record_id": r[4],
                "actor": r[5],
                "details": json.loads(r[6]),
                "prev_hash": r[7],
                "entry_hash": r[8],
                "hmac_tag": r[9],
            }
            for r in rows
        ]

    def verify_chain(self, require_checkpoints: bool = True, org_id: str | None = None) -> dict[str, Any]:
        """Verify SHA-256 chain, HMAC tags, and complete checkpoints; scope stats when org_id is set."""
        with self._lock:
            rows = self.conn.execute(
                """
                SELECT seq, timestamp, event_type, org_id, record_id, actor, details_json, prev_hash, entry_hash, hmac_tag
                FROM audit_events
                ORDER BY seq ASC
                """
            ).fetchall()

            expected_prev = GENESIS_HASH
            db_hashes: dict[int, str] = {}
            org_count = 0
            org_last_hash = GENESIS_HASH

            for row in rows:
                seq, ts, ev_type, row_org, rec_id, actor, details_json, prev_hash, entry_hash, hmac_tag = row
                if org_id is not None and row_org == org_id:
                    org_count += 1
                    org_last_hash = entry_hash

                if prev_hash != expected_prev:
                    return self._scoped_failure(org_id, seq, "prev_hash mismatch")

                body = {
                    "timestamp": ts,
                    "event_type": ev_type,
                    "org_id": row_org,
                    "record_id": rec_id,
                    "actor": actor,
                    "details": json.loads(details_json),
                    "prev_hash": prev_hash,
                }
                computed = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
                if computed != entry_hash:
                    return self._scoped_failure(org_id, seq, "entry_hash mismatch (record tampered)")

                if self._signing_key:
                    expected_hmac = self._compute_hmac(entry_hash)
                    if not hmac.compare_digest(hmac_tag, expected_hmac):
                        return self._scoped_failure(org_id, seq, "hmac_tag mismatch (forged without audit key)")

                db_hashes[seq] = entry_hash
                expected_prev = entry_hash

            checkpoint_seqs: set[int] = set()
            if self.checkpoint_sink and self._signing_key:
                if len(rows) > 0 and not self.checkpoint_sink.exists():
                    if require_checkpoints:
                        return self._scoped_failure(org_id, 1, "external checkpoint store missing or unreachable")
                elif self.checkpoint_sink.exists():
                    for cp in self.checkpoint_sink.fetch_all():
                        seq = int(cp["seq"])
                        if seq not in db_hashes:
                            return self._scoped_failure(
                                org_id, seq, "phantom external checkpoint missing from database"
                            )
                        if db_hashes.get(seq) != cp["entry_hash"]:
                            return self._scoped_failure(
                                org_id, seq, "external checkpoint mismatch (database history rewritten)"
                            )
                        if not hmac.compare_digest(cp["hmac_tag"], self._compute_hmac(cp["entry_hash"])):
                            return self._scoped_failure(org_id, seq, "external checkpoint HMAC invalid")
                        checkpoint_seqs.add(seq)

                    missing_seqs = sorted(set(db_hashes.keys()) - checkpoint_seqs)
                    if require_checkpoints and missing_seqs:
                        return self._scoped_failure(
                            org_id,
                            missing_seqs[0],
                            f"incomplete checkpoint coverage (missing {len(missing_seqs)} seqs)",
                        )

            pending = self.pending_checkpoint_count()
            if org_id is not None:
                return {
                    "valid": True,
                    "scope": org_id,
                    "org_events_checked": org_count,
                    "org_head_hash": org_last_hash,
                    "hmac_verified": bool(self._signing_key),
                    "external_checkpoints_verified": bool(self.checkpoint_sink and self._signing_key),
                }

            return {
                "valid": True,
                "scope": "all",
                "checked_events": len(rows),
                "head_hash": expected_prev,
                "hmac_verified": bool(self._signing_key),
                "external_checkpoints_verified": bool(self.checkpoint_sink and self._signing_key),
                "external_checkpoint_count": len(checkpoint_seqs),
                "pending_outbox_checkpoints": pending,
            }

    @staticmethod
    def _scoped_failure(org_id: str | None, seq: int, reason: str) -> dict[str, Any]:
        if org_id is not None:
            return {"valid": False, "scope": org_id, "reason": "ledger integrity verification failed"}
        return {"valid": False, "checked_events": seq, "broken_at_seq": seq, "reason": reason}
