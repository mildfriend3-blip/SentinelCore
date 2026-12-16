"""Tamper-evident SHA-256 hash-chained audit ledger for HalfLifeFS."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

GENESIS_HASH = "0" * 64


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


class AuditLedger:
    """Append-only SQLite audit log linked via SHA-256 hash chaining."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                record_id TEXT,
                actor TEXT NOT NULL,
                details_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            )
            """
        )
        self.conn.commit()

    def _last_hash(self) -> str:
        row = self.conn.execute(
            "SELECT entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return row[0] if row else GENESIS_HASH

    def append(
        self,
        event_type: str,
        record_id: str | None,
        actor: str,
        details: dict[str, Any] | None = None,
        timestamp: str | None = None,
    ) -> dict[str, Any]:
        """Append a new hash-chained event and return its full record."""
        ts = timestamp or datetime.now(timezone.utc).isoformat()
        details_obj = details or {}
        details_json = _canonical_json(details_obj)
        prev_hash = self._last_hash()

        body = {
            "timestamp": ts,
            "event_type": event_type,
            "record_id": record_id,
            "actor": actor,
            "details": details_obj,
            "prev_hash": prev_hash,
        }
        entry_hash = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()

        cur = self.conn.execute(
            """
            INSERT INTO audit_events (
                timestamp, event_type, record_id, actor, details_json, prev_hash, entry_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, event_type, record_id, actor, details_json, prev_hash, entry_hash),
        )
        self.conn.commit()
        return {
            "seq": cur.lastrowid,
            "timestamp": ts,
            "event_type": event_type,
            "record_id": record_id,
            "actor": actor,
            "details": details_obj,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }

    def list_events(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT seq, timestamp, event_type, record_id, actor, details_json, prev_hash, entry_hash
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
                "record_id": r[3],
                "actor": r[4],
                "details": json.loads(r[5]),
                "prev_hash": r[6],
                "entry_hash": r[7],
            }
            for r in rows
        ]

    def verify_chain(self) -> dict[str, Any]:
        """Verify every link in the SHA-256 hash chain from genesis."""
        rows = self.conn.execute(
            """
            SELECT seq, timestamp, event_type, record_id, actor, details_json, prev_hash, entry_hash
            FROM audit_events
            ORDER BY seq ASC
            """
        ).fetchall()
        expected_prev = GENESIS_HASH
        for row in rows:
            seq, ts, ev_type, rec_id, actor, details_json, prev_hash, entry_hash = row
            if prev_hash != expected_prev:
                return {
                    "valid": False,
                    "checked_events": seq,
                    "broken_at_seq": seq,
                    "reason": "prev_hash mismatch",
                }
            body = {
                "timestamp": ts,
                "event_type": ev_type,
                "record_id": rec_id,
                "actor": actor,
                "details": json.loads(details_json),
                "prev_hash": prev_hash,
            }
            computed = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
            if computed != entry_hash:
                return {
                    "valid": False,
                    "checked_events": seq,
                    "broken_at_seq": seq,
                    "reason": "entry_hash mismatch (record tampered)",
                }
            expected_prev = entry_hash
        return {
            "valid": True,
            "checked_events": len(rows),
            "head_hash": expected_prev,
        }
