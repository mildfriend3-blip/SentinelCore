"""Tamper-evident SHA-256 hash-chained & HMAC-checkpointed audit ledger."""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


class AuditLedger:
    """Append-only SQLite audit log linked via SHA-256 chains and HMAC checkpoints."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        signing_key: bytes | None = None,
        checkpoint_path: Path | None = None,
    ) -> None:
        self.conn = conn
        self._signing_key = signing_key
        self._checkpoint_path = checkpoint_path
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
                entry_hash TEXT NOT NULL,
                hmac_tag TEXT NOT NULL DEFAULT ''
            )
            """
        )
        # Migrate legacy databases lacking hmac_tag column
        cols = {r[1] for r in self.conn.execute("PRAGMA table_info(audit_events)").fetchall()}
        if "hmac_tag" not in cols:
            self.conn.execute("ALTER TABLE audit_events ADD COLUMN hmac_tag TEXT NOT NULL DEFAULT ''")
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

    def append(
        self,
        event_type: str,
        record_id: str | None,
        actor: str,
        details: dict[str, Any] | None = None,
        timestamp: str | None = None,
    ) -> dict[str, Any]:
        """Append a new hash-chained + HMAC-signed event and return its full record."""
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
        hmac_tag = self._compute_hmac(entry_hash)

        cur = self.conn.execute(
            """
            INSERT INTO audit_events (
                timestamp, event_type, record_id, actor, details_json, prev_hash, entry_hash, hmac_tag
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, event_type, record_id, actor, details_json, prev_hash, entry_hash, hmac_tag),
        )
        self.conn.commit()
        seq = cur.lastrowid

        if self._checkpoint_path and self._signing_key:
            self._write_checkpoint(seq=seq, entry_hash=entry_hash, hmac_tag=hmac_tag, timestamp=ts)

        return {
            "seq": seq,
            "timestamp": ts,
            "event_type": event_type,
            "record_id": record_id,
            "actor": actor,
            "details": details_obj,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "hmac_tag": hmac_tag,
        }

    def _write_checkpoint(self, seq: int, entry_hash: str, hmac_tag: str, timestamp: str) -> None:
        assert self._checkpoint_path is not None
        cp = {"seq": seq, "entry_hash": entry_hash, "hmac_tag": hmac_tag, "timestamp": timestamp}
        with self._checkpoint_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(cp) + "\n")

    def list_events(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            """
            SELECT seq, timestamp, event_type, record_id, actor, details_json, prev_hash, entry_hash, hmac_tag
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
                "hmac_tag": r[8],
            }
            for r in rows
        ]

    def verify_chain(self) -> dict[str, Any]:
        """Verify every link in the SHA-256 hash chain, HMAC tags, and external checkpoints."""
        rows = self.conn.execute(
            """
            SELECT seq, timestamp, event_type, record_id, actor, details_json, prev_hash, entry_hash, hmac_tag
            FROM audit_events
            ORDER BY seq ASC
            """
        ).fetchall()
        expected_prev = GENESIS_HASH
        db_hashes: dict[int, str] = {}
        for row in rows:
            seq, ts, ev_type, rec_id, actor, details_json, prev_hash, entry_hash, hmac_tag = row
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
            if self._signing_key:
                expected_hmac = self._compute_hmac(entry_hash)
                if not hmac.compare_digest(hmac_tag, expected_hmac):
                    return {
                        "valid": False,
                        "checked_events": seq,
                        "broken_at_seq": seq,
                        "reason": "hmac_tag mismatch (forged without audit key)",
                    }
            db_hashes[seq] = entry_hash
            expected_prev = entry_hash

        checkpoint_verified = True
        checkpoint_count = 0
        if self._checkpoint_path and self._checkpoint_path.exists():
            for line in self._checkpoint_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                cp = json.loads(line)
                checkpoint_count += 1
                seq = cp["seq"]
                if db_hashes.get(seq) != cp["entry_hash"]:
                    return {
                        "valid": False,
                        "checked_events": len(rows),
                        "broken_at_seq": seq,
                        "reason": "external checkpoint mismatch (database history rewritten)",
                    }
                if self._signing_key and not hmac.compare_digest(
                    cp["hmac_tag"], self._compute_hmac(cp["entry_hash"])
                ):
                    return {
                        "valid": False,
                        "checked_events": len(rows),
                        "broken_at_seq": seq,
                        "reason": "external checkpoint HMAC invalid",
                    }

        return {
            "valid": True,
            "checked_events": len(rows),
            "head_hash": expected_prev,
            "hmac_verified": bool(self._signing_key),
            "external_checkpoints_verified": checkpoint_verified,
            "external_checkpoint_count": checkpoint_count,
        }
