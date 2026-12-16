"""HalfLifeFS Core Engine: cryptographic retention, expiry, erasure & verification."""

from __future__ import annotations

import json
import os
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag

from audit.ledger import AuditLedger
from encryption.crypto import (
    KEY_SIZE_BYTES,
    decrypt_bytes,
    encrypt_bytes,
    generate_key,
    secure_zero,
    sha256_hex,
)
from retention.policies import DEFAULT_POLICIES, RetentionPolicy


class RecordExpiredError(PermissionError):
    """Raised when attempting to read a record whose key was destroyed or expired."""


class LegalHoldActiveError(PermissionError):
    """Raised when attempting to expire a record protected by an active legal hold."""


class HalfLifeEngine:
    """Manages encrypted records with per-record DEKs and verifiable key destruction."""

    def __init__(self, base_dir: str | Path, master_key: bytes | None = None) -> None:
        self.base_dir = Path(base_dir)
        self.vault_dir = self.base_dir / "vault"
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.base_dir / "halflife.db"
        self.key_path = self.base_dir / ".master.key"

        if master_key is not None:
            self._kek = master_key
        elif self.key_path.exists():
            self._kek = self.key_path.read_bytes()
        else:
            self._kek = generate_key()
            self.key_path.write_bytes(self._kek)
            try:
                os.chmod(self.key_path, 0o600)
            except OSError:
                pass

        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._init_schema()
        self.audit = AuditLedger(self.conn)

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS policies (
                policy_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                ttl_seconds INTEGER NOT NULL,
                description TEXT NOT NULL,
                allow_legal_hold INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS records (
                record_id TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                policy_id TEXT NOT NULL,
                status TEXT NOT NULL,
                legal_hold INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                destroyed_at REAL,
                plaintext_size INTEGER NOT NULL,
                ciphertext_size INTEGER NOT NULL,
                ciphertext_sha256 TEXT NOT NULL,
                blob_nonce BLOB NOT NULL,
                blob_path TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS keystore (
                record_id TEXT PRIMARY KEY,
                wrap_nonce BLOB,
                wrapped_dek BLOB,
                dek_sha256_prefix TEXT NOT NULL,
                destroyed INTEGER NOT NULL DEFAULT 0
            );
            """
        )
        for p in DEFAULT_POLICIES.values():
            self.conn.execute(
                """
                INSERT OR IGNORE INTO policies (policy_id, name, ttl_seconds, description, allow_legal_hold)
                VALUES (?, ?, ?, ?, ?)
                """,
                (p.policy_id, p.name, p.ttl_seconds, p.description, int(p.allow_legal_hold)),
            )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def list_policies(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT policy_id, name, ttl_seconds, description, allow_legal_hold FROM policies ORDER BY ttl_seconds ASC"
        ).fetchall()
        return [
            {
                "policy_id": r[0],
                "name": r[1],
                "ttl_seconds": r[2],
                "description": r[3],
                "allow_legal_hold": bool(r[4]),
            }
            for r in rows
        ]

    def get_policy(self, policy_id: str) -> RetentionPolicy:
        row = self.conn.execute(
            "SELECT policy_id, name, ttl_seconds, description, allow_legal_hold FROM policies WHERE policy_id = ?",
            (policy_id,),
        ).fetchone()
        if not row:
            raise KeyError(f"Unknown retention policy: {policy_id}")
        return RetentionPolicy(
            policy_id=row[0],
            name=row[1],
            ttl_seconds=row[2],
            description=row[3],
            allow_legal_hold=bool(row[4]),
        )

    def create_policy(self, policy: RetentionPolicy) -> dict[str, Any]:
        self.conn.execute(
            """
            INSERT OR REPLACE INTO policies (policy_id, name, ttl_seconds, description, allow_legal_hold)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                policy.policy_id,
                policy.name,
                policy.ttl_seconds,
                policy.description,
                int(policy.allow_legal_hold),
            ),
        )
        self.conn.commit()
        return policy.to_dict()

    def _aad(self, record_id: str, policy_id: str) -> bytes:
        return f"sentinelcore:halflife:v1:{record_id}:{policy_id}".encode("utf-8")

    def create_record(
        self,
        label: str,
        data: bytes,
        policy_id: str = "dpdp-consent-30d",
        ttl_override: int | None = None,
        actor: str = "system",
    ) -> dict[str, Any]:
        """Encrypt payload with a fresh per-record DEK and persist wrapped key & ciphertext."""
        policy = self.get_policy(policy_id)
        ttl = ttl_override if ttl_override is not None else policy.ttl_seconds
        now = time.time()
        expires_at = now + ttl
        record_id = f"rec_{uuid.uuid4().hex[:12]}"
        aad = self._aad(record_id, policy_id)

        dek_buf = bytearray(generate_key())
        try:
            dek_bytes = bytes(dek_buf)
            blob = encrypt_bytes(dek_bytes, data, aad=aad)
            wrapped = encrypt_bytes(self._kek, dek_bytes, aad=aad)
            dek_prefix = sha256_hex(dek_bytes)[:16]
        finally:
            secure_zero(dek_buf)

        blob_path = self.vault_dir / f"{record_id}.bin"
        blob_path.write_bytes(blob.ciphertext)
        ct_hash = sha256_hex(blob.ciphertext)

        self.conn.execute(
            """
            INSERT INTO records (
                record_id, label, policy_id, status, legal_hold, created_at, expires_at,
                destroyed_at, plaintext_size, ciphertext_size, ciphertext_sha256, blob_nonce, blob_path
            ) VALUES (?, ?, ?, 'ACTIVE', 0, ?, ?, NULL, ?, ?, ?, ?, ?)
            """,
            (
                record_id,
                label,
                policy_id,
                now,
                expires_at,
                len(data),
                len(blob.ciphertext),
                ct_hash,
                blob.nonce,
                str(blob_path),
            ),
        )
        self.conn.execute(
            """
            INSERT INTO keystore (record_id, wrap_nonce, wrapped_dek, dek_sha256_prefix, destroyed)
            VALUES (?, ?, ?, ?, 0)
            """,
            (record_id, wrapped.nonce, wrapped.ciphertext, dek_prefix),
        )
        self.conn.commit()

        self.audit.append(
            "RECORD_CREATED",
            record_id,
            actor,
            {
                "label": label,
                "policy_id": policy_id,
                "ttl_seconds": ttl,
                "plaintext_size": len(data),
                "ciphertext_sha256": ct_hash,
            },
        )
        return self.get_record(record_id)

    def get_record(self, record_id: str) -> dict[str, Any]:
        row = self.conn.execute(
            """
            SELECT r.record_id, r.label, r.policy_id, r.status, r.legal_hold, r.created_at,
                   r.expires_at, r.destroyed_at, r.plaintext_size, r.ciphertext_size,
                   r.ciphertext_sha256, r.blob_path, k.destroyed, k.dek_sha256_prefix
            FROM records r
            JOIN keystore k ON r.record_id = k.record_id
            WHERE r.record_id = ?
            """,
            (record_id,),
        ).fetchone()
        if not row:
            raise KeyError(f"Record not found: {record_id}")
        now = time.time()
        return {
            "record_id": row[0],
            "label": row[1],
            "policy_id": row[2],
            "status": row[3],
            "legal_hold": bool(row[4]),
            "created_at": row[5],
            "expires_at": row[6],
            "ttl_remaining_seconds": max(0.0, round(row[6] - now, 2)),
            "destroyed_at": row[7],
            "plaintext_size": row[8],
            "ciphertext_size": row[9],
            "ciphertext_sha256": row[10],
            "blob_path": row[11],
            "key_destroyed": bool(row[12]),
            "dek_sha256_prefix": row[13],
        }

    def list_records(self) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT record_id FROM records ORDER BY created_at DESC"
        ).fetchall()
        return [self.get_record(r[0]) for r in rows]

    def read_record(self, record_id: str, actor: str = "system") -> bytes:
        """Unwrap DEK and decrypt payload if active and not expired."""
        rec = self.get_record(record_id)
        if rec["key_destroyed"] or rec["status"] == "ERASED":
            raise RecordExpiredError(f"Key for {record_id} has been cryptographically destroyed")
        if time.time() >= rec["expires_at"] and not rec["legal_hold"]:
            self.destroy_record_key(record_id, reason="ttl_expired_on_access", actor=actor)
            raise RecordExpiredError(f"Record {record_id} expired and key was destroyed")

        row = self.conn.execute(
            """
            SELECT r.policy_id, r.blob_nonce, r.blob_path, k.wrap_nonce, k.wrapped_dek
            FROM records r
            JOIN keystore k ON r.record_id = k.record_id
            WHERE r.record_id = ?
            """,
            (record_id,),
        ).fetchone()
        policy_id, blob_nonce, blob_path, wrap_nonce, wrapped_dek = row
        aad = self._aad(record_id, policy_id)

        dek_buf = bytearray(decrypt_bytes(self._kek, wrap_nonce, wrapped_dek, aad=aad))
        try:
            ciphertext = Path(blob_path).read_bytes()
            plaintext = decrypt_bytes(bytes(dek_buf), blob_nonce, ciphertext, aad=aad)
        finally:
            secure_zero(dek_buf)

        self.audit.append("RECORD_ACCESSED", record_id, actor, {"size": len(plaintext)})
        return plaintext

    def set_legal_hold(self, record_id: str, hold: bool, actor: str = "system") -> dict[str, Any]:
        rec = self.get_record(record_id)
        policy = self.get_policy(rec["policy_id"])
        if hold and not policy.allow_legal_hold:
            raise PermissionError(f"Policy {policy.policy_id} prohibits legal holds")
        if rec["key_destroyed"]:
            raise RecordExpiredError(f"Cannot set legal hold on erased record {record_id}")
        self.conn.execute(
            "UPDATE records SET legal_hold = ? WHERE record_id = ?",
            (int(hold), record_id),
        )
        self.conn.commit()
        self.audit.append(
            "LEGAL_HOLD_SET" if hold else "LEGAL_HOLD_RELEASED",
            record_id,
            actor,
            {"legal_hold": hold},
        )
        return self.get_record(record_id)

    def destroy_record_key(
        self,
        record_id: str,
        reason: str = "manual_erasure",
        actor: str = "system",
        delete_ciphertext: bool = False,
    ) -> dict[str, Any]:
        """Cryptographically erase a record by overwriting & purging its wrapped DEK."""
        rec = self.get_record(record_id)
        if rec["legal_hold"]:
            raise LegalHoldActiveError(f"Record {record_id} has an active legal hold")
        if rec["key_destroyed"]:
            return self.verify_deletion(record_id, actor=actor)

        now = time.time()
        # Overwrite keystore row with zeroed/null key material before marking destroyed.
        self.conn.execute(
            """
            UPDATE keystore
            SET wrap_nonce = ?, wrapped_dek = ?, destroyed = 1
            WHERE record_id = ?
            """,
            (b"\x00" * 12, b"\x00" * (KEY_SIZE_BYTES + 16), record_id),
        )
        self.conn.execute(
            "UPDATE records SET status = 'ERASED', destroyed_at = ? WHERE record_id = ?",
            (now, record_id),
        )
        if delete_ciphertext:
            p = Path(rec["blob_path"])
            if p.exists():
                p.unlink()
        self.conn.commit()

        self.audit.append(
            "KEY_DESTROYED",
            record_id,
            actor,
            {"reason": reason, "ciphertext_retained_for_verification": not delete_ciphertext},
        )
        return self.verify_deletion(record_id, actor=actor)

    def expire_due_records(self, actor: str = "retention-daemon") -> list[dict[str, Any]]:
        """Sweep all records past expires_at without legal hold and destroy their keys."""
        now = time.time()
        rows = self.conn.execute(
            """
            SELECT record_id FROM records
            WHERE status = 'ACTIVE' AND legal_hold = 0 AND expires_at <= ?
            """,
            (now,),
        ).fetchall()
        erased = []
        for (record_id,) in rows:
            erased.append(
                self.destroy_record_key(record_id, reason="scheduled_ttl_expiry", actor=actor)
            )
        if erased:
            self.audit.append(
                "EXPIRED_SWEEP",
                None,
                actor,
                {"erased_count": len(erased), "record_ids": [e["record_id"] for e in erased]},
            )
        return erased

    def verify_deletion(self, record_id: str, actor: str = "verifier") -> dict[str, Any]:
        """Prove cryptographic erasure by verifying key absence and failed decryption."""
        rec = self.get_record(record_id)
        krow = self.conn.execute(
            "SELECT wrap_nonce, wrapped_dek, destroyed FROM keystore WHERE record_id = ?",
            (record_id,),
        ).fetchone()
        rrow = self.conn.execute(
            "SELECT policy_id, blob_nonce, blob_path FROM records WHERE record_id = ?",
            (record_id,),
        ).fetchone()
        policy_id, blob_nonce, blob_path = rrow
        aad = self._aad(record_id, policy_id)
        wrap_nonce, wrapped_dek, destroyed_flag = krow

        unwrap_failed = False
        try:
            _ = decrypt_bytes(self._kek, wrap_nonce, wrapped_dek, aad=aad)
        except (InvalidTag, ValueError):
            unwrap_failed = True

        # Also prove a random/zero key cannot decrypt the retained ciphertext blob.
        ciphertext_unreadable = True
        blob_exists = Path(blob_path).exists()
        if blob_exists:
            ct = Path(blob_path).read_bytes()
            try:
                decrypt_bytes(b"\x00" * KEY_SIZE_BYTES, blob_nonce, ct, aad=aad)
                ciphertext_unreadable = False
            except InvalidTag:
                ciphertext_unreadable = True

        verified = bool(destroyed_flag) and unwrap_failed and ciphertext_unreadable
        result = {
            "record_id": record_id,
            "verified": verified,
            "key_destroyed_flag": bool(destroyed_flag),
            "unwrap_failed": unwrap_failed,
            "ciphertext_present": blob_exists,
            "ciphertext_unrecoverable": ciphertext_unreadable,
            "ciphertext_sha256": rec["ciphertext_sha256"],
        }
        self.audit.append("DELETION_VERIFIED", record_id, actor, result)
        return result

    def audit_crash_recovery(self, actor: str = "recovery-check") -> dict[str, Any]:
        """Reconcile vault blobs vs DB records after an unexpected process crash."""
        rows = self.conn.execute(
            "SELECT record_id, status, blob_path FROM records"
        ).fetchall()
        expected_blobs = {Path(r[2]).name: (r[0], r[1]) for r in rows}
        actual_blobs = {p.name for p in self.vault_dir.glob("*.bin")}

        orphaned_blobs = sorted(actual_blobs - set(expected_blobs.keys()))
        missing_active_blobs = [
            rec_id
            for fname, (rec_id, status) in expected_blobs.items()
            if status == "ACTIVE" and fname not in actual_blobs
        ]

        report = {
            "healthy": (len(orphaned_blobs) == 0 and len(missing_active_blobs) == 0),
            "orphaned_blobs": orphaned_blobs,
            "missing_active_blobs": missing_active_blobs,
            "total_blobs_on_disk": len(actual_blobs),
        }
        self.audit.append("CRASH_RECOVERY_AUDIT", None, actor, report)
        return report

    def generate_audit_report(self) -> dict[str, Any]:
        """Return a structured deletion & integrity audit report."""
        records = self.list_records()
        chain_status = self.audit.verify_chain()
        active = [r for r in records if r["status"] == "ACTIVE"]
        erased = [r for r in records if r["status"] == "ERASED"]
        held = [r for r in records if r["legal_hold"]]
        total_plain = sum(r["plaintext_size"] for r in records)
        total_cipher = sum(r["ciphertext_size"] for r in records)
        overhead_bytes = total_cipher - total_plain
        return {
            "summary": {
                "total_records": len(records),
                "active_records": len(active),
                "erased_records": len(erased),
                "legal_hold_records": len(held),
                "total_plaintext_bytes": total_plain,
                "total_ciphertext_bytes": total_cipher,
                "encryption_overhead_bytes": overhead_bytes,
                "audit_chain": chain_status,
            },
            "records": records,
            "recent_events": self.audit.list_events(limit=25),
        }
