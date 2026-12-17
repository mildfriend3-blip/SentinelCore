"""HalfLifeFS Core Engine: thread-safe cryptographic retention, expiry, erasure & verification."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import secrets
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidTag

from audit.checkpoints import CheckpointSink, FileCheckpointSink, RemoteAppendCheckpointSink
from audit.ledger import AuditLedger
from core.fs_utils import atomic_write_bytes
from encryption.crypto import (
    KEY_SIZE_BYTES,
    decrypt_bytes,
    encrypt_bytes,
    generate_key,
    secure_zero,
    sha256_hex,
)
from encryption.key_provider import KeyProvider, resolve_key_provider
from retention.policies import DEFAULT_POLICIES, RetentionPolicy


class RecordExpiredError(PermissionError):
    """Raised when attempting to read a record whose key was destroyed or expired."""


class LegalHoldActiveError(PermissionError):
    """Raised when attempting to expire a record protected by an active legal hold."""


def _default_checkpoint_sink(base_dir: Path, config_dir: Path | None = None) -> CheckpointSink:
    remote_url = os.environ.get("SENTINELCORE_CHECKPOINT_URL")
    if remote_url:
        return RemoteAppendCheckpointSink(
            url=remote_url,
            auth_token=os.environ.get("SENTINELCORE_CHECKPOINT_TOKEN"),
        )
    env_cp = os.environ.get("SENTINELCORE_CHECKPOINT_PATH")
    protected = (base_dir.resolve(),) + ((config_dir.resolve(),) if config_dir else ())
    if env_cp:
        return FileCheckpointSink(Path(env_cp).expanduser().resolve(), protected_dirs=protected)
    state_root = Path(os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local" / "state")))
    dir_digest = hashlib.sha256(str(base_dir.resolve()).encode("utf-8")).hexdigest()[:12]
    cp_path = (state_root / "sentinelcore-checkpoints" / f"{dir_digest}.checkpoints.jsonl").resolve()
    return FileCheckpointSink(cp_path, protected_dirs=protected)


class HalfLifeEngine:
    """Thread-safe manager for encrypted records, per-record DEKs, and verifiable erasure."""

    def __init__(
        self,
        base_dir: str | Path,
        master_key: bytes | None = None,
        checkpoint_path: str | Path | None = None,
        checkpoint_sink: CheckpointSink | None = None,
        strict_checkpoints: bool | None = None,
        key_provider: KeyProvider | None = None,
        previous_key_providers: dict[int, KeyProvider] | list[KeyProvider] | None = None,
        production_mode: bool | None = None,
    ) -> None:
        self.base_dir = Path(base_dir)
        self.vault_dir = self.base_dir / "vault"
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.base_dir / "halflife.db"
        self._lock = threading.RLock()
        self.production_mode = (
            production_mode if production_mode is not None else (os.environ.get("SENTINELCORE_PRODUCTION") == "1")
        )

        self.key_provider = key_provider or resolve_key_provider(
            self.base_dir, explicit_master_key=master_key, production_mode=self.production_mode
        )
        if self.production_mode and self.key_provider.info.co_located_with_db:
            raise PermissionError("Production mode forbids co-located database master keys")
        self._kek = getattr(self.key_provider, "_master_key", None) and self.key_provider.kek or b""
        if self.production_mode and self._kek:
            raise PermissionError("Production mode requires non-exportable external KMS/Vault KEK custody")
        if isinstance(previous_key_providers, dict):
            self._previous_key_providers: dict[int, KeyProvider] = {int(k): v for k, v in previous_key_providers.items()}
        elif isinstance(previous_key_providers, list):
            self._previous_key_providers = {idx + 1: v for idx, v in enumerate(previous_key_providers)}
        else:
            self._previous_key_providers = {}

        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode = WAL;")
        self.conn.execute("PRAGMA busy_timeout = 5000;")
        self.conn.execute("PRAGMA secure_delete = ON;")
        self._secure_delete_enabled = (
            self.conn.execute("PRAGMA secure_delete;").fetchone()[0] == 1
        )
        self._init_schema()

        config_dir = Path(os.environ.get("SENTINELCORE_CONFIG_DIR", str(Path.home() / ".config" / "sentinelcore")))
        if checkpoint_sink is not None:
            self.checkpoint_sink: CheckpointSink = checkpoint_sink
        elif checkpoint_path is not None:
            self.checkpoint_sink = FileCheckpointSink(
                Path(checkpoint_path).expanduser().resolve(),
                protected_dirs=(self.base_dir.resolve(), config_dir.resolve()),
            )
        else:
            self.checkpoint_sink = _default_checkpoint_sink(self.base_dir, config_dir=config_dir)

        strict_flag = (
            strict_checkpoints
            if strict_checkpoints is not None
            else os.environ.get("SENTINELCORE_STRICT_CHECKPOINTS") == "1"
        )
        self.checkpoint_path = getattr(self.checkpoint_sink, "path", None)
        self._checkpoints_co_located = not self.checkpoint_sink.is_independent
        if self.production_mode and self._checkpoints_co_located:
            raise PermissionError("Production mode requires independent remote/WORM audit checkpoints")
        self.audit = AuditLedger(
            self.conn,
            signing_key=self.key_provider.audit_signing_key,
            checkpoint_sink=self.checkpoint_sink,
            lock=self._lock,
            strict_checkpoints=strict_flag,
        )

    def _init_schema(self) -> None:
        with self._lock:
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
                    org_id TEXT NOT NULL DEFAULT 'default',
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
                    destroyed INTEGER NOT NULL DEFAULT 0,
                    kek_version INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS kek_rotations (
                    rotation_id TEXT PRIMARY KEY,
                    started_at REAL NOT NULL,
                    completed_at REAL,
                    target_version INTEGER NOT NULL,
                    total_records INTEGER NOT NULL,
                    rotated_records INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    error_message TEXT
                );
                """
            )
            cols = {r[1] for r in self.conn.execute("PRAGMA table_info(records)").fetchall()}
            if "org_id" not in cols:
                self.conn.execute("ALTER TABLE records ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default'")
            kcols = {r[1] for r in self.conn.execute("PRAGMA table_info(keystore)").fetchall()}
            if "kek_version" not in kcols:
                self.conn.execute("ALTER TABLE keystore ADD COLUMN kek_version INTEGER NOT NULL DEFAULT 1")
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
        with self._lock:
            self.conn.close()

    def key_management_status(self) -> dict[str, Any]:
        return {
            "production_mode": self.production_mode,
            "kek_resident_in_process": bool(self._kek),
            "provider_type": self.key_provider.info.provider_type,
            "location": self.key_provider.info.location,
            "co_located_with_db": self.key_provider.info.co_located_with_db,
            "checkpoint_sink_type": self.checkpoint_sink.sink_type,
            "checkpoints_independent": self.checkpoint_sink.is_independent,
            "checkpoints_co_located_with_db": self._checkpoints_co_located,
            "checkpoint_location": self.checkpoint_sink.location,
            "sqlite_secure_delete": self._secure_delete_enabled,
        }

    def list_policies(self) -> list[dict[str, Any]]:
        with self._lock:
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
        with self._lock:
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
        with self._lock:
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
        org_id: str = "default",
    ) -> dict[str, Any]:
        """Encrypt payload with a fresh per-record DEK and persist wrapped key & ciphertext."""
        with self._lock:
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
                wrap_nonce, wrapped_dek = self.key_provider.wrap_dek(dek_bytes, aad)
                dek_prefix = sha256_hex(dek_bytes)[:16]
            finally:
                secure_zero(dek_buf)

            blob_path = self.vault_dir / f"{record_id}.bin"
            atomic_write_bytes(
                blob_path,
                blob.ciphertext,
                crash_after_temp_hook=(os.environ.get("SENTINELCORE_CRASH_HOOK") == "after_blob_temp_write"),
            )
            ct_hash = sha256_hex(blob.ciphertext)

            self.conn.execute(
                """
                INSERT INTO records (
                    record_id, org_id, label, policy_id, status, legal_hold, created_at, expires_at,
                    destroyed_at, plaintext_size, ciphertext_size, ciphertext_sha256, blob_nonce, blob_path
                ) VALUES (?, ?, ?, ?, 'ACTIVE', 0, ?, ?, NULL, ?, ?, ?, ?, ?)
                """,
                (
                    record_id,
                    org_id,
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
            cur_ver_row = self.conn.execute(
                "SELECT COALESCE(MAX(target_version), 1) FROM kek_rotations WHERE status = 'COMPLETED'"
            ).fetchone()
            cur_kek_ver = max(1, int(cur_ver_row[0]) if cur_ver_row else 1)
            self.conn.execute(
                """
                INSERT INTO keystore (record_id, wrap_nonce, wrapped_dek, dek_sha256_prefix, destroyed, kek_version)
                VALUES (?, ?, ?, ?, 0, ?)
                """,
                (record_id, wrap_nonce, wrapped_dek, dek_prefix, cur_kek_ver),
            )
            self.conn.commit()

            self.audit.append(
                "RECORD_CREATED",
                record_id,
                actor,
                {
                    "org_id": org_id,
                    "label": label,
                    "policy_id": policy_id,
                    "ttl_seconds": ttl,
                    "plaintext_size": len(data),
                    "ciphertext_sha256": ct_hash,
                },
                org_id=org_id,
            )
            return self.get_record(record_id)

    def get_record(self, record_id: str) -> dict[str, Any]:
        with self._lock:
            row = self.conn.execute(
                """
                SELECT r.record_id, r.org_id, r.label, r.policy_id, r.status, r.legal_hold, r.created_at,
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
            "org_id": row[1],
            "label": row[2],
            "policy_id": row[3],
            "status": row[4],
            "legal_hold": bool(row[5]),
            "created_at": row[6],
            "expires_at": row[7],
            "ttl_remaining_seconds": max(0.0, round(row[7] - now, 2)),
            "destroyed_at": row[8],
            "plaintext_size": row[9],
            "ciphertext_size": row[10],
            "ciphertext_sha256": row[11],
            "blob_path": row[12],
            "key_destroyed": bool(row[13]),
            "dek_sha256_prefix": row[14],
        }

    def list_records(self, org_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if org_id is not None:
                rows = self.conn.execute(
                    "SELECT record_id FROM records WHERE org_id = ? ORDER BY created_at DESC",
                    (org_id,),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    "SELECT record_id FROM records ORDER BY created_at DESC"
                ).fetchall()
            return [self.get_record(r[0]) for r in rows]

    def read_record(self, record_id: str, actor: str = "system") -> bytes:
        """Unwrap DEK and decrypt payload if active and not expired."""
        with self._lock:
            rec = self.get_record(record_id)
            if rec["key_destroyed"] or rec["status"] == "ERASED":
                raise RecordExpiredError(f"Key for {record_id} has been cryptographically destroyed")
            if time.time() >= rec["expires_at"] and not rec["legal_hold"]:
                self.destroy_record_key(record_id, reason="ttl_expired_on_access", actor=actor)
                raise RecordExpiredError(f"Record {record_id} expired and key was destroyed")

            row = self.conn.execute(
                """
                SELECT r.policy_id, r.blob_nonce, r.blob_path, k.wrap_nonce, k.wrapped_dek, k.kek_version
                FROM records r
                JOIN keystore k ON r.record_id = k.record_id
                WHERE r.record_id = ?
                """,
                (record_id,),
            ).fetchone()
            policy_id, blob_nonce, blob_path, wrap_nonce, wrapped_dek, kek_version = row
            aad = self._aad(record_id, policy_id)

            dek_buf = bytearray(self._unwrap_with_version(wrap_nonce, wrapped_dek, aad, int(kek_version)))
            try:
                ciphertext = Path(blob_path).read_bytes()
                plaintext = decrypt_bytes(bytes(dek_buf), blob_nonce, ciphertext, aad=aad)
            finally:
                secure_zero(dek_buf)

            self.audit.append(
                "RECORD_ACCESSED",
                record_id,
                actor,
                {"size": len(plaintext)},
                org_id=rec["org_id"],
            )
            return plaintext

    def set_legal_hold(self, record_id: str, hold: bool, actor: str = "system") -> dict[str, Any]:
        with self._lock:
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
                org_id=rec["org_id"],
            )
            return self.get_record(record_id)

    def _unwrap_with_version(
        self,
        wrap_nonce: bytes,
        wrapped_dek: bytes,
        aad: bytes,
        kek_version: int,
    ) -> bytes:
        candidates: list[KeyProvider] = []
        if kek_version in self._previous_key_providers:
            candidates.append(self._previous_key_providers[kek_version])
        candidates.append(self.key_provider)
        for p in self._previous_key_providers.values():
            if p not in candidates:
                candidates.append(p)
        last_err: Exception | None = None
        for provider in candidates:
            try:
                return provider.unwrap_dek(wrap_nonce, wrapped_dek, aad)
            except Exception as exc:  # noqa: BLE001
                last_err = exc
        assert last_err is not None
        raise last_err

    def rotate_kek(
        self,
        new_key_provider: KeyProvider | None = None,
        actor: str = "system",
        resume: bool = True,
        on_checkpoint: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Resumable, idempotent KEK rotation across active records without re-encrypting payloads."""
        with self._lock:
            old_provider = self.key_provider
            target_provider = new_key_provider or old_provider
            in_place_vault = (
                new_key_provider is None
                and hasattr(old_provider, "rotate_key")
                and hasattr(old_provider, "rewrap_dek")
            )
            if new_key_provider is None and not in_place_vault:
                raise ValueError("Provide new_key_provider or use a KeyProvider supporting in-place rotate_key()")

            inc = (
                self.conn.execute(
                    """
                    SELECT rotation_id, target_version, rotated_records
                    FROM kek_rotations
                    WHERE status IN ('IN_PROGRESS', 'FAILED')
                    ORDER BY started_at DESC
                    LIMIT 1
                    """
                ).fetchone()
                if resume
                else None
            )

            # Idempotent concurrent-request short-circuit if target KEK is already active & no incomplete rotation exists
            if inc is None and new_key_provider is not None and not in_place_vault:
                same_kek = (
                    getattr(old_provider, "_master_key", None) is not None
                    and getattr(target_provider, "_master_key", None) is not None
                    and old_provider.kek == target_provider.kek
                    and old_provider.info.location == target_provider.info.location
                )
                if same_kek:
                    cur_ver_row = self.conn.execute(
                        "SELECT COALESCE(MAX(kek_version), 1) FROM keystore WHERE destroyed = 0"
                    ).fetchone()
                    cur_ver = int(cur_ver_row[0]) if cur_ver_row else 1
                    stranded = self.conn.execute(
                        """
                        SELECT COUNT(*) FROM records r
                        JOIN keystore k ON r.record_id = k.record_id
                        WHERE k.destroyed = 0 AND r.status = 'ACTIVE' AND k.kek_version < ?
                        """,
                        (cur_ver,),
                    ).fetchone()[0]
                    if stranded == 0:
                        return {
                            "rotation_id": None,
                            "resumed": False,
                            "already_at_target": True,
                            "rotated_records": 0,
                            "total_rotated_in_cycle": 0,
                            "old_provider_type": old_provider.info.provider_type,
                            "new_provider_type": target_provider.info.provider_type,
                            "max_kek_version": cur_ver,
                        }

            resuming = inc is not None
            if inc is not None:
                rotation_id, target_version = str(inc[0]), int(inc[1])
                self.conn.execute(
                    "UPDATE kek_rotations SET status = 'IN_PROGRESS', error_message = NULL WHERE rotation_id = ?",
                    (rotation_id,),
                )
                self.conn.commit()
            else:
                cur_max_row = self.conn.execute(
                    "SELECT COALESCE(MAX(kek_version), 1) FROM keystore WHERE destroyed = 0"
                ).fetchone()
                target_version = int(cur_max_row[0]) + 1
                rotation_id = f"rot_{secrets.token_hex(6)}"
                if in_place_vault:
                    old_provider.rotate_key()
                total_active = self.conn.execute(
                    """
                    SELECT COUNT(*) FROM records r
                    JOIN keystore k ON r.record_id = k.record_id
                    WHERE k.destroyed = 0 AND r.status = 'ACTIVE' AND k.kek_version < ?
                    """,
                    (target_version,),
                ).fetchone()[0]
                self.conn.execute(
                    """
                    INSERT INTO kek_rotations (rotation_id, started_at, target_version, total_records, rotated_records, status)
                    VALUES (?, ?, ?, ?, 0, 'IN_PROGRESS')
                    """,
                    (rotation_id, time.time(), target_version, int(total_active)),
                )
                self.conn.commit()

            if on_checkpoint is not None:
                on_checkpoint("after_start")

            rows = self.conn.execute(
                """
                SELECT r.record_id, r.policy_id, r.org_id, k.wrap_nonce, k.wrapped_dek, k.kek_version
                FROM records r
                JOIN keystore k ON r.record_id = k.record_id
                WHERE k.destroyed = 0 AND r.status = 'ACTIVE' AND k.kek_version < ?
                ORDER BY r.created_at ASC
                """,
                (target_version,),
            ).fetchall()

            rotated_now = 0
            try:
                for idx, (rec_id, policy_id, _org_id, w_nonce, w_dek, k_ver) in enumerate(rows, start=1):
                    aad = self._aad(rec_id, policy_id)
                    if in_place_vault:
                        new_nonce, new_wrapped = old_provider.rewrap_dek(w_nonce, w_dek, aad)
                    else:
                        dek_buf = bytearray(self._unwrap_with_version(w_nonce, w_dek, aad, int(k_ver)))
                        try:
                            new_nonce, new_wrapped = target_provider.wrap_dek(bytes(dek_buf), aad)
                        finally:
                            secure_zero(dek_buf)
                    self.conn.execute(
                        """
                        UPDATE keystore
                        SET wrap_nonce = ?, wrapped_dek = ?, kek_version = ?
                        WHERE record_id = ? AND destroyed = 0
                        """,
                        (new_nonce, new_wrapped, target_version, rec_id),
                    )
                    rotated_now += 1
                    total_at_target = self.conn.execute(
                        """
                        SELECT COUNT(*) FROM records r
                        JOIN keystore k ON r.record_id = k.record_id
                        WHERE k.destroyed = 0 AND r.status = 'ACTIVE' AND k.kek_version >= ?
                        """,
                        (target_version,),
                    ).fetchone()[0]
                    self.conn.execute(
                        "UPDATE kek_rotations SET rotated_records = ? WHERE rotation_id = ?",
                        (int(total_at_target), rotation_id),
                    )
                    self.conn.commit()
                    if on_checkpoint is not None:
                        on_checkpoint(f"after_record_{idx}")
            except Exception as exc:
                try:
                    self.conn.rollback()
                except Exception:  # noqa: BLE001
                    pass
                try:
                    self.conn.execute(
                        "UPDATE kek_rotations SET status = 'FAILED', error_message = ? WHERE rotation_id = ?",
                        (str(exc), rotation_id),
                    )
                    self.conn.commit()
                    self.audit.append(
                        "KEK_ROTATION_FAILED",
                        "keystore",
                        actor,
                        {
                            "rotation_id": rotation_id,
                            "target_version": target_version,
                            "rotated_this_attempt": rotated_now,
                            "remaining_records": len(rows) - rotated_now,
                            "error": str(exc),
                        },
                        org_id="default",
                    )
                except Exception:  # noqa: BLE001
                    pass
                raise

            if on_checkpoint is not None:
                on_checkpoint("before_complete")

            total_at_target = self.conn.execute(
                """
                SELECT COUNT(*) FROM records r
                JOIN keystore k ON r.record_id = k.record_id
                WHERE k.destroyed = 0 AND r.status = 'ACTIVE' AND k.kek_version >= ?
                """,
                (target_version,),
            ).fetchone()[0]

            try:
                self.audit.append(
                    "KEK_ROTATED",
                    "keystore",
                    actor,
                    {
                        "rotation_id": rotation_id,
                        "resumed": resuming,
                        "old_provider_type": old_provider.info.provider_type,
                        "new_provider_type": target_provider.info.provider_type,
                        "rotated_records": rotated_now,
                        "total_rotated_in_cycle": int(total_at_target),
                        "max_kek_version": target_version,
                    },
                    org_id="default",
                )
                self.conn.execute(
                    "UPDATE kek_rotations SET status = 'COMPLETED', rotated_records = ?, completed_at = ? WHERE rotation_id = ?",
                    (int(total_at_target), time.time(), rotation_id),
                )
                self.conn.commit()
            except Exception as exc:
                try:
                    self.conn.execute(
                        "UPDATE kek_rotations SET status = 'FAILED', error_message = ? WHERE rotation_id = ?",
                        (str(exc), rotation_id),
                    )
                    self.conn.commit()
                except Exception:  # noqa: BLE001
                    pass
                raise

            self.key_provider = target_provider
            self._kek = getattr(target_provider, "_master_key", None) and target_provider.kek or b""

            return {
                "rotation_id": rotation_id,
                "resumed": resuming,
                "already_at_target": False,
                "rotated_records": rotated_now,
                "total_rotated_in_cycle": int(total_at_target),
                "old_provider_type": old_provider.info.provider_type,
                "new_provider_type": target_provider.info.provider_type,
                "max_kek_version": target_version,
            }

    def destroy_record_key(
        self,
        record_id: str,
        reason: str = "manual_erasure",
        actor: str = "system",
        delete_ciphertext: bool = False,
    ) -> dict[str, Any]:
        """Cryptographically erase a record by overwriting & purging its wrapped DEK."""
        with self._lock:
            rec = self.get_record(record_id)
            if rec["legal_hold"]:
                raise LegalHoldActiveError(f"Record {record_id} has an active legal hold")
            if rec["key_destroyed"]:
                return self.verify_deletion(record_id, actor=actor)

            now = time.time()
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
                org_id=rec["org_id"],
            )
            return self.verify_deletion(record_id, actor=actor)

    def expire_due_records(
        self,
        actor: str = "retention-daemon",
        org_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Sweep due records (optionally scoped by org_id) without legal hold and destroy keys."""
        with self._lock:
            now = time.time()
            if org_id is not None:
                rows = self.conn.execute(
                    """
                    SELECT record_id FROM records
                    WHERE status = 'ACTIVE' AND legal_hold = 0 AND expires_at <= ? AND org_id = ?
                    """,
                    (now, org_id),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    """
                    SELECT record_id FROM records
                    WHERE status = 'ACTIVE' AND legal_hold = 0 AND expires_at <= ?
                    """,
                    (now,),
                ).fetchall()

            erased = [
                self.destroy_record_key(rec_id, reason="scheduled_ttl_expiry", actor=actor)
                for (rec_id,) in rows
            ]
            if erased:
                self.audit.append(
                    "EXPIRED_SWEEP",
                    None,
                    actor,
                    {"erased_count": len(erased), "record_ids": [e["record_id"] for e in erased]},
                    org_id=org_id or "all",
                )
            return erased

    def verify_deletion(self, record_id: str, actor: str = "verifier") -> dict[str, Any]:
        """Verify local keystore erasure, KEK unwrap failure, and SQLite secure_delete."""
        with self._lock:
            rec = self.get_record(record_id)
            krow = self.conn.execute(
                "SELECT wrap_nonce, wrapped_dek, destroyed FROM keystore WHERE record_id = ?",
                (record_id,),
            ).fetchone()
            rrow = self.conn.execute(
                "SELECT policy_id, blob_path FROM records WHERE record_id = ?",
                (record_id,),
            ).fetchone()
            policy_id, blob_path = rrow
            aad = self._aad(record_id, policy_id)
            wrap_nonce, wrapped_dek, destroyed_flag = krow

            keystore_scrubbed = (
                bool(destroyed_flag)
                and wrap_nonce == b"\x00" * 12
                and wrapped_dek == b"\x00" * (KEY_SIZE_BYTES + 16)
            )

            kek_unwrap_rejected = False
            try:
                _ = self.key_provider.unwrap_dek(wrap_nonce, wrapped_dek, aad)
            except (InvalidTag, ValueError, PermissionError, RuntimeError):
                kek_unwrap_rejected = True

            blob_exists = Path(blob_path).exists()
            verified = keystore_scrubbed and kek_unwrap_rejected and self._secure_delete_enabled
            result = {
                "record_id": record_id,
                "verified": verified,
                "keystore_scrubbed": keystore_scrubbed,
                "kek_unwrap_rejected": kek_unwrap_rejected,
                "sqlite_secure_delete": self._secure_delete_enabled,
                "key_provider": self.key_provider.info.provider_type,
                "ciphertext_present": blob_exists,
                "ciphertext_sha256": rec["ciphertext_sha256"],
                "scope_note": (
                    "Proves local keystore DEK scrubbing, KEK unwrapping failure, and SQLite secure_delete. "
                    "Does not invalidate pre-erasure host/VM snapshots without external KMS."
                ),
            }
            self.audit.append("DELETION_VERIFIED", record_id, actor, result, org_id=rec["org_id"])
            return result

    def audit_crash_recovery(self, actor: str = "recovery-check") -> dict[str, Any]:
        """Reconcile vault blobs vs DB records after an unexpected process crash."""
        with self._lock:
            rows = self.conn.execute("SELECT record_id, status, blob_path FROM records").fetchall()
            expected_blobs = {Path(r[2]).name: (r[0], r[1]) for r in rows}
            actual_blobs = {p.name for p in self.vault_dir.glob("*.bin")}
            temp_files = sorted(p.name for p in self.vault_dir.glob(".*.tmp.*"))

            orphaned_blobs = sorted(actual_blobs - set(expected_blobs.keys()))
            missing_active_blobs = [
                rec_id
                for fname, (rec_id, status) in expected_blobs.items()
                if status == "ACTIVE" and fname not in actual_blobs
            ]

            report = {
                "healthy": (len(orphaned_blobs) == 0 and len(missing_active_blobs) == 0 and len(temp_files) == 0),
                "orphaned_blobs": orphaned_blobs,
                "uncommitted_temp_files": temp_files,
                "missing_active_blobs": missing_active_blobs,
                "total_blobs_on_disk": len(actual_blobs),
            }
            self.audit.append("CRASH_RECOVERY_AUDIT", None, actor, report, org_id="default")
            return report

    def generate_audit_report(self, org_id: str | None = None) -> dict[str, Any]:
        """Return a structured deletion & integrity audit report."""
        with self._lock:
            records = self.list_records(org_id=org_id)
            chain_status = self.audit.verify_chain(org_id=org_id)
            active = [r for r in records if r["status"] == "ACTIVE"]
            erased = [r for r in records if r["status"] == "ERASED"]
            held = [r for r in records if r["legal_hold"]]
            total_plain = sum(r["plaintext_size"] for r in records)
            total_cipher = sum(r["ciphertext_size"] for r in records)
            return {
                "summary": {
                    "org_id": org_id or "all",
                    "total_records": len(records),
                    "active_records": len(active),
                    "erased_records": len(erased),
                    "legal_hold_records": len(held),
                    "total_plaintext_bytes": total_plain,
                    "total_ciphertext_bytes": total_cipher,
                    "encryption_overhead_bytes": total_cipher - total_plain,
                    "key_management": self.key_management_status(),
                    "audit_chain": chain_status,
                },
                "records": records,
                "recent_events": self.audit.list_events(limit=50, org_id=org_id),
            }

    def export_audit_report(self, fmt: str = "json", org_id: str | None = None) -> tuple[str, str]:
        """Export audit report as (content, content_type) in json, csv, or markdown."""
        report = self.generate_audit_report(org_id=org_id)
        fmt_lower = fmt.lower()
        if fmt_lower == "json":
            return json.dumps(report, indent=2), "application/json; charset=utf-8"
        if fmt_lower == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(
                ["record_id", "org_id", "label", "policy_id", "status", "legal_hold", "key_destroyed", "ciphertext_sha256"]
            )
            for r in report["records"]:
                writer.writerow([
                    r["record_id"], r["org_id"], r["label"], r["policy_id"],
                    r["status"], r["legal_hold"], r["key_destroyed"], r["ciphertext_sha256"],
                ])
            return buf.getvalue(), "text/csv; charset=utf-8"
        if fmt_lower in ("md", "markdown"):
            s = report["summary"]
            lines = [
                "# SentinelCore HalfLifeFS Audit Report",
                "",
                f"- **Organization:** `{s['org_id']}`",
                f"- **Total Records:** {s['total_records']} (Active: {s['active_records']}, Erased: {s['erased_records']}, Legal Hold: {s['legal_hold_records']})",
                f"- **Audit Chain Valid:** `{s['audit_chain']['valid']}` (HMAC verified: `{s['audit_chain'].get('hmac_verified')}`)",
                f"- **Key Provider:** `{s['key_management']['provider_type']}` (co-located with DB: `{s['key_management']['co_located_with_db']}`)",
                "",
                "## Records",
                "| Record ID | Org | Label | Policy | Status | Key Destroyed | Ciphertext SHA-256 |",
                "|---|---|---|---|---|---|---|",
            ]
            for r in report["records"]:
                lines.append(
                    f"| `{r['record_id']}` | `{r['org_id']}` | {r['label']} | `{r['policy_id']}` | {r['status']} | {r['key_destroyed']} | `{r['ciphertext_sha256'][:16]}...` |"
                )
            return "\n".join(lines) + "\n", "text/markdown; charset=utf-8"
        raise ValueError(f"Unsupported report format: {fmt}")
