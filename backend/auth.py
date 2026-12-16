"""Token authentication, RBAC, and organization scoping for SentinelCore."""

from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Any

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "reader": {"policies:list", "records:list", "records:read", "benchmarks:view"},
    "operator": {
        "policies:list",
        "records:list",
        "records:read",
        "records:create",
        "records:hold",
        "records:expire",
        "benchmarks:view",
    },
    "auditor": {
        "policies:list",
        "records:list",
        "records:read",
        "records:verify",
        "audit:read",
        "report:export",
        "benchmarks:view",
    },
    "admin": {
        "policies:list",
        "records:list",
        "records:read",
        "records:create",
        "records:hold",
        "records:expire",
        "records:destroy",
        "records:verify",
        "audit:read",
        "report:export",
        "benchmarks:view",
        "benchmarks:run",
        "users:manage",
        "recovery:audit",
    },
}


@dataclass(frozen=True)
class Principal:
    username: str
    org_id: str
    role: str

    @property
    def actor_id(self) -> str:
        return f"{self.username}@{self.org_id}"

    def has_permission(self, perm: str) -> bool:
        return perm in ROLE_PERMISSIONS.get(self.role, set())


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class AuthStore:
    """Thread-safe SQLite-backed API token and user/organization RBAC registry."""

    def __init__(self, conn: sqlite3.Connection, lock: threading.RLock | None = None) -> None:
        self.conn = conn
        self._lock = lock or threading.RLock()
        with self._lock:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    token_hash TEXT UNIQUE NOT NULL,
                    created_at REAL NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1
                )
                """
            )
            self.conn.commit()
            self.bootstrap_admin_token: str | None = self._ensure_admin()

    def _ensure_admin(self) -> str | None:
        env_token = os.environ.get("SENTINELCORE_ADMIN_TOKEN")
        existing = self.conn.execute("SELECT username FROM users WHERE role = 'admin' LIMIT 1").fetchone()
        if existing:
            if env_token:
                self.conn.execute(
                    "UPDATE users SET token_hash = ? WHERE username = ?",
                    (hash_token(env_token), existing[0]),
                )
                self.conn.commit()
            return env_token
        token = env_token or secrets.token_urlsafe(24)
        self.conn.execute(
            """
            INSERT INTO users (username, org_id, role, token_hash, created_at, active)
            VALUES ('admin', 'default', 'admin', ?, ?, 1)
            """,
            (hash_token(token), time.time()),
        )
        self.conn.commit()
        return token

    def authenticate(self, raw_token: str | None) -> Principal | None:
        if not raw_token:
            return None
        with self._lock:
            row = self.conn.execute(
                "SELECT username, org_id, role, active FROM users WHERE token_hash = ?",
                (hash_token(raw_token),),
            ).fetchone()
        if not row or not row[3]:
            return None
        return Principal(username=row[0], org_id=row[1], role=row[2])

    def create_user(self, username: str, org_id: str, role: str) -> dict[str, Any]:
        if role not in ROLE_PERMISSIONS:
            raise ValueError(f"Invalid role '{role}'. Must be one of: {', '.join(sorted(ROLE_PERMISSIONS))}")
        if not username or not username.replace("-", "").replace("_", "").isalnum():
            raise ValueError("Username must be alphanumeric (- and _ allowed)")
        token = secrets.token_urlsafe(24)
        with self._lock:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO users (username, org_id, role, token_hash, created_at, active)
                VALUES (?, ?, ?, ?, ?, 1)
                """,
                (username, org_id, role, hash_token(token), time.time()),
            )
            self.conn.commit()
        return {
            "username": username,
            "org_id": org_id,
            "role": role,
            "token": token,
        }

    def list_users(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT username, org_id, role, created_at, active FROM users ORDER BY created_at ASC"
            ).fetchall()
        return [
            {
                "username": r[0],
                "org_id": r[1],
                "role": r[2],
                "created_at": r[3],
                "active": bool(r[4]),
            }
            for r in rows
        ]
