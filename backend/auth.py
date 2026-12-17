"""Token authentication (static, short-lived, OIDC/JWT), revocation & RBAC for SentinelCore."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
import urllib.request
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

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
    auth_mode: str = "bearer-token"
    jti: str | None = None

    @property
    def actor_id(self) -> str:
        return f"{self.username}@{self.org_id}"

    def has_permission(self, perm: str) -> bool:
        return perm in ROLE_PERMISSIONS.get(self.role, set())


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _b64u_decode(seg: str) -> bytes:
    pad = "=" * ((4 - len(seg) % 4) % 4)
    return base64.urlsafe_b64decode(seg + pad)


def _jwk_to_public_key(jwk: dict[str, Any]) -> Any:
    kty = jwk.get("kty")
    if kty == "RSA":
        n = int.from_bytes(_b64u_decode(jwk["n"]), "big")
        e = int.from_bytes(_b64u_decode(jwk["e"]), "big")
        return rsa.RSAPublicNumbers(e, n).public_key()
    if kty == "EC" and jwk.get("crv") == "P-256":
        x = int.from_bytes(_b64u_decode(jwk["x"]), "big")
        y = int.from_bytes(_b64u_decode(jwk["y"]), "big")
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    raise ValueError(f"Unsupported JWK type: {kty}")


class OidcJwtVerifier:
    """Stateless OIDC/JWT Bearer token verifier supporting HS256, RS256, and ES256 JWKS."""

    def __init__(
        self,
        *,
        hs256_secret: str | None = None,
        jwks_json: str | None = None,
        jwks_url: str | None = None,
        issuer: str | None = None,
        audience: str | None = None,
    ) -> None:
        self.hs256_secret = hs256_secret
        self.jwks_url = jwks_url
        self.issuer = issuer
        self.audience = audience
        self._keys: dict[str, dict[str, Any]] = {}
        if jwks_json:
            self._load_jwks(json.loads(jwks_json))

    @classmethod
    def from_env(cls) -> "OidcJwtVerifier | None":
        hs = os.environ.get("SENTINELCORE_OIDC_HS256_SECRET")
        jwks_json = os.environ.get("SENTINELCORE_OIDC_JWKS_JSON")
        jwks_url = os.environ.get("SENTINELCORE_OIDC_JWKS_URL")
        if not (hs or jwks_json or jwks_url):
            return None
        return cls(
            hs256_secret=hs,
            jwks_json=jwks_json,
            jwks_url=jwks_url,
            issuer=os.environ.get("SENTINELCORE_OIDC_ISSUER"),
            audience=os.environ.get("SENTINELCORE_OIDC_AUDIENCE"),
        )

    def _load_jwks(self, doc: dict[str, Any]) -> None:
        for idx, k in enumerate(doc.get("keys", [])):
            kid = str(k.get("kid") or f"_idx_{idx}")
            self._keys[kid] = k

    def _resolve_jwk(self, kid: str | None) -> dict[str, Any] | None:
        if kid and kid in self._keys:
            return self._keys[kid]
        if self.jwks_url:
            with urllib.request.urlopen(self.jwks_url, timeout=3.0) as resp:
                self._load_jwks(json.loads(resp.read().decode("utf-8")))
            if kid and kid in self._keys:
                return self._keys[kid]
        if not kid and self._keys:
            return next(iter(self._keys.values()))
        return None

    def verify(self, token: str) -> dict[str, Any] | None:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        try:
            hdr = json.loads(_b64u_decode(parts[0]).decode("utf-8"))
            claims = json.loads(_b64u_decode(parts[1]).decode("utf-8"))
            sig = _b64u_decode(parts[2])
        except Exception:
            return None

        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        alg = hdr.get("alg")
        if alg == "HS256":
            if not self.hs256_secret:
                return None
            expected = hmac.new(self.hs256_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
            if not hmac.compare_digest(sig, expected):
                return None
        elif alg in ("RS256", "ES256"):
            jwk = self._resolve_jwk(hdr.get("kid"))
            if not jwk:
                return None
            try:
                pub = _jwk_to_public_key(jwk)
                if alg == "RS256":
                    pub.verify(sig, signing_input, padding.PKCS1v15(), hashes.SHA256())
                else:
                    pub.verify(sig, signing_input, ec.ECDSA(hashes.SHA256()))
            except (InvalidSignature, Exception):
                return None
        else:
            return None

        now = time.time()
        exp = claims.get("exp")
        if not isinstance(exp, (int, float)) or now >= float(exp):
            return None
        nbf = claims.get("nbf")
        if isinstance(nbf, (int, float)) and now < float(nbf):
            return None
        if self.issuer and claims.get("iss") != self.issuer:
            return None
        if self.audience:
            aud = claims.get("aud")
            if isinstance(aud, list):
                if self.audience not in aud:
                    return None
            elif aud != self.audience:
                return None
        return claims


class AuthStore:
    """Thread-safe SQLite-backed API token (static, short-lived, OIDC/JWT) and RBAC registry."""

    def __init__(self, conn: sqlite3.Connection, lock: threading.RLock | None = None) -> None:
        self.conn = conn
        self._lock = lock or threading.RLock()
        self.oidc_verifier: OidcJwtVerifier | None = OidcJwtVerifier.from_env()
        with self._lock:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    org_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    token_hash TEXT UNIQUE NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL,
                    active INTEGER NOT NULL DEFAULT 1
                )
                """
            )
            ucols = {r[1] for r in self.conn.execute("PRAGMA table_info(users)").fetchall()}
            if "expires_at" not in ucols:
                self.conn.execute("ALTER TABLE users ADD COLUMN expires_at REAL")
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS revoked_jtis (
                    jti TEXT PRIMARY KEY,
                    revoked_at REAL NOT NULL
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
                "SELECT username, org_id, role, active, expires_at FROM users WHERE token_hash = ?",
                (hash_token(raw_token),),
            ).fetchone()
        if row:
            exp = row[4]
            if not row[3] or (exp is not None and time.time() >= float(exp)):
                return None
            return Principal(username=row[0], org_id=row[1], role=row[2], auth_mode="bearer-token")

        if raw_token.count(".") == 2:
            verifier = self.oidc_verifier or OidcJwtVerifier.from_env()
            if verifier is not None:
                claims = verifier.verify(raw_token)
                if not claims:
                    return None
                jti = claims.get("jti")
                if jti:
                    with self._lock:
                        rev = self.conn.execute("SELECT 1 FROM revoked_jtis WHERE jti = ?", (str(jti),)).fetchone()
                    if rev:
                        return None
                role = str(claims.get("role", "reader"))
                if role not in ROLE_PERMISSIONS:
                    return None
                sub = str(claims.get("preferred_username") or claims.get("sub") or "").strip()
                if not sub:
                    return None
                org_id = str(claims.get("org_id") or claims.get("tenant_id") or "default")
                return Principal(
                    username=sub,
                    org_id=org_id,
                    role=role,
                    auth_mode="oidc-jwt",
                    jti=str(jti) if jti else None,
                )
        return None

    def create_user(
        self,
        username: str,
        org_id: str,
        role: str,
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        if role not in ROLE_PERMISSIONS:
            raise ValueError(f"Invalid role '{role}'. Must be one of: {', '.join(sorted(ROLE_PERMISSIONS))}")
        if not username or not username.replace("-", "").replace("_", "").isalnum():
            raise ValueError("Username must be alphanumeric (- and _ allowed)")
        now = time.time()
        expires_at = (now + int(ttl_seconds)) if ttl_seconds is not None and int(ttl_seconds) > 0 else None
        token = secrets.token_urlsafe(24)
        with self._lock:
            self.conn.execute(
                """
                INSERT OR REPLACE INTO users (username, org_id, role, token_hash, created_at, expires_at, active)
                VALUES (?, ?, ?, ?, ?, ?, 1)
                """,
                (username, org_id, role, hash_token(token), now, expires_at),
            )
            self.conn.commit()
        return {
            "username": username,
            "org_id": org_id,
            "role": role,
            "token": token,
            "expires_at": expires_at,
        }

    def revoke_token(self, *, username: str | None = None, jti: str | None = None) -> dict[str, Any]:
        if not username and not jti:
            raise ValueError("Provide username or jti to revoke")
        with self._lock:
            revoked_user = False
            if username:
                cur = self.conn.execute("UPDATE users SET active = 0 WHERE username = ?", (username,))
                revoked_user = cur.rowcount > 0
            if jti:
                self.conn.execute(
                    "INSERT OR REPLACE INTO revoked_jtis (jti, revoked_at) VALUES (?, ?)",
                    (jti, time.time()),
                )
            self.conn.commit()
        return {"revoked_user": revoked_user, "username": username, "revoked_jti": jti}

    def list_users(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT username, org_id, role, created_at, expires_at, active FROM users ORDER BY created_at ASC"
            ).fetchall()
        return [
            {
                "username": r[0],
                "org_id": r[1],
                "role": r[2],
                "created_at": r[3],
                "expires_at": r[4],
                "active": bool(r[5]),
            }
            for r in rows
        ]
