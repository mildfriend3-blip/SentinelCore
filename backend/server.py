"""SentinelCore Control Center API Server (Auth + RBAC + Strict CORS + HalfLifeFS + MirageCC)."""

from __future__ import annotations

import base64
import binascii
import collections
import json
import os
import re
import sys
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "halflife-engine") not in sys.path:
    sys.path.insert(0, str(ROOT / "halflife-engine"))
if str(ROOT / "benchmarks") not in sys.path:
    sys.path.insert(0, str(ROOT / "benchmarks"))
if str(ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(ROOT / "backend"))

from auth import AuthStore, Principal
from core.engine import HalfLifeEngine, LegalHoldActiveError, RecordExpiredError
from run_suite import run_full_suite

DASHBOARD_DIR = ROOT / "dashboard"
DATA_DIR = Path(os.environ.get("SENTINELCORE_DATA_DIR", str(ROOT / "data")))
MAX_BODY_BYTES = int(os.environ.get("SENTINELCORE_MAX_BODY_BYTES", str(1024 * 1024)))
PRODUCTION_MODE = os.environ.get("SENTINELCORE_PRODUCTION") == "1"
ENGINE = HalfLifeEngine(DATA_DIR, production_mode=PRODUCTION_MODE)
AUTH = AuthStore(ENGINE.conn, lock=ENGINE._lock, production_mode=PRODUCTION_MODE)

_SECRET_PATTERNS = (
    (re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+=]+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b"), "[REDACTED_JWT]"),
    (re.compile(r"\b(hvs\.[A-Za-z0-9_\-]+)\b"), "[REDACTED_VAULT_TOKEN]"),
    (
        re.compile(r'("(?:token|wrapped_dek|master_key|hs256_secret|auth_token|password)"\s*:\s*")[^"]+(")', re.IGNORECASE),
        r"\1[REDACTED]\2",
    ),
)
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,96}$")


def redact_sensitive_text(text: str) -> str:
    """Scrub bearer tokens, JWTs, Vault tokens, and secret JSON fields from logs/diagnostics."""
    out = text
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


class SlidingWindowRateLimiter:
    """Thread-safe bounded per-key sliding-window rate limiter returning Retry-After when exceeded."""

    def __init__(self, max_requests: int = 300, window_seconds: float = 60.0, max_keys: int = 4096) -> None:
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(1.0, float(window_seconds))
        self.max_keys = max(16, int(max_keys))
        self._lock = threading.Lock()
        self._buckets: dict[str, collections.deque[float]] = {}

    def configure(self, *, max_requests: int, window_seconds: float = 60.0) -> None:
        with self._lock:
            self.max_requests = max(1, int(max_requests))
            self.window_seconds = max(1.0, float(window_seconds))
            self._buckets.clear()

    def allow(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            if key not in self._buckets and len(self._buckets) >= self.max_keys:
                stale = [k for k, dq in self._buckets.items() if not dq or dq[-1] <= cutoff]
                for k in stale:
                    del self._buckets[k]
                if len(self._buckets) >= self.max_keys:
                    oldest_key = min(self._buckets, key=lambda k: self._buckets[k][-1] if self._buckets[k] else 0.0)
                    del self._buckets[oldest_key]
            q = self._buckets.setdefault(key, collections.deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - q[0])) + 1)
                return False, retry_after
            q.append(now)
            return True, 0


class OperationTracker:
    """In-memory counter & tenant-scoped, redacted recent operation log for dashboard/ops telemetry."""

    def __init__(self, max_entries: int = 40) -> None:
        self._lock = threading.Lock()
        self._max_entries = max_entries
        self.succeeded = 0
        self.failed = 0
        self._org_counts: dict[str, list[int]] = {}
        self.recent: collections.deque[dict[str, Any]] = collections.deque(maxlen=max_entries)

    def record(self, *, op: str, org_id: str, actor: str, status: int, detail: str = "") -> None:
        ok = 200 <= status < 400
        with self._lock:
            if ok:
                self.succeeded += 1
            else:
                self.failed += 1
            counts = self._org_counts.setdefault(org_id, [0, 0])
            counts[0 if ok else 1] += 1
            self.recent.appendleft(
                {
                    "ts": round(time.time(), 3),
                    "op": op,
                    "org_id": org_id,
                    "actor": redact_sensitive_text(actor),
                    "status": status,
                    "outcome": "succeeded" if ok else "failed",
                    "detail": redact_sensitive_text(detail)[:160],
                }
            )

    def snapshot(self, *, org_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            items = [e for e in self.recent if org_id is None or e["org_id"] == org_id]
            if org_id is None:
                succ, fail = self.succeeded, self.failed
            else:
                succ, fail = self._org_counts.get(org_id, [0, 0])
            return {
                "succeeded": succ,
                "failed": fail,
                "recent": items[:15],
            }


RATE_LIMITER = SlidingWindowRateLimiter(
    max_requests=int(os.environ.get("SENTINELCORE_RATE_LIMIT_RPM", "300")),
    window_seconds=60.0,
)
OPS_TRACKER = OperationTracker()


def _validate_safe_id(val: str, field: str) -> str:
    clean = (val or "").strip()
    if not clean or not _SAFE_ID_RE.match(clean):
        raise ValueError(f"Invalid {field}: must match [A-Za-z0-9_.:@-]{{1,96}}")
    return clean


class PayloadTooLargeError(ValueError):
    """Raised when an HTTP request body exceeds MAX_BODY_BYTES."""

MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
}


def allowed_cors_origins() -> set[str]:
    raw = os.environ.get("SENTINELCORE_CORS_ORIGINS", "http://127.0.0.1:8080,http://localhost:8080")
    return {o.strip() for o in raw.split(",") if o.strip() and "\r" not in o and "\n" not in o}


def _trusted_proxies() -> set[str]:
    raw = os.environ.get("SENTINELCORE_TRUSTED_PROXIES", "")
    return {p.strip() for p in raw.split(",") if p.strip()}


def _strict_int(val: Any, field: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"Field '{field}' must be an integer")
    return int(val)


class SentinelHandler(BaseHTTPRequestHandler):
    server_version = "SentinelCore/2.0.0-rc.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if os.environ.get("SENTINELCORE_QUIET") != "1":
            rendered = redact_sensitive_text(format % args if args else format)
            sys.stderr.write(f"{self.address_string()} - - [{self.log_date_time_string()}] {rendered}\n")

    def _client_rate_limit_key(self) -> str:
        peer_ip = self.client_address[0] if self.client_address else "unknown"
        if os.environ.get("SENTINELCORE_TLS_TERMINATED") == "1":
            trusted = _trusted_proxies()
            if peer_ip in trusted:
                xff = self.headers.get("X-Forwarded-For", "")
                hops = [h.strip() for h in xff.split(",") if h.strip()]
                for hop in reversed(hops):
                    if hop not in trusted:
                        return f"ip:{hop}"
        return f"ip:{peer_ip}"

    def _check_rate_limit(self, key: str | None = None) -> bool:
        rl_key = key or self._client_rate_limit_key()
        allowed, retry_after = RATE_LIMITER.allow(rl_key)
        if not allowed:
            self._send_raw(
                json.dumps({"error": "Rate limit exceeded", "code": "RATE_LIMITED", "retry_after_seconds": retry_after}, indent=2).encode("utf-8"),
                "application/json; charset=utf-8",
                status=429,
                extra_headers={"Retry-After": str(retry_after), "Cache-Control": "no-store"},
            )
            return False
        return True

    def _cors_headers(self) -> None:
        origin = self.headers.get("Origin")
        allow_map = {o: o for o in allowed_cors_origins()}
        safe_origin = allow_map.get(origin) if origin else None
        if safe_origin:
            self.send_header("Access-Control-Allow-Origin", safe_origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")

    def _send_raw(
        self,
        body: bytes,
        content_type: str,
        status: int = 200,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if content_type.startswith("application/json"):
            self.send_header("Cache-Control", "no-store")
        elif content_type.startswith("text/html"):
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
            )
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self._cors_headers()
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, payload: Any, status: int = 200) -> None:
        raw = json.dumps(payload, indent=2).encode("utf-8")
        self._send_raw(raw, "application/json; charset=utf-8", status=status)

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if length < 0:
            raise ValueError("Invalid Content-Length")
        if length > MAX_BODY_BYTES:
            raise PayloadTooLargeError(f"Request body exceeds limit ({MAX_BODY_BYTES} bytes)")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Request body must be valid UTF-8") from exc
        parsed = json.loads(decoded)
        if not isinstance(parsed, dict):
            raise ValueError("JSON request body must be a JSON object")
        return parsed

    def _authenticate(self) -> Principal | None:
        auth_header = self.headers.get("Authorization", "")
        token = None
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()
        principal = AUTH.authenticate(token)
        if not principal:
            self._send_json({"error": "Authentication required", "code": "UNAUTHORIZED"}, status=401)
            return None
        return principal

    def _require_perm(self, principal: Principal, perm: str) -> bool:
        if not principal.has_permission(perm):
            self._send_json(
                {"error": f"Role '{principal.role}' lacks permission '{perm}'", "code": "FORBIDDEN"},
                status=403,
            )
            return False
        return True

    def _check_org_access(self, principal: Principal, record: dict[str, Any]) -> bool:
        if principal.role != "admin" and record["org_id"] != principal.org_id:
            self._send_json({"error": "Cross-organization access denied", "code": "FORBIDDEN"}, status=403)
            return False
        return True

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send_json({"ok": True}, status=200)

    def _serve_static(self, rel_path: str) -> None:
        decoded = urllib.parse.unquote(rel_path)
        if "\x00" in decoded or "\\" in decoded:
            self._send_json({"error": "Not found"}, status=404)
            return
        clean = "index.html" if decoded in ("", "/") else decoded.lstrip("/")
        dash_root = DASHBOARD_DIR.resolve()
        target = (dash_root / clean).resolve()
        if not target.is_relative_to(dash_root) or not target.is_file():
            self._send_json({"error": "Not found"}, status=404)
            return
        ctype = MIME_TYPES.get(target.suffix, "application/octet-stream")
        self._send_raw(target.read_bytes(), ctype, status=200)

    def _dependency_health_snapshot(self, *, org_id: str | None = None) -> dict[str, Any]:
        km = ENGINE.key_management_status()
        mir_plugin = ROOT / "mirage-engine" / "libMirageCC.so"
        ext_kms = km["provider_type"] in ("http-kms", "vault-transit")
        with ENGINE._lock:
            row_ver = ENGINE.conn.execute("SELECT COALESCE(MAX(kek_version), 1) FROM keystore").fetchone()
            row_rot = ENGINE.conn.execute(
                "SELECT rotation_id, status, target_version, rotated_records, total_records FROM kek_rotations ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
        latest_rot = (
            {
                "rotation_id": row_rot[0],
                "status": row_rot[1],
                "target_version": row_rot[2],
                "rotated_records": row_rot[3],
                "total_records": row_rot[4],
            }
            if row_rot
            else None
        )
        return {
            "production_mode": AUTH.production_mode,
            "simulated_local_mode": not AUTH.production_mode,
            "components": {
                "halflife_db": {
                    "status": "healthy" if ENGINE._secure_delete_enabled else "degraded",
                    "sqlite_secure_delete": ENGINE._secure_delete_enabled,
                },
                "key_management": {
                    "status": "healthy" if (not AUTH.production_mode or ext_kms) else "misconfigured",
                    "provider_type": km["provider_type"],
                    "external_kms": ext_kms,
                    "co_located_with_db": km["co_located_with_db"],
                    "kek_resident_in_process": km["kek_resident_in_process"],
                    "active_kek_version": int(row_ver[0]) if row_ver else 1,
                    "latest_rotation": latest_rot,
                    "simulated_unless_external_vault": not ext_kms,
                },
                "audit_checkpoints": {
                    "status": "healthy" if km["checkpoints_independent"] else "degraded",
                    "sink_type": km["checkpoint_sink_type"],
                    "independent": km["checkpoints_independent"],
                },
                "oidc_auth": {
                    "configured": AUTH.oidc_verifier is not None,
                    "static_bearer_disabled": AUTH.production_mode,
                },
                "mirage_pass_plugin": {
                    "available": mir_plugin.exists(),
                    "path": "mirage-engine/libMirageCC.so",
                },
            },
            "rate_limiter": {
                "max_requests_per_minute": RATE_LIMITER.max_requests,
            },
            "operations": OPS_TRACKER.snapshot(org_id=org_id),
        }

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if not path.startswith("/api/"):
            self._serve_static(path)
            return

        if not self._check_rate_limit():
            return

        if path == "/api/health":
            self._send_json(
                {
                    "status": "ok",
                    "version": "2.0.0-rc.1",
                    "release_channel": "release-candidate",
                    "auth_required": True,
                    "production_mode": AUTH.production_mode,
                    "oidc_configured": AUTH.oidc_verifier is not None,
                }
            )
            return

        principal = self._authenticate()
        if not principal:
            OPS_TRACKER.record(op=f"GET {path}", org_id="unknown", actor="anonymous", status=401, detail="unauthorized")
            return

        try:
            if path == "/api/whoami":
                self._send_json(
                    {
                        "username": principal.username,
                        "org_id": principal.org_id,
                        "role": principal.role,
                        "auth_mode": principal.auth_mode,
                        "production_mode": AUTH.production_mode,
                        "key_management": ENGINE.key_management_status(),
                    }
                )
            elif path == "/api/dependencies":
                if not (principal.has_permission("audit:read") or principal.has_permission("records:list")):
                    self._send_json({"error": "Insufficient permission", "code": "FORBIDDEN"}, status=403)
                    return
                org_filter = None if principal.role == "admin" else principal.org_id
                self._send_json(self._dependency_health_snapshot(org_id=org_filter))
            elif path == "/api/policies":
                if not self._require_perm(principal, "policies:list"):
                    return
                self._send_json({"policies": ENGINE.list_policies()})
            elif path == "/api/records":
                if not self._require_perm(principal, "records:list"):
                    return
                org_filter = None if principal.role == "admin" else principal.org_id
                self._send_json({"records": ENGINE.list_records(org_id=org_filter)})
            elif path == "/api/audit":
                if not self._require_perm(principal, "audit:read"):
                    return
                org_filter = None if principal.role == "admin" else principal.org_id
                self._send_json(
                    {
                        "org_id": org_filter or "all",
                        "events": ENGINE.audit.list_events(limit=50, org_id=org_filter),
                        "chain": ENGINE.audit.verify_chain(org_id=org_filter),
                    }
                )
            elif path == "/api/report":
                if not self._require_perm(principal, "report:export"):
                    return
                fmt = query.get("format", ["json"])[0]
                org_filter = None if principal.role == "admin" else principal.org_id
                body_text, ctype = ENGINE.export_audit_report(fmt=fmt, org_id=org_filter)
                self._send_raw(body_text.encode("utf-8"), ctype, status=200)
            elif path == "/api/benchmarks":
                if not self._require_perm(principal, "benchmarks:view"):
                    return
                results_file = ROOT / "benchmarks" / "latest_results.json"
                if results_file.exists():
                    self._send_json(json.loads(results_file.read_text()))
                else:
                    self._send_json({"samples": [], "note": "Run POST /api/benchmarks/run as admin"})
            elif path == "/api/users":
                if not self._require_perm(principal, "users:manage"):
                    return
                self._send_json({"users": AUTH.list_users()})
            else:
                self._send_json({"error": "Unknown API endpoint"}, status=404)
        except ValueError as exc:
            self._send_json({"error": redact_sensitive_text(str(exc))}, status=400)
        except Exception:  # noqa: BLE001
            self._send_json({"error": "Internal server error"}, status=500)

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        if not self._check_rate_limit():
            return

        principal = self._authenticate()
        if not principal:
            OPS_TRACKER.record(op=f"POST {path}", org_id="unknown", actor="anonymous", status=401, detail="unauthorized")
            return

        try:
            body = self._read_json_body()
            actor = principal.actor_id  # Server-derived, never client-spoofed

            if path == "/api/users":
                if not self._require_perm(principal, "users:manage"):
                    OPS_TRACKER.record(op="POST /api/users", org_id=principal.org_id, actor=actor, status=403)
                    return
                ttl_tok = body.get("ttl_seconds")
                if not isinstance(body.get("username", ""), str) or not isinstance(body.get("role", "reader"), str):
                    raise ValueError("Fields 'username' and 'role' must be strings")
                created = AUTH.create_user(
                    username=body.get("username", ""),
                    org_id=_validate_safe_id(str(body.get("org_id", "default")), "org_id"),
                    role=body.get("role", "reader"),
                    ttl_seconds=_strict_int(ttl_tok, "ttl_seconds") if ttl_tok is not None else None,
                )
                ENGINE.audit.append(
                    "USER_PROVISIONED",
                    None,
                    actor,
                    {
                        "target_user": created["username"],
                        "org_id": created["org_id"],
                        "role": created["role"],
                        "expires_at": created["expires_at"],
                    },
                )
                OPS_TRACKER.record(op="POST /api/users", org_id=principal.org_id, actor=actor, status=201)
                self._send_json({"user": created}, status=HTTPStatus.CREATED)
                return

            if path == "/api/users/revoke":
                if not self._require_perm(principal, "users:manage"):
                    return
                rev_res = AUTH.revoke_token(
                    username=body.get("username"),
                    jti=body.get("jti"),
                )
                ENGINE.audit.append("TOKEN_REVOKED", None, actor, rev_res)
                OPS_TRACKER.record(op="POST /api/users/revoke", org_id=principal.org_id, actor=actor, status=200)
                self._send_json({"revoked": rev_res})
                return

            if path == "/api/records":
                if not self._require_perm(principal, "records:create"):
                    OPS_TRACKER.record(op="POST /api/records", org_id=principal.org_id, actor=actor, status=403)
                    return
                label = _validate_safe_id(str(body.get("label", "untitled-record")), "label")
                policy_id = _validate_safe_id(str(body.get("policy_id", "ephemeral-10s")), "policy_id")
                ttl_override = body.get("ttl_override")
                if "org_id" in body and not isinstance(body["org_id"], str):
                    raise ValueError("Field 'org_id' must be a string")
                req_org = _validate_safe_id(body.get("org_id", principal.org_id), "org_id")
                if principal.role != "admin" and req_org != principal.org_id:
                    OPS_TRACKER.record(op="POST /api/records", org_id=principal.org_id, actor=actor, status=403)
                    self._send_json({"error": "Cannot create record in another org", "code": "FORBIDDEN"}, status=403)
                    return
                if "content_b64" in body:
                    if not isinstance(body["content_b64"], str):
                        raise ValueError("Field 'content_b64' must be a base64 string")
                    try:
                        data = base64.b64decode(body["content_b64"], validate=True)
                    except (binascii.Error, ValueError) as exc:
                        raise ValueError("Invalid base64 payload in content_b64") from exc
                else:
                    content_raw = body.get("content", "")
                    if not isinstance(content_raw, str):
                        raise ValueError("Field 'content' must be a string")
                    data = content_raw.encode("utf-8")
                rec = ENGINE.create_record(
                    label=label,
                    data=data,
                    policy_id=policy_id,
                    ttl_override=_strict_int(ttl_override, "ttl_override") if ttl_override is not None else None,
                    actor=actor,
                    org_id=req_org,
                )
                OPS_TRACKER.record(op="POST /api/records", org_id=req_org, actor=actor, status=201, detail=rec["record_id"])
                self._send_json({"record": rec}, status=HTTPStatus.CREATED)
                return

            if path == "/api/expire":
                if not self._require_perm(principal, "records:expire"):
                    return
                org_filter = None if principal.role == "admin" else principal.org_id
                erased = ENGINE.expire_due_records(actor=actor, org_id=org_filter)
                OPS_TRACKER.record(op="POST /api/expire", org_id=principal.org_id, actor=actor, status=200)
                self._send_json({"erased": erased, "count": len(erased), "org_id": org_filter or "all"})
                return

            if path == "/api/recovery":
                if not self._require_perm(principal, "recovery:audit"):
                    return
                OPS_TRACKER.record(op="POST /api/recovery", org_id=principal.org_id, actor=actor, status=200)
                self._send_json({"recovery": ENGINE.audit_crash_recovery(actor=actor)})
                return

            if path == "/api/benchmarks/run":
                if not self._require_perm(principal, "benchmarks:run"):
                    return
                OPS_TRACKER.record(op="POST /api/benchmarks/run", org_id=principal.org_id, actor=actor, status=200)
                self._send_json(run_full_suite(write_output=True))
                return

            parts = [p for p in path.split("/") if p]
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "records":
                record_id = _validate_safe_id(parts[2], "record_id")
                action = parts[3]
                rec = ENGINE.get_record(record_id)
                if not self._check_org_access(principal, rec):
                    OPS_TRACKER.record(op=f"POST /api/records/{action}", org_id=principal.org_id, actor=actor, status=403)
                    return

                if action == "read":
                    if not self._require_perm(principal, "records:read"):
                        return
                    pt = ENGINE.read_record(record_id, actor=actor)
                    OPS_TRACKER.record(op="POST /api/records/read", org_id=rec["org_id"], actor=actor, status=200, detail=record_id)
                    self._send_json(
                        {
                            "record_id": record_id,
                            "content": pt.decode("utf-8", errors="replace"),
                            "size": len(pt),
                        }
                    )
                    return
                if action == "hold":
                    if not self._require_perm(principal, "records:hold"):
                        return
                    hold_val = body.get("hold", True)
                    if not isinstance(hold_val, bool):
                        raise ValueError("Field 'hold' must be a boolean")
                    updated = ENGINE.set_legal_hold(record_id, hold=hold_val, actor=actor)
                    OPS_TRACKER.record(op="POST /api/records/hold", org_id=rec["org_id"], actor=actor, status=200, detail=record_id)
                    self._send_json({"record": updated})
                    return
                if action == "destroy":
                    if not self._require_perm(principal, "records:destroy"):
                        return
                    reason = body.get("reason", "manual_erasure")
                    if not isinstance(reason, str):
                        raise ValueError("Field 'reason' must be a string")
                    res = ENGINE.destroy_record_key(
                        record_id,
                        reason=reason,
                        actor=actor,
                    )
                    OPS_TRACKER.record(op="POST /api/records/destroy", org_id=rec["org_id"], actor=actor, status=200, detail=record_id)
                    self._send_json({"verification": res})
                    return
                if action == "verify":
                    if not self._require_perm(principal, "records:verify"):
                        return
                    res = ENGINE.verify_deletion(record_id, actor=actor)
                    OPS_TRACKER.record(op="POST /api/records/verify", org_id=rec["org_id"], actor=actor, status=200, detail=record_id)
                    self._send_json({"verification": res})
                    return

            self._send_json({"error": "Unknown API endpoint"}, status=404)
        except PayloadTooLargeError as exc:
            OPS_TRACKER.record(op=f"POST {path}", org_id=principal.org_id, actor=principal.actor_id, status=413)
            self._send_json({"error": redact_sensitive_text(str(exc)), "code": "PAYLOAD_TOO_LARGE"}, status=413)
        except RecordExpiredError as exc:
            OPS_TRACKER.record(op=f"POST {path}", org_id=principal.org_id, actor=principal.actor_id, status=410)
            self._send_json({"error": redact_sensitive_text(str(exc)), "code": "RECORD_EXPIRED"}, status=410)
        except LegalHoldActiveError as exc:
            OPS_TRACKER.record(op=f"POST {path}", org_id=principal.org_id, actor=principal.actor_id, status=409)
            self._send_json({"error": redact_sensitive_text(str(exc)), "code": "LEGAL_HOLD_ACTIVE"}, status=409)
        except PermissionError as exc:
            OPS_TRACKER.record(op=f"POST {path}", org_id=principal.org_id, actor=principal.actor_id, status=403)
            self._send_json({"error": redact_sensitive_text(str(exc)), "code": "FORBIDDEN"}, status=403)
        except KeyError:
            OPS_TRACKER.record(op=f"POST {path}", org_id=principal.org_id, actor=principal.actor_id, status=404)
            self._send_json({"error": "Resource not found"}, status=404)
        except (ValueError, json.JSONDecodeError) as exc:
            OPS_TRACKER.record(op=f"POST {path}", org_id=principal.org_id, actor=principal.actor_id, status=400)
            self._send_json({"error": redact_sensitive_text(str(exc))}, status=400)
        except Exception:  # noqa: BLE001
            OPS_TRACKER.record(op=f"POST {path}", org_id=principal.org_id, actor=principal.actor_id, status=500)
            self._send_json({"error": "Internal server error"}, status=500)


def validate_startup_security_config(*, host: str, production_mode: bool) -> None:
    """Ensure insecure development defaults cannot run silently when SENTINELCORE_PRODUCTION=1."""
    if not production_mode:
        return
    if AUTH.oidc_verifier is None:
        raise RuntimeError("SENTINELCORE_PRODUCTION=1 requires OIDC configuration (issuer, audience, and JWKS/HS256 key)")
    if host not in ("127.0.0.1", "localhost", "::1") and os.environ.get("SENTINELCORE_TLS_TERMINATED") != "1":
        raise RuntimeError("SENTINELCORE_PRODUCTION=1 forbids non-loopback HTTP without SENTINELCORE_TLS_TERMINATED=1")


def main() -> None:
    host = os.environ.get("SENTINELCORE_HOST", "127.0.0.1")
    port = int(os.environ.get("SENTINELCORE_PORT", "8080"))
    validate_startup_security_config(host=host, production_mode=AUTH.production_mode)
    server = ThreadingHTTPServer((host, port), SentinelHandler)
    print(f"SentinelCore Control Center v2.0.0-rc.1 listening on http://{host}:{port}")
    if host not in ("127.0.0.1", "localhost", "::1") and os.environ.get("SENTINELCORE_TLS_TERMINATED") != "1":
        print("[Warning] Bound to non-loopback host without TLS termination flag; place behind deploy/Caddyfile.")
    if AUTH.bootstrap_admin_token:
        print(f"[Auth] Admin Bearer token: {AUTH.bootstrap_admin_token}")
    print(f"[Security] Allowed CORS origins: {sorted(allowed_cors_origins())}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        ENGINE.close()


if __name__ == "__main__":
    main()
