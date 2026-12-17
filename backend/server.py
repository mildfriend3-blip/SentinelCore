"""SentinelCore Control Center API Server (Auth + RBAC + Strict CORS + HalfLifeFS + MirageCC)."""

from __future__ import annotations

import base64
import json
import os
import sys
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
ENGINE = HalfLifeEngine(DATA_DIR)
AUTH = AuthStore(ENGINE.conn, lock=ENGINE._lock)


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
    return {o.strip() for o in raw.split(",") if o.strip()}


class SentinelHandler(BaseHTTPRequestHandler):
    server_version = "SentinelCore/1.2"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if os.environ.get("SENTINELCORE_QUIET") != "1":
            super().log_message(format, *args)

    def _cors_headers(self) -> None:
        origin = self.headers.get("Origin")
        if origin and origin in allowed_cors_origins():
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")

    def _send_raw(self, body: bytes, content_type: str, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self._cors_headers()
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, payload: Any, status: int = 200) -> None:
        raw = json.dumps(payload, indent=2).encode("utf-8")
        self._send_raw(raw, "application/json; charset=utf-8", status=status)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length < 0:
            raise ValueError("Invalid Content-Length")
        if length > MAX_BODY_BYTES:
            raise PayloadTooLargeError(f"Request body exceeds limit ({MAX_BODY_BYTES} bytes)")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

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
        clean = "index.html" if rel_path in ("", "/") else rel_path.lstrip("/")
        target = (DASHBOARD_DIR / clean).resolve()
        if not str(target).startswith(str(DASHBOARD_DIR.resolve())) or not target.is_file():
            self._send_json({"error": "Not found"}, status=404)
            return
        ctype = MIME_TYPES.get(target.suffix, "application/octet-stream")
        self._send_raw(target.read_bytes(), ctype, status=200)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if not path.startswith("/api/"):
            self._serve_static(path)
            return

        if path == "/api/health":
            self._send_json({"status": "ok", "version": "1.5.3", "auth_required": True})
            return

        principal = self._authenticate()
        if not principal:
            return

        try:
            if path == "/api/whoami":
                self._send_json(
                    {
                        "username": principal.username,
                        "org_id": principal.org_id,
                        "role": principal.role,
                        "auth_mode": principal.auth_mode,
                        "key_management": ENGINE.key_management_status(),
                    }
                )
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
            self._send_json({"error": str(exc)}, status=400)
        except Exception:  # noqa: BLE001
            self._send_json({"error": "Internal server error"}, status=500)

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        principal = self._authenticate()
        if not principal:
            return

        try:
            body = self._read_json_body()
            actor = principal.actor_id  # Server-derived, never client-spoofed

            if path == "/api/users":
                if not self._require_perm(principal, "users:manage"):
                    return
                ttl_tok = body.get("ttl_seconds")
                created = AUTH.create_user(
                    username=str(body.get("username", "")),
                    org_id=str(body.get("org_id", "default")),
                    role=str(body.get("role", "reader")),
                    ttl_seconds=int(ttl_tok) if ttl_tok is not None else None,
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
                self._send_json({"revoked": rev_res})
                return

            if path == "/api/records":
                if not self._require_perm(principal, "records:create"):
                    return
                label = str(body.get("label", "untitled-record"))
                policy_id = str(body.get("policy_id", "ephemeral-10s"))
                ttl_override = body.get("ttl_override")
                req_org = str(body.get("org_id", principal.org_id))
                if principal.role != "admin" and req_org != principal.org_id:
                    self._send_json({"error": "Cannot create record in another org", "code": "FORBIDDEN"}, status=403)
                    return
                if "content_b64" in body:
                    data = base64.b64decode(body["content_b64"])
                else:
                    data = str(body.get("content", "")).encode("utf-8")
                rec = ENGINE.create_record(
                    label=label,
                    data=data,
                    policy_id=policy_id,
                    ttl_override=int(ttl_override) if ttl_override is not None else None,
                    actor=actor,
                    org_id=req_org,
                )
                self._send_json({"record": rec}, status=HTTPStatus.CREATED)
                return

            if path == "/api/expire":
                if not self._require_perm(principal, "records:expire"):
                    return
                org_filter = None if principal.role == "admin" else principal.org_id
                erased = ENGINE.expire_due_records(actor=actor, org_id=org_filter)
                self._send_json({"erased": erased, "count": len(erased), "org_id": org_filter or "all"})
                return

            if path == "/api/recovery":
                if not self._require_perm(principal, "recovery:audit"):
                    return
                self._send_json({"recovery": ENGINE.audit_crash_recovery(actor=actor)})
                return

            if path == "/api/benchmarks/run":
                if not self._require_perm(principal, "benchmarks:run"):
                    return
                self._send_json(run_full_suite(write_output=True))
                return

            parts = [p for p in path.split("/") if p]
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "records":
                record_id, action = parts[2], parts[3]
                rec = ENGINE.get_record(record_id)
                if not self._check_org_access(principal, rec):
                    return

                if action == "read":
                    if not self._require_perm(principal, "records:read"):
                        return
                    pt = ENGINE.read_record(record_id, actor=actor)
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
                    hold = bool(body.get("hold", True))
                    updated = ENGINE.set_legal_hold(record_id, hold=hold, actor=actor)
                    self._send_json({"record": updated})
                    return
                if action == "destroy":
                    if not self._require_perm(principal, "records:destroy"):
                        return
                    res = ENGINE.destroy_record_key(
                        record_id,
                        reason=str(body.get("reason", "manual_erasure")),
                        actor=actor,
                    )
                    self._send_json({"verification": res})
                    return
                if action == "verify":
                    if not self._require_perm(principal, "records:verify"):
                        return
                    res = ENGINE.verify_deletion(record_id, actor=actor)
                    self._send_json({"verification": res})
                    return

            self._send_json({"error": "Unknown API endpoint"}, status=404)
        except PayloadTooLargeError as exc:
            self._send_json({"error": str(exc), "code": "PAYLOAD_TOO_LARGE"}, status=413)
        except RecordExpiredError as exc:
            self._send_json({"error": str(exc), "code": "RECORD_EXPIRED"}, status=410)
        except LegalHoldActiveError as exc:
            self._send_json({"error": str(exc), "code": "LEGAL_HOLD_ACTIVE"}, status=409)
        except KeyError:
            self._send_json({"error": "Resource not found"}, status=404)
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json({"error": str(exc)}, status=400)
        except Exception:  # noqa: BLE001
            self._send_json({"error": "Internal server error"}, status=500)


def main() -> None:
    host = os.environ.get("SENTINELCORE_HOST", "127.0.0.1")
    port = int(os.environ.get("SENTINELCORE_PORT", "8080"))
    server = ThreadingHTTPServer((host, port), SentinelHandler)
    print(f"SentinelCore Control Center v1.5.3 listening on http://{host}:{port}")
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
