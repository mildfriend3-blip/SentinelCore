"""External HTTP Key Management Service (KMS) client & reference server for HalfLifeFS."""

from __future__ import annotations

import base64
import hmac
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from cryptography.exceptions import InvalidTag

from encryption.crypto import KEY_SIZE_BYTES, decrypt_bytes, encrypt_bytes, generate_key
from encryption.key_provider import KeyProvider, KeyProviderInfo, _parse_key_material


class KmsOperationError(PermissionError):
    """Raised when an external KMS operation is unauthorized, revoked, or rejected."""


class ReferenceKmsStore:
    """Thread-safe KMS KEK store keeping KEK material isolated outside the database process."""

    def __init__(self, kek: bytes | None = None) -> None:
        self._lock = threading.Lock()
        self._kek = kek or generate_key()
        self.revoked = False

    def wrap(self, dek: bytes, aad: bytes) -> tuple[bytes, bytes]:
        with self._lock:
            if self.revoked:
                raise KmsOperationError("KMS master key is revoked")
            blob = encrypt_bytes(self._kek, dek, aad=aad)
            return blob.nonce, blob.ciphertext

    def unwrap(self, nonce: bytes, wrapped_dek: bytes, aad: bytes) -> bytes:
        with self._lock:
            if self.revoked:
                raise KmsOperationError("KMS master key is revoked")
            return decrypt_bytes(self._kek, nonce, wrapped_dek, aad=aad)

    def revoke(self) -> None:
        with self._lock:
            self.revoked = True
            self._kek = b"\x00" * KEY_SIZE_BYTES


def start_reference_kms_server(
    auth_token: str,
    kek: bytes | None = None,
) -> tuple[ThreadingHTTPServer, ReferenceKmsStore, threading.Thread]:
    """Start an isolated loopback reference KMS HTTP server."""
    store = ReferenceKmsStore(kek=kek)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

        def _authed(self) -> bool:
            header = self.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                self._send(401, {"error": "Unauthorized KMS call"})
                return False
            token = header[len("Bearer "):].strip()
            if not token or not hmac.compare_digest(token, auth_token):
                self._send(401, {"error": "Unauthorized KMS call"})
                return False
            return True

        def _send(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:  # noqa: N802
            if not self._authed():
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            path = self.path.rstrip("/")
            try:
                if path == "/v1/wrap":
                    nonce, wrapped = store.wrap(
                        base64.b64decode(body["dek_b64"]),
                        base64.b64decode(body.get("aad_b64", "")),
                    )
                    self._send(
                        200,
                        {
                            "wrap_nonce_b64": base64.b64encode(nonce).decode("ascii"),
                            "wrapped_dek_b64": base64.b64encode(wrapped).decode("ascii"),
                        },
                    )
                elif path == "/v1/unwrap":
                    dek = store.unwrap(
                        base64.b64decode(body["wrap_nonce_b64"]),
                        base64.b64decode(body["wrapped_dek_b64"]),
                        base64.b64decode(body.get("aad_b64", "")),
                    )
                    self._send(200, {"dek_b64": base64.b64encode(dek).decode("ascii")})
                elif path == "/v1/revoke":
                    store.revoke()
                    self._send(200, {"revoked": True})
                else:
                    self._send(404, {"error": "Unknown KMS route"})
            except KmsOperationError as exc:
                self._send(403, {"error": str(exc)})
            except (InvalidTag, ValueError, KeyError) as exc:
                self._send(400, {"error": f"KMS unwrap/input rejected: {type(exc).__name__}"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, store, thread


class HttpKmsKeyProvider(KeyProvider):
    """KeyProvider delegating all KEK wrap/unwrap RPCs to an external HTTP KMS daemon."""

    def __init__(
        self,
        kms_url: str,
        auth_token: str,
        audit_key: bytes | None = None,
        audit_key_hex: str | None = None,
        timeout: float = 5.0,
    ) -> None:
        self.kms_url = kms_url.rstrip("/")
        self._auth_token = auth_token
        self._timeout = timeout
        if audit_key is not None:
            self._audit_key = audit_key
        elif audit_key_hex:
            self._audit_key = _parse_key_material(audit_key_hex)
        else:
            self._audit_key = generate_key()
        self.info = KeyProviderInfo("external-http-kms", self.kms_url, co_located_with_db=False)
        # Deliberately omit _master_key so HalfLifeEngine holds zero local KEK material.

    @property
    def kek(self) -> bytes:  # pragma: no cover - local KEK unavailable in external KMS mode
        raise KmsOperationError("KEK resides strictly inside external KMS")

    @property
    def audit_signing_key(self) -> bytes:
        return self._audit_key

    def _post(self, route: str, payload: dict[str, Any]) -> dict[str, Any]:
        req = urllib.request.Request(
            f"{self.kms_url}{route}",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self._auth_token}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", errors="replace")
            code = err.code
            err.close()
            if code in (401, 403):
                raise KmsOperationError(f"KMS denied ({code}): {raw}") from None
            raise ValueError(f"KMS rejected payload ({code}): {raw}") from None

    def wrap_dek(self, dek: bytes, aad: bytes) -> tuple[bytes, bytes]:
        res = self._post(
            "/v1/wrap",
            {
                "dek_b64": base64.b64encode(dek).decode("ascii"),
                "aad_b64": base64.b64encode(aad).decode("ascii"),
            },
        )
        return (
            base64.b64decode(res["wrap_nonce_b64"]),
            base64.b64decode(res["wrapped_dek_b64"]),
        )

    def unwrap_dek(self, wrap_nonce: bytes, wrapped_dek: bytes, aad: bytes) -> bytes:
        res = self._post(
            "/v1/unwrap",
            {
                "wrap_nonce_b64": base64.b64encode(wrap_nonce).decode("ascii"),
                "wrapped_dek_b64": base64.b64encode(wrapped_dek).decode("ascii"),
                "aad_b64": base64.b64encode(aad).decode("ascii"),
            },
        )
        return base64.b64decode(res["dek_b64"])
