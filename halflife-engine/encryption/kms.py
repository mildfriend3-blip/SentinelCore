"""External KMS clients (TLS HTTP reference daemon & HashiCorp Vault Transit) for HalfLifeFS."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import ssl
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag

from core.tls_transport import build_client_ssl_context, build_server_ssl_context, validate_endpoint_url, validate_ssl_context
from encryption.crypto import KEY_SIZE_BYTES, decrypt_bytes, encrypt_bytes, generate_key
from encryption.key_provider import KeyProvider, KeyProviderInfo, _parse_key_material


class KmsOperationError(PermissionError):
    """Raised when an external KMS operation is unauthorized, revoked, or rejected."""


class ReferenceKmsStore:
    """Thread-safe KMS KEK store keeping KEK material isolated outside the database process."""

    def __init__(self, kek: bytes | None = None) -> None:
        self._lock = threading.Lock()
        self.key_version = 1
        self._keks: dict[int, bytes] = {1: kek or generate_key()}
        self._kek = self._keks[1]
        self.revoked = False

    def wrap(self, dek: bytes, aad: bytes) -> tuple[bytes, bytes]:
        with self._lock:
            if self.revoked:
                raise KmsOperationError("KMS master key is revoked")
            blob = encrypt_bytes(self._kek, dek, aad=aad)
            return blob.nonce, blob.ciphertext

    def unwrap(self, nonce: bytes, wrapped_dek: bytes, aad: bytes, key_version: int | None = None) -> bytes:
        with self._lock:
            if self.revoked:
                raise KmsOperationError("KMS master key is revoked")
            if key_version is not None:
                if key_version not in self._keks:
                    raise KmsOperationError(f"Unknown KEK version v{key_version}")
                return decrypt_bytes(self._keks[key_version], nonce, wrapped_dek, aad=aad)
            return decrypt_bytes(self._kek, nonce, wrapped_dek, aad=aad)

    def rotate_master_key(self) -> int:
        with self._lock:
            if self.revoked:
                raise KmsOperationError("KMS master key is revoked")
            self.key_version += 1
            new_kek = generate_key()
            self._keks[self.key_version] = new_kek
            self._kek = new_kek
            return self.key_version

    def rewrap_vault_token(self, ciphertext_token: str, aad: bytes) -> str:
        if not ciphertext_token.startswith("vault:v"):
            raise ValueError("Invalid Vault ciphertext envelope")
        rest = ciphertext_token[len("vault:v"):]
        ver_s, b64_part = rest.split(":", 1)
        ver = int(ver_s)
        raw = base64.b64decode(b64_part)
        dek = self.unwrap(raw[:12], raw[12:], aad, key_version=ver)
        nonce, wrapped = self.wrap(dek, aad)
        with self._lock:
            cur_ver = self.key_version
        token_blob = base64.b64encode(nonce + wrapped).decode("ascii")
        return f"vault:v{cur_ver}:{token_blob}"

    def revoke(self) -> None:
        with self._lock:
            self.revoked = True
            for k in list(self._keks.keys()):
                self._keks[k] = b"\x00" * KEY_SIZE_BYTES
            self._kek = b"\x00" * KEY_SIZE_BYTES


def start_reference_kms_server(
    auth_token: str,
    kek: bytes | None = None,
    tls_cert: str | Path | None = None,
    tls_key: str | Path | None = None,
    client_ca: str | Path | None = None,
) -> tuple[ThreadingHTTPServer, ReferenceKmsStore, threading.Thread]:
    """Start an isolated loopback reference KMS server (supports HTTP, HTTPS, and mTLS)."""
    store = ReferenceKmsStore(kek=kek)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

        def _authed(self) -> bool:
            vault_tok = self.headers.get("X-Vault-Token", "").strip()
            header = self.headers.get("Authorization", "")
            token = ""
            if vault_tok:
                token = vault_tok
            elif header.startswith("Bearer "):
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
                elif path.startswith("/v1/transit/encrypt/"):
                    dek = base64.b64decode(body["plaintext"])
                    aad = base64.b64decode(body["context"]) if body.get("context") else b""
                    nonce, wrapped = store.wrap(dek, aad)
                    token_blob = base64.b64encode(nonce + wrapped).decode("ascii")
                    self._send(200, {"data": {"ciphertext": f"vault:v{store.key_version}:{token_blob}"}})
                elif path.startswith("/v1/transit/decrypt/"):
                    ct = str(body["ciphertext"])
                    if not ct.startswith("vault:v") or ":" not in ct[7:]:
                        raise ValueError("Invalid Vault ciphertext envelope")
                    ver_s, b64_part = ct[len("vault:v"):].split(":", 1)
                    raw = base64.b64decode(b64_part)
                    nonce, wrapped = raw[:12], raw[12:]
                    aad = base64.b64decode(body["context"]) if body.get("context") else b""
                    dek = store.unwrap(nonce, wrapped, aad, key_version=int(ver_s))
                    self._send(200, {"data": {"plaintext": base64.b64encode(dek).decode("ascii")}})
                elif path.startswith("/v1/transit/keys/") and path.endswith("/rotate"):
                    new_ver = store.rotate_master_key()
                    self._send(200, {"data": {"latest_version": new_ver}})
                elif path.startswith("/v1/transit/rewrap/"):
                    aad = base64.b64decode(body["context"]) if body.get("context") else b""
                    new_ct = store.rewrap_vault_token(str(body["ciphertext"]), aad)
                    self._send(200, {"data": {"ciphertext": new_ct}})
                else:
                    self._send(404, {"error": "Unknown KMS route"})
            except KmsOperationError as exc:
                self._send(403, {"error": str(exc)})
            except (InvalidTag, ValueError, KeyError) as exc:
                self._send(400, {"error": f"KMS unwrap/input rejected: {type(exc).__name__}"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if tls_cert and tls_key:
        ctx = build_server_ssl_context(tls_cert, tls_key, client_ca_file=client_ca)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, store, thread


class _BaseRemoteKmsProvider(KeyProvider):
    """Shared TLS-enforced HTTP client & local audit key handling for external KMS providers."""

    provider_name = "external-http-kms"

    def __init__(
        self,
        kms_url: str,
        audit_key: bytes | None = None,
        audit_key_hex: str | None = None,
        timeout: float = 5.0,
        ca_file: str | Path | None = None,
        client_cert: str | Path | None = None,
        client_key: str | Path | None = None,
        ssl_context: ssl.SSLContext | None = None,
        require_tls: bool = False,
    ) -> None:
        self.kms_url = validate_endpoint_url(kms_url, allow_loopback_http=not require_tls)
        self._timeout = timeout
        self._ssl_context = validate_ssl_context(ssl_context) or (
            build_client_ssl_context(ca_file=ca_file, client_cert=client_cert, client_key=client_key)
            if self.kms_url.startswith("https://")
            else None
        )
        if audit_key is not None:
            self._audit_key = audit_key
        elif audit_key_hex:
            self._audit_key = _parse_key_material(audit_key_hex)
        else:
            self._audit_key = generate_key()
        self.info = KeyProviderInfo(self.provider_name, self.kms_url, co_located_with_db=False)
        # Deliberately omit _master_key so HalfLifeEngine holds zero local KEK material.

    @property
    def kek(self) -> bytes:  # pragma: no cover - local KEK unavailable in external KMS mode
        raise KmsOperationError("KEK resides strictly inside external KMS")

    @property
    def audit_signing_key(self) -> bytes:
        return self._audit_key

    def _post_json(self, route: str, payload: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
        req = urllib.request.Request(
            f"{self.kms_url}{route}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", **headers},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout, context=self._ssl_context) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", errors="replace")
            code = err.code
            err.close()
            if code in (401, 403):
                raise KmsOperationError(f"KMS denied ({code}): {raw}") from None
            raise ValueError(f"KMS rejected payload ({code}): {raw}") from None


class HttpKmsKeyProvider(_BaseRemoteKmsProvider):
    """KeyProvider delegating all KEK wrap/unwrap RPCs to an external TLS/HTTP KMS daemon."""

    provider_name = "external-http-kms"

    def __init__(
        self,
        kms_url: str,
        auth_token: str,
        audit_key: bytes | None = None,
        audit_key_hex: str | None = None,
        timeout: float = 5.0,
        ca_file: str | Path | None = None,
        client_cert: str | Path | None = None,
        client_key: str | Path | None = None,
        ssl_context: ssl.SSLContext | None = None,
        require_tls: bool = False,
    ) -> None:
        self._auth_token = auth_token
        super().__init__(
            kms_url=kms_url,
            audit_key=audit_key,
            audit_key_hex=audit_key_hex,
            timeout=timeout,
            ca_file=ca_file,
            client_cert=client_cert,
            client_key=client_key,
            ssl_context=ssl_context,
            require_tls=require_tls,
        )

    def wrap_dek(self, dek: bytes, aad: bytes) -> tuple[bytes, bytes]:
        res = self._post_json(
            "/v1/wrap",
            {
                "dek_b64": base64.b64encode(dek).decode("ascii"),
                "aad_b64": base64.b64encode(aad).decode("ascii"),
            },
            headers={"Authorization": f"Bearer {self._auth_token}"},
        )
        return (
            base64.b64decode(res["wrap_nonce_b64"]),
            base64.b64decode(res["wrapped_dek_b64"]),
        )

    def unwrap_dek(self, wrap_nonce: bytes, wrapped_dek: bytes, aad: bytes) -> bytes:
        res = self._post_json(
            "/v1/unwrap",
            {
                "wrap_nonce_b64": base64.b64encode(wrap_nonce).decode("ascii"),
                "wrapped_dek_b64": base64.b64encode(wrapped_dek).decode("ascii"),
                "aad_b64": base64.b64encode(aad).decode("ascii"),
            },
            headers={"Authorization": f"Bearer {self._auth_token}"},
        )
        return base64.b64decode(res["dek_b64"])


class VaultTransitKeyProvider(_BaseRemoteKmsProvider):
    """HashiCorp Vault Transit secrets engine KeyProvider (requires transit key with derived=true for AAD context)."""

    provider_name = "vault-transit-kms"

    def __init__(
        self,
        vault_addr: str,
        vault_token: str,
        key_name: str = "halflifefs-kek",
        mount_point: str = "transit",
        namespace: str | None = None,
        audit_key: bytes | None = None,
        audit_key_hex: str | None = None,
        timeout: float = 5.0,
        ca_file: str | Path | None = None,
        client_cert: str | Path | None = None,
        client_key: str | Path | None = None,
        ssl_context: ssl.SSLContext | None = None,
        require_tls: bool = True,
    ) -> None:
        self._vault_token = vault_token
        self.key_name = key_name
        self.mount_point = mount_point.strip("/")
        self.namespace = namespace
        super().__init__(
            kms_url=vault_addr,
            audit_key=audit_key,
            audit_key_hex=audit_key_hex,
            timeout=timeout,
            ca_file=ca_file,
            client_cert=client_cert,
            client_key=client_key,
            ssl_context=ssl_context,
            require_tls=require_tls,
        )
        self.info = KeyProviderInfo(
            self.provider_name,
            f"{self.kms_url}/v1/{self.mount_point}/keys/{self.key_name}",
            co_located_with_db=False,
        )

    def _vault_headers(self) -> dict[str, str]:
        hdrs = {"X-Vault-Token": self._vault_token}
        if self.namespace:
            hdrs["X-Vault-Namespace"] = self.namespace
        return hdrs

    def wrap_dek(self, dek: bytes, aad: bytes) -> tuple[bytes, bytes]:
        res = self._post_json(
            f"/v1/{self.mount_point}/encrypt/{self.key_name}",
            {
                "plaintext": base64.b64encode(dek).decode("ascii"),
                "context": base64.b64encode(aad).decode("ascii"),
            },
            headers=self._vault_headers(),
        )
        ciphertext_token = res["data"]["ciphertext"].encode("utf-8")
        nonce_digest = hashlib.sha256(ciphertext_token).digest()[:12]
        return nonce_digest, ciphertext_token

    def unwrap_dek(self, wrap_nonce: bytes, wrapped_dek: bytes, aad: bytes) -> bytes:
        res = self._post_json(
            f"/v1/{self.mount_point}/decrypt/{self.key_name}",
            {
                "ciphertext": wrapped_dek.decode("utf-8"),
                "context": base64.b64encode(aad).decode("ascii"),
            },
            headers=self._vault_headers(),
        )
        return base64.b64decode(res["data"]["plaintext"])

    def rotate_key(self) -> None:
        """Rotate the Vault Transit key version inside Vault without exposing KEK bytes."""
        self._post_json(
            f"/v1/{self.mount_point}/keys/{self.key_name}/rotate",
            {},
            headers=self._vault_headers(),
        )

    def rewrap_dek(self, wrap_nonce: bytes, wrapped_dek: bytes, aad: bytes) -> tuple[bytes, bytes]:
        """Re-wrap a Vault Transit ciphertext envelope under the latest key version."""
        res = self._post_json(
            f"/v1/{self.mount_point}/rewrap/{self.key_name}",
            {
                "ciphertext": wrapped_dek.decode("utf-8"),
                "context": base64.b64encode(aad).decode("ascii"),
            },
            headers=self._vault_headers(),
        )
        ciphertext_token = res["data"]["ciphertext"].encode("utf-8")
        nonce_digest = hashlib.sha256(ciphertext_token).digest()[:12]
        return nonce_digest, ciphertext_token
