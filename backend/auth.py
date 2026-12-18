"""Token authentication (static, short-lived, OIDC/JWT), revocation & RBAC for SentinelCore."""

from __future__ import annotations

import base64
import http.client
import hashlib
import hmac
import ipaddress
import json
import math
import os
import secrets
import socket
import ssl
import sqlite3
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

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


def _jwt_es256_sig_to_der(sig: bytes) -> bytes:
    """Convert a JWT ES256 raw 64-byte IEEE P1363 (R || S) signature to ASN.1 DER."""
    if len(sig) != 64:
        raise ValueError("ES256 signature must be 64-byte raw R||S")
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if r <= 0 or s <= 0:
        raise ValueError("Invalid ES256 signature scalar")
    return encode_dss_signature(r, s)


SUPPORTED_JWT_ALGS = frozenset({"HS256", "RS256", "ES256"})
MAX_JWT_BYTES = 16384


MAX_JWKS_BYTES = 256 * 1024


class SSRFBlockedError(ValueError):
    """Raised when an outbound URL violates SSRF egress policy."""


def _resolve_jwks_target(
    url: str, *, allow_loopback_http: bool = True
) -> tuple[urllib.parse.SplitResult, list[ipaddress.IPv4Address | ipaddress.IPv6Address]]:
    """Resolve and validate every JWKS destination address; fail closed on DNS errors."""
    try:
        parsed = urllib.parse.urlsplit(url.strip())
        port = parsed.port
    except ValueError as exc:
        raise SSRFBlockedError("Malformed JWKS URL or port") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SSRFBlockedError(f"Unsupported URL scheme '{scheme}' for JWKS endpoint")
    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError("JWKS URL user-info is not permitted")
    if parsed.fragment:
        raise SSRFBlockedError("JWKS URL fragments are not permitted")

    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise SSRFBlockedError("JWKS URL missing hostname")

    explicit_loopback_name = host in ("localhost", "127.0.0.1", "::1")
    if scheme == "http" and not (allow_loopback_http and explicit_loopback_name):
        raise SSRFBlockedError("JWKS endpoint requires HTTPS; HTTP is permitted only for explicit loopback hosts")
    if explicit_loopback_name and not allow_loopback_http:
        raise SSRFBlockedError("Loopback JWKS endpoint blocked in production SSRF mode")

    try:
        literal = ipaddress.ip_address(host)
        addresses = [literal]
    except ValueError:
        try:
            infos = socket.getaddrinfo(
                host,
                port or (443 if scheme == "https" else 80),
                type=socket.SOCK_STREAM,
            )
        except OSError as exc:
            raise SSRFBlockedError("JWKS hostname resolution failed; refusing outbound request") from exc
        addresses = []
        for info in infos:
            try:
                addresses.append(ipaddress.ip_address(info[4][0].split("%")[0]))
            except (ValueError, IndexError, TypeError) as exc:
                raise SSRFBlockedError("JWKS DNS returned an invalid address") from exc

    # De-duplicate while preserving resolver order. Empty DNS answers fail closed.
    addresses = list(dict.fromkeys(addresses))
    if not addresses:
        raise SSRFBlockedError("JWKS hostname resolved to no addresses")

    for address in addresses:
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            raise SSRFBlockedError(f"IPv4-mapped IPv6 address {address} blocked by JWKS SSRF policy")
        # A loopback development hostname must never be redirected to a public
        # address by a modified hosts file or resolver response.
        if explicit_loopback_name and not address.is_loopback:
            raise SSRFBlockedError(
                f"Loopback JWKS hostname resolved to non-loopback IP {address}"
            )
        if address.is_loopback:
            if not (allow_loopback_http and explicit_loopback_name):
                raise SSRFBlockedError(f"Loopback IP {address} blocked by JWKS SSRF policy")
            continue
        if not address.is_global:
            raise SSRFBlockedError(f"Non-global IP {address} blocked by JWKS SSRF policy")

    return parsed, addresses


def validate_jwks_url(url: str, *, allow_loopback_http: bool = True) -> str:
    """Validate the JWKS URL and all resolved addresses; DNS failures are rejected."""
    _resolve_jwks_target(url, allow_loopback_http=allow_loopback_http)
    return url.strip()


def _create_jwks_ssl_context() -> ssl.SSLContext:
    """Create a certificate-validating TLS context that rejects TLS versions below 1.2."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs(ssl.Purpose.SERVER_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    return context


def _fetch_jwks_document(
    url: str,
    *,
    allow_loopback_http: bool = True,
    ssl_context: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    """Fetch JWKS over a socket pinned to a validated IP, preventing DNS-rebinding TOCTOU."""
    parsed, addresses = _resolve_jwks_target(url, allow_loopback_http=allow_loopback_http)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    path = urllib.parse.quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
    if parsed.query:
        path += "?" + urllib.parse.quote(parsed.query, safe="=&?/:@!$'()*+,;%-._~")

    last_error: OSError | None = None
    for address in addresses:
        raw_sock: socket.socket | None = None
        conn_sock: socket.socket | None = None
        response: http.client.HTTPResponse | None = None
        try:
            # The destination is an IP literal from the validated DNS answer. No second
            # hostname lookup occurs when opening the TCP connection.
            raw_sock = socket.create_connection((str(address), port), timeout=3.0)
            conn_sock = raw_sock
            if parsed.scheme.lower() == "https":
                context = ssl_context or _create_jwks_ssl_context()
                if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
                    raise SSRFBlockedError("JWKS TLS context must verify certificates and hostnames")
                if context.minimum_version != ssl.TLSVersion.MINIMUM_SUPPORTED and context.minimum_version < ssl.TLSVersion.TLSv1_2:
                    raise SSRFBlockedError("JWKS TLS context must require TLS 1.2 or newer")
                conn_sock = context.wrap_socket(raw_sock, server_hostname=host)
                raw_sock = None  # ownership transferred to TLS socket

            host_header = f"[{host}]" if ":" in host else host
            if parsed.port is not None:
                host_header = f"{host_header}:{parsed.port}"
            request = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host_header}\r\n"
                "Accept: application/json\r\n"
                "Connection: close\r\n"
                "User-Agent: SentinelCore-JWKS/2.0\r\n\r\n"
            ).encode("ascii")
            conn_sock.settimeout(3.0)
            conn_sock.sendall(request)
            response = http.client.HTTPResponse(conn_sock)
            response.begin()
            if response.status != 200:
                raise SSRFBlockedError(f"JWKS endpoint returned HTTP {response.status}; redirects are not followed")
            content_length = response.getheader("Content-Length")
            if content_length is not None:
                try:
                    if int(content_length) > MAX_JWKS_BYTES:
                        raise SSRFBlockedError("JWKS response exceeds configured size limit")
                except ValueError as exc:
                    raise SSRFBlockedError("JWKS endpoint returned an invalid Content-Length") from exc
            body = response.read(MAX_JWKS_BYTES + 1)
            if len(body) > MAX_JWKS_BYTES:
                raise SSRFBlockedError("JWKS response exceeds configured size limit")
            try:
                document = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise SSRFBlockedError("JWKS endpoint returned invalid JSON") from exc
            if not isinstance(document, dict):
                raise SSRFBlockedError("JWKS response must be a JSON object")
            return document
        except SSRFBlockedError:
            raise
        except OSError as exc:
            last_error = exc
            continue
        finally:
            if response is not None:
                response.close()
            if conn_sock is not None:
                conn_sock.close()
            if raw_sock is not None:
                raw_sock.close()

    raise SSRFBlockedError("Could not connect to any validated JWKS address") from last_error

class OidcJwtVerifier:
    """Strict stateless OIDC/JWT Bearer token verifier supporting HS256, RS256, and ES256 JWKS."""

    def __init__(
        self,
        *,
        hs256_secret: str | None = None,
        jwks_json: str | None = None,
        jwks_url: str | None = None,
        issuer: str,
        audience: str,
        role_claim: str = "role",
        org_claim: str = "org_id",
        role_map: dict[str, str] | None = None,
        org_map: dict[str, str] | None = None,
        allow_loopback_jwks: bool | None = None,
        accepted_algs: tuple[str, ...] | list[str] | None = None,
        jwks_cache_ttl_seconds: float = 300.0,
        jwks_min_refresh_interval_seconds: float = 5.0,
        jwks_ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        clean_issuer = (issuer or "").strip()
        clean_audience = (audience or "").strip()
        if not clean_issuer or not clean_audience:
            raise ValueError("OIDC verifier requires non-empty 'issuer' and 'audience'")
        if not (hs256_secret or jwks_json or jwks_url):
            raise ValueError("OIDC verifier requires at least one key source (hs256_secret, jwks_json, or jwks_url)")

        if accepted_algs is not None:
            algs = tuple(str(a) for a in accepted_algs)
            if not algs or any(a not in SUPPORTED_JWT_ALGS for a in algs):
                raise ValueError(f"accepted_algs must be a non-empty subset of {sorted(SUPPORTED_JWT_ALGS)}")
        else:
            default_algs: list[str] = []
            if jwks_json or jwks_url:
                default_algs.extend(["RS256", "ES256"])
            if hs256_secret:
                default_algs.append("HS256")
            algs = tuple(default_algs)
        self.accepted_algs: frozenset[str] = frozenset(algs)

        validated_role_map: dict[str, str] | None = None
        if role_map is not None:
            validated_role_map = {}
            for src_val, target_role in role_map.items():
                if target_role not in ROLE_PERMISSIONS:
                    raise ValueError(f"Invalid mapped role '{target_role}' in role_map")
                validated_role_map[str(src_val)] = str(target_role)

        allow_lb = (
            allow_loopback_jwks
            if allow_loopback_jwks is not None
            else (os.environ.get("SENTINELCORE_PRODUCTION") != "1" and os.environ.get("SENTINELCORE_STRICT_SSRF") != "1")
        )
        self.allow_loopback_jwks: bool = allow_lb
        self.hs256_secret = hs256_secret
        self.jwks_url = validate_jwks_url(jwks_url, allow_loopback_http=allow_lb) if jwks_url else None
        self.issuer = clean_issuer
        self.audience = clean_audience
        self.role_claim = (role_claim or "role").strip()
        self.org_claim = (org_claim or "org_id").strip()
        self.role_map = validated_role_map
        self.org_map = {str(k): str(v) for k, v in org_map.items()} if org_map is not None else None
        self.jwks_cache_ttl: float = max(0.0, float(jwks_cache_ttl_seconds))
        self.jwks_min_refresh_interval: float = max(0.0, float(jwks_min_refresh_interval_seconds))
        self.jwks_ssl_context: ssl.SSLContext | None = jwks_ssl_context
        self._jwks_lock = threading.RLock()
        self._keys: dict[str, dict[str, Any]] = {}
        self._has_explicit_kids = False
        self._jwks_loaded_at: float = 0.0
        self._negative_kids: dict[str, float] = {}
        self._last_miss_refresh_at: float = -1e9
        self._static_jwks: bool = bool(jwks_json)
        if jwks_json:
            self._load_jwks(json.loads(jwks_json))

    @classmethod
    def from_env(cls) -> "OidcJwtVerifier | None":
        hs = os.environ.get("SENTINELCORE_OIDC_HS256_SECRET")
        jwks_json = os.environ.get("SENTINELCORE_OIDC_JWKS_JSON")
        jwks_url = os.environ.get("SENTINELCORE_OIDC_JWKS_URL")
        issuer = os.environ.get("SENTINELCORE_OIDC_ISSUER")
        audience = os.environ.get("SENTINELCORE_OIDC_AUDIENCE")
        role_claim = os.environ.get("SENTINELCORE_OIDC_ROLE_CLAIM", "role")
        org_claim = os.environ.get("SENTINELCORE_OIDC_ORG_CLAIM", "org_id")
        claim_map_raw = os.environ.get("SENTINELCORE_OIDC_CLAIM_MAP_JSON")
        allowed_algs_raw = os.environ.get("SENTINELCORE_OIDC_ALLOWED_ALGS")

        any_set = any(
            bool(v and v.strip())
            for v in (hs, jwks_json, jwks_url, issuer, audience, claim_map_raw, allowed_algs_raw)
        )
        if not any_set:
            return None
        if not (hs or jwks_json or jwks_url):
            raise ValueError(
                "Incomplete OIDC configuration: set SENTINELCORE_OIDC_JWKS_JSON, SENTINELCORE_OIDC_JWKS_URL, or SENTINELCORE_OIDC_HS256_SECRET"
            )
        if not (issuer and issuer.strip()) or not (audience and audience.strip()):
            raise ValueError(
                "Incomplete OIDC configuration: SENTINELCORE_OIDC_ISSUER and SENTINELCORE_OIDC_AUDIENCE are mandatory"
            )

        accepted_algs: list[str] | None = None
        if allowed_algs_raw and allowed_algs_raw.strip():
            accepted_algs = [a.strip() for a in allowed_algs_raw.split(",") if a.strip()]

        role_map: dict[str, str] | None = None
        org_map: dict[str, str] | None = None
        if claim_map_raw:
            parsed_map = json.loads(claim_map_raw)
            if not isinstance(parsed_map, dict):
                raise ValueError("SENTINELCORE_OIDC_CLAIM_MAP_JSON must be a JSON object")
            if "roles" in parsed_map:
                if not isinstance(parsed_map["roles"], dict):
                    raise ValueError("SENTINELCORE_OIDC_CLAIM_MAP_JSON.roles must be an object")
                role_map = parsed_map["roles"]
            if "orgs" in parsed_map:
                if not isinstance(parsed_map["orgs"], dict):
                    raise ValueError("SENTINELCORE_OIDC_CLAIM_MAP_JSON.orgs must be an object")
                org_map = parsed_map["orgs"]

        return cls(
            hs256_secret=hs,
            jwks_json=jwks_json,
            jwks_url=jwks_url,
            issuer=issuer,
            audience=audience,
            role_claim=role_claim,
            org_claim=org_claim,
            role_map=role_map,
            org_map=org_map,
            accepted_algs=accepted_algs,
        )

    def _load_jwks(self, doc: dict[str, Any]) -> None:
        keys = doc.get("keys", [])
        if not isinstance(keys, list) or not keys:
            raise ValueError("JWKS document must include a non-empty 'keys' list")
        new_keys: dict[str, dict[str, Any]] = {}
        has_explicit = False
        for idx, k in enumerate(keys):
            if not isinstance(k, dict):
                raise ValueError("JWKS entries must be objects")
            raw_kid = k.get("kid")
            if raw_kid is not None:
                kid_str = str(raw_kid).strip()
                if not kid_str:
                    raise ValueError("Empty kid in JWKS")
                if kid_str in new_keys:
                    raise ValueError(f"Duplicate kid '{kid_str}' in JWKS")
                has_explicit = True
                new_keys[kid_str] = k
            else:
                new_keys[f"_idx_{idx}"] = k
        with self._jwks_lock:
            self._has_explicit_kids = has_explicit
            self._keys = new_keys
            self._jwks_loaded_at = time.monotonic()
            for k in new_keys:
                self._negative_kids.pop(k, None)

    def _resolve_jwk(self, kid: Any) -> dict[str, Any] | None:
        if kid is not None and not isinstance(kid, str):
            return None
        clean_kid = kid.strip() if isinstance(kid, str) else ""
        if kid is not None and not clean_kid:
            return None

        now = time.monotonic()
        with self._jwks_lock:
            cache_valid = bool(self._keys) and (
                self._static_jwks or (self.jwks_cache_ttl > 0.0 and (now - self._jwks_loaded_at) < self.jwks_cache_ttl)
            )
            if cache_valid:
                if clean_kid:
                    if clean_kid in self._keys:
                        return self._keys[clean_kid]
                    neg_until = self._negative_kids.get(clean_kid)
                    if neg_until is not None and now < neg_until:
                        return None
                elif not self._has_explicit_kids and len(self._keys) == 1:
                    return next(iter(self._keys.values()))
                elif self._has_explicit_kids:
                    return None
            elif not self._static_jwks and self._keys and (now - self._jwks_loaded_at) >= self.jwks_cache_ttl:
                self._keys.clear()
                self._has_explicit_kids = False

            if not self.jwks_url:
                return None
            if cache_valid and (now - self._last_miss_refresh_at) < self.jwks_min_refresh_interval:
                return None

            try:
                document = _fetch_jwks_document(
                    self.jwks_url,
                    allow_loopback_http=self.allow_loopback_jwks,
                    ssl_context=self.jwks_ssl_context,
                )
                self._load_jwks(document)
            except Exception:
                self._last_miss_refresh_at = now
                return None

            if clean_kid:
                found = self._keys.get(clean_kid)
                if found is None:
                    self._last_miss_refresh_at = now
                    if len(self._negative_kids) > 1024:
                        self._negative_kids.clear()
                    self._negative_kids[clean_kid] = now + max(1.0, self.jwks_min_refresh_interval)
                return found
            if not self._has_explicit_kids and len(self._keys) == 1:
                return next(iter(self._keys.values()))
            self._last_miss_refresh_at = now
            return None

    def map_claims(self, claims: dict[str, Any]) -> tuple[str, str, str] | None:
        """Map verified IdP claims to (username, org_id, role), failing closed on unmapped claims."""
        sub = str(claims.get("preferred_username") or claims.get("sub") or "").strip()
        if not sub:
            return None

        raw_role_claim = claims.get(self.role_claim)
        raw_roles = (
            [str(x) for x in raw_role_claim]
            if isinstance(raw_role_claim, list)
            else ([str(raw_role_claim)] if raw_role_claim is not None else [])
        )
        if not raw_roles:
            return None

        resolved_role: str | None = None
        if self.role_map is not None:
            for item in raw_roles:
                mapped = self.role_map.get(item)
                if mapped and mapped in ROLE_PERMISSIONS:
                    resolved_role = mapped
                    break
        else:
            for item in raw_roles:
                if item in ROLE_PERMISSIONS:
                    resolved_role = item
                    break
        if not resolved_role:
            return None

        raw_org = claims.get(self.org_claim)
        if raw_org is None and self.org_claim == "org_id":
            raw_org = claims.get("tenant_id")
        org_str = str(raw_org or "").strip()
        if not org_str:
            return None
        if self.org_map is not None:
            org_str = self.org_map.get(org_str, "")
            if not org_str:
                return None

        return sub, org_str, resolved_role

    def verify(self, token: str) -> dict[str, Any] | None:
        if not isinstance(token, str) or len(token) > MAX_JWT_BYTES:
            return None
        parts = token.split(".")
        if len(parts) != 3:
            return None
        try:
            hdr = json.loads(_b64u_decode(parts[0]).decode("utf-8"))
            claims = json.loads(_b64u_decode(parts[1]).decode("utf-8"))
            sig = _b64u_decode(parts[2])
        except Exception:
            return None
        if not isinstance(hdr, dict) or not isinstance(claims, dict):
            return None
        if hdr.get("crit"):
            return None
        typ = hdr.get("typ")
        if typ is not None and (not isinstance(typ, str) or typ.lower() not in ("jwt", "at+jwt")):
            return None

        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        alg = hdr.get("alg")
        if not isinstance(alg, str) or alg not in self.accepted_algs:
            return None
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
            jwk_use = jwk.get("use")
            if jwk_use is not None and jwk_use != "sig":
                return None
            jwk_alg = jwk.get("alg")
            if jwk_alg is not None and jwk_alg != alg:
                return None
            if alg == "RS256" and jwk.get("kty") != "RSA":
                return None
            if alg == "ES256" and (jwk.get("kty") != "EC" or jwk.get("crv") != "P-256"):
                return None
            try:
                pub = _jwk_to_public_key(jwk)
                if alg == "RS256":
                    pub.verify(sig, signing_input, padding.PKCS1v15(), hashes.SHA256())
                else:
                    der_sig = _jwt_es256_sig_to_der(sig)
                    pub.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))
            except (InvalidSignature, ValueError, Exception):
                return None
        else:
            return None

        now = time.time()
        exp = claims.get("exp")
        if isinstance(exp, bool) or not isinstance(exp, (int, float)):
            return None
        try:
            exp_value = float(exp)
        except (OverflowError, TypeError, ValueError):
            return None
        # Python's JSON parser accepts NaN/Infinity extensions; JWT NumericDate values
        # must be finite so they cannot accidentally create non-expiring credentials.
        if not math.isfinite(exp_value) or now >= exp_value:
            return None
        nbf = claims.get("nbf")
        if nbf is not None:
            if isinstance(nbf, bool) or not isinstance(nbf, (int, float)):
                return None
            try:
                nbf_value = float(nbf)
            except (OverflowError, TypeError, ValueError):
                return None
            if not math.isfinite(nbf_value) or now < nbf_value:
                return None
        if claims.get("iss") != self.issuer:
            return None
        aud = claims.get("aud")
        if isinstance(aud, list):
            if self.audience not in aud:
                return None
        elif aud != self.audience:
            return None
        if not str(claims.get("sub") or "").strip():
            return None
        return claims


class AuthStore:
    """Thread-safe SQLite-backed API token (static, short-lived, OIDC/JWT) and RBAC registry."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        lock: threading.RLock | None = None,
        production_mode: bool | None = None,
    ) -> None:
        self.conn = conn
        self._lock = lock or threading.RLock()
        self.production_mode: bool = (
            production_mode if production_mode is not None else (os.environ.get("SENTINELCORE_PRODUCTION") == "1")
        )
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
        if self.production_mode:
            # Never provision static bearer tokens in production mode
            return None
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
        if not self.production_mode:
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
                mapped = verifier.map_claims(claims)
                if not mapped:
                    return None
                sub, org_id, role = mapped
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
        if self.production_mode:
            raise PermissionError("Static/local bearer user provisioning is disabled in production mode; configure OIDC IdP roles.")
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
