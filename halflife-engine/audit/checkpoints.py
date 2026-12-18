"""Independent, idempotent checkpoint storage sinks (local file, TLS remote append, & S3 Object Lock)."""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from core.fs_utils import file_lock, fsync_dir
from core.tls_transport import build_client_ssl_context, validate_endpoint_url, validate_ssl_context


class CheckpointConflictError(RuntimeError):
    """Raised when an external sink already holds a conflicting entry_hash for a seq."""


class CheckpointSink:
    """Abstract idempotent sink for externally anchored audit checkpoints."""

    sink_type: str = "base"
    location: str = ""
    is_independent: bool = False

    def append(self, checkpoint: dict[str, Any]) -> None:
        raise NotImplementedError

    def fetch_all(self) -> list[dict[str, Any]]:
        raise NotImplementedError

    def exists(self) -> bool:
        raise NotImplementedError


class FileCheckpointSink(CheckpointSink):
    """Idempotent append-only file sink stored outside DB and config directories."""

    sink_type = "independent-file"

    def __init__(self, path: Path, protected_dirs: tuple[Path, ...] = ()) -> None:
        self.path = path.resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock_path = self.path.with_name(f".{self.path.name}.lock")
        self.location = str(self.path)
        parent = self.path.parent
        self.is_independent = all(parent != d.resolve() for d in protected_dirs)

    def exists(self) -> bool:
        return self.path.exists()

    def _read_unlocked(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        entries = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                entries.append(json.loads(line))
        return entries

    def append(self, checkpoint: dict[str, Any]) -> None:
        seq = int(checkpoint["seq"])
        entry_hash = checkpoint["entry_hash"]
        with file_lock(self.lock_path, exclusive=True):
            for existing in self._read_unlocked():
                if int(existing["seq"]) == seq:
                    if existing["entry_hash"] == entry_hash:
                        return  # Idempotent retry: exact checkpoint already persisted
                    raise CheckpointConflictError(
                        f"Conflicting checkpoint at seq={seq}: existing={existing['entry_hash']} new={entry_hash}"
                    )
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(checkpoint) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            fsync_dir(self.path.parent)

    def fetch_all(self) -> list[dict[str, Any]]:
        with file_lock(self.lock_path, exclusive=False):
            return self._read_unlocked()


class RemoteAppendCheckpointSink(CheckpointSink):
    """Idempotent remote append-only HTTPS/HTTP checkpoint sink with TLS & mTLS support."""

    sink_type = "remote-append-http"
    is_independent = True

    def __init__(
        self,
        url: str,
        auth_token: str | None = None,
        timeout: float = 5.0,
        ca_file: str | Path | None = None,
        client_cert: str | Path | None = None,
        client_key: str | Path | None = None,
        ssl_context: ssl.SSLContext | None = None,
        require_tls: bool = False,
    ) -> None:
        self.url = validate_endpoint_url(url, allow_loopback_http=not require_tls)
        self.location = self.url
        self._auth_token = auth_token
        self._timeout = timeout
        self._ssl_context = validate_ssl_context(ssl_context) or (
            build_client_ssl_context(ca_file=ca_file, client_cert=client_cert, client_key=client_key)
            if self.url.startswith("https://")
            else None
        )

    def _headers(self, json_body: bool = False, idempotency_key: str | None = None) -> dict[str, str]:
        hdrs: dict[str, str] = {}
        if json_body:
            hdrs["Content-Type"] = "application/json"
        if idempotency_key:
            hdrs["Idempotency-Key"] = idempotency_key
        if self._auth_token:
            hdrs["Authorization"] = f"Bearer {self._auth_token}"
        return hdrs

    def exists(self) -> bool:
        try:
            req = urllib.request.Request(self.url, headers=self._headers(), method="GET")
            with urllib.request.urlopen(req, timeout=self._timeout, context=self._ssl_context) as resp:
                return resp.status == 200
        except urllib.error.HTTPError as err:
            err.close()
            return False
        except urllib.error.URLError:
            return False

    def append(self, checkpoint: dict[str, Any]) -> None:
        idem_key = f"{checkpoint['seq']}-{checkpoint['entry_hash']}"
        data = json.dumps(checkpoint).encode("utf-8")
        req = urllib.request.Request(
            self.url,
            data=data,
            headers=self._headers(json_body=True, idempotency_key=idem_key),
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout, context=self._ssl_context) as resp:
                if resp.status not in (200, 201, 204):
                    raise RuntimeError(f"Remote checkpoint sink returned HTTP {resp.status}")
        except urllib.error.HTTPError as err:
            code = err.code
            err.close()
            if code == 409:
                # Verify if the conflict is an idempotent duplicate or a true hash mismatch
                for existing in self.fetch_all():
                    if int(existing["seq"]) == int(checkpoint["seq"]):
                        if existing["entry_hash"] == checkpoint["entry_hash"]:
                            return
                        raise CheckpointConflictError(f"Remote checkpoint hash mismatch at seq={checkpoint['seq']}") from None
            raise RuntimeError(f"Remote checkpoint sink returned HTTP {code}") from None

    def fetch_all(self) -> list[dict[str, Any]]:
        req = urllib.request.Request(self.url, headers=self._headers(), method="GET")
        with urllib.request.urlopen(req, timeout=self._timeout, context=self._ssl_context) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            if isinstance(payload, list):
                return payload
            return list(payload.get("checkpoints", []))


def _sigv4_sign_headers(
    method: str,
    url: str,
    headers: dict[str, str],
    payload: bytes,
    access_key: str,
    secret_key: str,
    region: str,
    service: str = "s3",
) -> dict[str, str]:
    """Compute AWS Signature Version 4 headers without external SDK dependencies."""
    parsed = urllib.parse.urlparse(url)
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(payload).hexdigest()

    canonical_hdrs = {k.lower(): " ".join(v.strip().split()) for k, v in headers.items()}
    canonical_hdrs["host"] = parsed.netloc
    canonical_hdrs["x-amz-date"] = amz_date
    canonical_hdrs["x-amz-content-sha256"] = payload_hash

    signed_keys = sorted(canonical_hdrs.keys())
    canonical_header_str = "".join(f"{k}:{canonical_hdrs[k]}\n" for k in signed_keys)
    signed_headers = ";".join(signed_keys)

    qs_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    qs_pairs.sort()
    canonical_qs = "&".join(
        f"{urllib.parse.quote(k, safe='~')}={urllib.parse.quote(v, safe='~')}"
        for k, v in qs_pairs
    )
    canonical_uri = urllib.parse.quote(parsed.path or "/", safe="/~")

    canonical_request = "\n".join(
        [method.upper(), canonical_uri, canonical_qs, canonical_header_str, signed_headers, payload_hash]
    )
    scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        ["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()]
    )

    def _hmac_sha256(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    out = dict(headers)
    out["x-amz-date"] = amz_date
    out["x-amz-content-sha256"] = payload_hash
    out["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
    return out


class S3ObjectLockCheckpointSink(CheckpointSink):
    """Amazon S3 / S3-compatible Object Lock WORM checkpoint sink with SigV4 & TLS enforcement."""

    sink_type = "s3-object-lock"
    is_independent = True

    def __init__(
        self,
        endpoint_url: str,
        bucket: str,
        access_key: str,
        secret_key: str,
        prefix: str = "sentinelcore/checkpoints/",
        region: str = "us-east-1",
        lock_mode: str = "COMPLIANCE",
        retention_days: int = 365,
        timeout: float = 5.0,
        ca_file: str | Path | None = None,
        client_cert: str | Path | None = None,
        client_key: str | Path | None = None,
        ssl_context: ssl.SSLContext | None = None,
        require_tls: bool = True,
    ) -> None:
        if lock_mode not in ("COMPLIANCE", "GOVERNANCE"):
            raise ValueError("lock_mode must be COMPLIANCE or GOVERNANCE")
        if retention_days < 1:
            raise ValueError("retention_days must be >= 1")
        self.endpoint_url = validate_endpoint_url(endpoint_url, allow_loopback_http=not require_tls)
        self.bucket = bucket.strip("/")
        self.prefix = prefix.lstrip("/")
        if self.prefix and not self.prefix.endswith("/"):
            self.prefix += "/"
        self.region = region
        self.lock_mode = lock_mode
        self.retention_days = retention_days
        self._access_key = access_key
        self._secret_key = secret_key
        self._timeout = timeout
        self._ssl_context = validate_ssl_context(ssl_context) or (
            build_client_ssl_context(ca_file=ca_file, client_cert=client_cert, client_key=client_key)
            if self.endpoint_url.startswith("https://")
            else None
        )
        self.location = f"{self.endpoint_url}/{self.bucket}/{self.prefix}"

    def _object_key(self, seq: int) -> str:
        return f"{self.prefix}seq_{seq:012d}.json"

    def _request(self, method: str, path_and_query: str, headers: dict[str, str], body: bytes = b"") -> bytes:
        url = f"{self.endpoint_url}{path_and_query}"
        signed = _sigv4_sign_headers(
            method, url, headers, body, self._access_key, self._secret_key, self.region
        )
        req = urllib.request.Request(url, data=body if body else None, headers=signed, method=method)
        with urllib.request.urlopen(req, timeout=self._timeout, context=self._ssl_context) as resp:
            return resp.read()

    def exists(self) -> bool:
        try:
            self._request("GET", f"/{self.bucket}?list-type=2&prefix={urllib.parse.quote(self.prefix, safe='~')}", {})
            return True
        except (urllib.error.HTTPError, urllib.error.URLError):
            return False

    def append(self, checkpoint: dict[str, Any]) -> None:
        seq = int(checkpoint["seq"])
        key = self._object_key(seq)
        data = json.dumps(checkpoint, sort_keys=True).encode("utf-8")
        content_md5 = base64.b64encode(hashlib.md5(data).digest()).decode("ascii")
        retain_until = (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=self.retention_days)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        hdrs = {
            "Content-Type": "application/json",
            "Content-MD5": content_md5,
            "x-amz-object-lock-mode": self.lock_mode,
            "x-amz-object-lock-retain-until-date": retain_until,
            "If-None-Match": "*",
        }
        try:
            self._request("PUT", f"/{self.bucket}/{key}", hdrs, body=data)
        except urllib.error.HTTPError as err:
            code = err.code
            err.close()
            if code in (403, 409, 412):
                existing = self._get_object(key)
                if existing and existing.get("entry_hash") == checkpoint["entry_hash"]:
                    return
                raise CheckpointConflictError(
                    f"S3 Object Lock rejected overwrite for key={key} (HTTP {code})"
                ) from None
            raise RuntimeError(f"S3 Object Lock PutObject returned HTTP {code}") from None

    def _get_object(self, key: str) -> dict[str, Any] | None:
        try:
            raw = self._request("GET", f"/{self.bucket}/{key}", {})
            return json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as err:
            err.close()
            return None

    def fetch_all(self) -> list[dict[str, Any]]:
        xml_bytes = self._request(
            "GET",
            f"/{self.bucket}?list-type=2&prefix={urllib.parse.quote(self.prefix, safe='~')}",
            {},
        )
        root = ET.fromstring(xml_bytes.decode("utf-8"))
        ns = ""
        if root.tag.startswith("{"):
            ns = root.tag[: root.tag.index("}") + 1]
        keys = [el.text for el in root.findall(f".//{ns}Key") if el.text]
        out: list[dict[str, Any]] = []
        for k in sorted(keys):
            obj = self._get_object(k)
            if obj is not None:
                out.append(obj)
        return sorted(out, key=lambda c: int(c["seq"]))
