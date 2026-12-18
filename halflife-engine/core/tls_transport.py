"""Shared URL/TLS enforcement and mTLS certificate helpers for HalfLifeFS external services."""

from __future__ import annotations

import datetime
import ipaddress
import os
import ssl
from pathlib import Path
from urllib.parse import urlparse

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def is_loopback_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    return hostname.strip("[]").lower() in LOOPBACK_HOSTS


def validate_endpoint_url(
    url: str,
    *,
    allow_loopback_http: bool = True,
    env_override: str = "SENTINELCORE_ALLOW_INSECURE_HTTP",
) -> str:
    """Enforce HTTPS for remote endpoints; permit plain HTTP only on loopback unless require_tls=True or production mode."""
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http") or not parsed.netloc or not parsed.hostname:
        raise ValueError(f"Invalid endpoint URL '{url}': expected https:// or http:// URL with host")

    is_prod = os.environ.get("SENTINELCORE_PRODUCTION") == "1"
    if scheme == "http":
        if is_prod:
            raise ValueError(
                f"TLS required in production mode for endpoint '{url}' (plain http:// cannot be overridden)."
            )
        # A development override may relax the non-loopback policy, but it must never
        # override a caller's explicit require_tls=True / allow_loopback_http=False.
        if not allow_loopback_http:
            raise ValueError(
                f"TLS required for endpoint '{url}' (require_tls=True rejected plain http://)."
            )
        if not is_loopback_host(parsed.hostname) and os.environ.get(env_override) != "1":
            raise ValueError(
                f"Refusing insecure http:// transport for non-loopback endpoint '{url}'. "
                f"Configure https:// (recommended) or set {env_override}=1 for local development."
            )
    return url.strip().rstrip("/")


def validate_ssl_context(ctx: ssl.SSLContext | None) -> ssl.SSLContext | None:
    """Reject insecure caller-supplied SSLContext configurations (disabled cert/hostname checks or weak TLS)."""
    if ctx is None:
        return None
    if ctx.verify_mode != ssl.CERT_REQUIRED:
        raise ValueError("Insecure SSLContext rejected: verify_mode must be CERT_REQUIRED")
    if not ctx.check_hostname:
        raise ValueError("Insecure SSLContext rejected: check_hostname must be True")
    if ctx.minimum_version != ssl.TLSVersion.MINIMUM_SUPPORTED and ctx.minimum_version < ssl.TLSVersion.TLSv1_2:
        raise ValueError("Insecure SSLContext rejected: minimum_version must be >= TLSv1.2")
    return ctx


def build_client_ssl_context(
    ca_file: str | Path | None = None,
    client_cert: str | Path | None = None,
    client_key: str | Path | None = None,
) -> ssl.SSLContext:
    """Create a strict TLS >=1.2 client SSLContext with CA verification and optional mTLS client cert."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if ca_file:
        ctx.load_verify_locations(cafile=str(ca_file))
    else:
        ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if client_cert:
        ctx.load_cert_chain(
            certfile=str(client_cert),
            keyfile=str(client_key) if client_key else None,
        )
    return ctx


def build_server_ssl_context(
    cert_file: str | Path,
    key_file: str | Path,
    client_ca_file: str | Path | None = None,
) -> ssl.SSLContext:
    """Create a strict TLS >=1.2 server SSLContext, optionally enforcing mTLS client certificates."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    if client_ca_file:
        ctx.load_verify_locations(cafile=str(client_ca_file))
        ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def generate_ephemeral_loopback_cert(
    out_dir: Path,
    prefix: str = "loopback",
) -> tuple[Path, Path]:
    """Generate a self-signed ECDSA P-256 certificate valid for 127.0.0.1 and localhost (testing/dev)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    out_dir.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SentinelCore Loopback Verification"),
            x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1"),
        ]
    )
    san = x509.SubjectAlternativeName(
        [
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(san, critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )

    cert_path = out_dir / f"{prefix}_cert.pem"
    key_path = out_dir / f"{prefix}_key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return cert_path, key_path
