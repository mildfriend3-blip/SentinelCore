"""Externalized Master Key Management (KeyProvider) for HalfLifeFS."""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from encryption.crypto import KEY_SIZE_BYTES, decrypt_bytes, encrypt_bytes, generate_key


def _parse_key_material(raw: str) -> bytes:
    cleaned = raw.strip()
    if len(cleaned) == 64:
        try:
            key = bytes.fromhex(cleaned)
            if len(key) == KEY_SIZE_BYTES:
                return key
        except ValueError:
            pass
    decoded = base64.b64decode(cleaned)
    if len(decoded) != KEY_SIZE_BYTES:
        raise ValueError(f"Master key must decode to {KEY_SIZE_BYTES} bytes")
    return decoded


@dataclass
class KeyProviderInfo:
    provider_type: str
    location: str
    co_located_with_db: bool


class KeyProvider:
    """Provides the Key Encryption Key (KEK) and derived subkeys."""

    def __init__(self, master_key: bytes, info: KeyProviderInfo) -> None:
        if len(master_key) != KEY_SIZE_BYTES:
            raise ValueError(f"Expected {KEY_SIZE_BYTES}-byte master key")
        self._master_key = master_key
        self.info = info

    def derive_subkey(self, purpose: str, context: bytes = b"") -> bytes:
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=KEY_SIZE_BYTES,
            salt=b"sentinelcore:hkdf:v2",
            info=purpose.encode("utf-8") + b":" + context,
        )
        return hkdf.derive(self._master_key)

    @property
    def kek(self) -> bytes:
        return self.derive_subkey("kek", b"primary")

    @property
    def audit_signing_key(self) -> bytes:
        env_audit = os.environ.get("SENTINELCORE_AUDIT_KEY")
        if env_audit:
            return _parse_key_material(env_audit)
        return self.derive_subkey("audit-hmac", b"checkpoints")

    def wrap_dek(self, dek: bytes, aad: bytes) -> tuple[bytes, bytes]:
        """Envelope-wrap a DEK using the KEK; subclasses may delegate to an external KMS."""
        blob = encrypt_bytes(self.kek, dek, aad=aad)
        return blob.nonce, blob.ciphertext

    def unwrap_dek(self, wrap_nonce: bytes, wrapped_dek: bytes, aad: bytes) -> bytes:
        """Unwrap a DEK using the KEK; raises InvalidTag/ValueError on tamper or zeroed key."""
        return decrypt_bytes(self.kek, wrap_nonce, wrapped_dek, aad=aad)


def resolve_key_provider(
    base_dir: Path,
    explicit_master_key: bytes | None = None,
    production_mode: bool | None = None,
) -> KeyProvider:
    """Resolve KEK from Vault Transit, TLS KMS, or (dev-only) env/file/local fallback."""
    is_prod = production_mode if production_mode is not None else (os.environ.get("SENTINELCORE_PRODUCTION") == "1")
    if is_prod and (
        explicit_master_key is not None
        or os.environ.get("SENTINELCORE_MASTER_KEY")
        or os.environ.get("SENTINELCORE_KEY_PATH")
    ):
        raise PermissionError(
            "SENTINELCORE_PRODUCTION=1 forbids explicit_master_key, SENTINELCORE_MASTER_KEY, and SENTINELCORE_KEY_PATH."
        )

    vault_addr = os.environ.get("SENTINELCORE_VAULT_ADDR") or os.environ.get("VAULT_ADDR")
    vault_token = os.environ.get("SENTINELCORE_VAULT_TOKEN") or os.environ.get("VAULT_TOKEN")
    if vault_addr and vault_token:
        from encryption.kms import VaultTransitKeyProvider

        return VaultTransitKeyProvider(
            vault_addr=vault_addr,
            vault_token=vault_token,
            key_name=os.environ.get("SENTINELCORE_VAULT_KEY", "halflifefs-kek"),
            mount_point=os.environ.get("SENTINELCORE_VAULT_MOUNT", "transit"),
            namespace=os.environ.get("VAULT_NAMESPACE"),
            audit_key_hex=os.environ.get("SENTINELCORE_AUDIT_KEY"),
            ca_file=os.environ.get("SENTINELCORE_KMS_CA") or os.environ.get("VAULT_CACERT"),
            client_cert=os.environ.get("VAULT_CLIENT_CERT"),
            client_key=os.environ.get("VAULT_CLIENT_KEY"),
        )

    kms_url = os.environ.get("SENTINELCORE_KMS_URL")
    if kms_url:
        from encryption.kms import HttpKmsKeyProvider

        return HttpKmsKeyProvider(
            kms_url=kms_url,
            auth_token=os.environ.get("SENTINELCORE_KMS_TOKEN", ""),
            audit_key_hex=os.environ.get("SENTINELCORE_AUDIT_KEY"),
            ca_file=os.environ.get("SENTINELCORE_KMS_CA"),
            client_cert=os.environ.get("SENTINELCORE_KMS_CLIENT_CERT"),
            client_key=os.environ.get("SENTINELCORE_KMS_CLIENT_KEY"),
            require_tls=is_prod or (os.environ.get("SENTINELCORE_REQUIRE_TLS") == "1"),
        )

    if is_prod:
        raise PermissionError(
            "SENTINELCORE_PRODUCTION=1 disables local/env master-key fallbacks; configure external Vault Transit or TLS KMS."
        )

    if explicit_master_key is not None:
        return KeyProvider(
            explicit_master_key,
            KeyProviderInfo("explicit-memory", "in-memory", co_located_with_db=False),
        )

    env_key = os.environ.get("SENTINELCORE_MASTER_KEY")
    if env_key:
        return KeyProvider(
            _parse_key_material(env_key),
            KeyProviderInfo("env", "SENTINELCORE_MASTER_KEY", co_located_with_db=False),
        )

    ext_path_str = os.environ.get("SENTINELCORE_KEY_PATH")
    if ext_path_str:
        ext_path = Path(ext_path_str).expanduser().resolve()
        ext_path.parent.mkdir(parents=True, exist_ok=True)
        if ext_path.exists():
            key = ext_path.read_bytes()
        else:
            key = generate_key()
            ext_path.write_bytes(key)
            try:
                os.chmod(ext_path, 0o600)
            except OSError:
                pass
        co_located = ext_path.parent == base_dir.resolve()
        return KeyProvider(
            key,
            KeyProviderInfo("external-file", str(ext_path), co_located_with_db=co_located),
        )

    # Local dev fallback (explicitly flagged in security status)
    dev_key_path = base_dir / ".master.key"
    if dev_key_path.exists():
        key = dev_key_path.read_bytes()
    else:
        key = generate_key()
        dev_key_path.write_bytes(key)
        try:
            os.chmod(dev_key_path, 0o600)
        except OSError:
            pass
    return KeyProvider(
        key,
        KeyProviderInfo("local-dev-file", str(dev_key_path), co_located_with_db=True),
    )
