"""AES-256-GCM authenticated encryption and key-wrapping primitives for HalfLifeFS."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_SIZE_BYTES = 32
NONCE_SIZE_BYTES = 12


@dataclass(frozen=True)
class EncryptedBlob:
    """Container for a nonce and AES-256-GCM ciphertext+tag."""

    nonce: bytes
    ciphertext: bytes


def generate_key() -> bytes:
    """Return a cryptographically random 256-bit key."""
    return os.urandom(KEY_SIZE_BYTES)


def sha256_hex(data: bytes) -> str:
    """Return lowercase SHA-256 hex digest of data."""
    return hashlib.sha256(data).hexdigest()


def encrypt_bytes(key: bytes, plaintext: bytes, aad: bytes = b"") -> EncryptedBlob:
    """Encrypt plaintext with AES-256-GCM using a fresh 96-bit random nonce."""
    if len(key) != KEY_SIZE_BYTES:
        raise ValueError(f"Expected {KEY_SIZE_BYTES}-byte key, got {len(key)}")
    nonce = os.urandom(NONCE_SIZE_BYTES)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return EncryptedBlob(nonce=nonce, ciphertext=ciphertext)


def decrypt_bytes(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    """Decrypt and authenticate AES-256-GCM ciphertext; raises InvalidTag on tamper."""
    if len(key) != KEY_SIZE_BYTES:
        raise ValueError(f"Expected {KEY_SIZE_BYTES}-byte key, got {len(key)}")
    if len(nonce) != NONCE_SIZE_BYTES:
        raise ValueError(f"Expected {NONCE_SIZE_BYTES}-byte nonce, got {len(nonce)}")
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


def secure_zero(buf: bytearray) -> None:
    """Overwrite a mutable bytearray in place with zeros."""
    for i in range(len(buf)):
        buf[i] = 0
