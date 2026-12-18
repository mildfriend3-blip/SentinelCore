# HalfLifeFS Cryptographic Design

## 1. Envelope Encryption Architecture

HalfLifeFS protects every logical record using two-layer envelope encryption in [`halflife-engine/core/engine.py`](../halflife-engine/core/engine.py):

1. **Per-Record Data Encryption Key (DEK):** Each record generates a fresh 256-bit random AES key wrapped and unwrapped independently of payload data.
2. **Payload AEAD (`AES-256-GCM` & Nonce Discipline):** Record bytes are encrypted under the per-record DEK with fresh 96-bit `os.urandom(12)` nonces and associated authenticated data (AAD) binding `record_id` and `policy_id`. Per-record DEKs bound random-nonce reuse well below NIST SP 800-38D limits (`<= 1` payload encryption per DEK; KEK wrapping rotates via `rotate_kek()`). Any bit flip in ciphertext, nonce, `record_id`, or `policy_id` fails authentication (`InvalidTag`).
3. **HKDF Domain Separation:** When using a local/dev master secret, the payload KEK and audit-ledger HMAC key are domain-separated via HKDF rather than reusing raw key bytes (`SENTINELCORE_AUDIT_KEY` separated in audit signing).

## 2. Key Custody Modes (`KeyProvider`)

Implemented in [`halflife-engine/encryption/key_provider.py`](../halflife-engine/encryption/key_provider.py) and [`halflife-engine/encryption/kms.py`](../halflife-engine/encryption/kms.py):

| Mode | Configuration | KEK Resident in Python Process? | Allowed in `SENTINELCORE_PRODUCTION=1`? |
| --- | --- | --- | --- |
| HashiCorp Vault Transit | `VAULT_ADDR` / `SENTINELCORE_VAULT_ADDR` (`https://`) | No (`_kek == b""`) | **Yes** |
| External HTTP KMS | `SENTINELCORE_KMS_URL` (`https://`) | No (`_kek == b""`) | **Yes** (TLS enforced via `require_tls=True`) |
| Explicit / Env Master Key | `SENTINELCORE_MASTER_KEY` | Yes | **Blocked (`PermissionError`)** |
| External Local Keyfile | `SENTINELCORE_KEY_PATH` (`0600`) | Yes | **Blocked (`PermissionError`)** |
| Co-located `.master.key` | Fallback next to SQLite | Yes (`co_located_with_db=True`) | **Blocked (`PermissionError`)** |

Non-loopback HTTP URLs without TLS are rejected by `tls_transport.py`.

## 3. Zero-Downtime Resumable KEK Rotation (`rotate_kek`)

1. Records track their `kek_version` alongside `wrapped_dek` and `wrap_nonce`.
2. `rotate_kek()` transitions state via persisted `kek_rotations` table checkpoints, re-wrapping each active record DEK under the target key version **without** decrypting or re-encrypting stored payloads.
3. Interrupted rotations (including child `os._exit(137)`, DB write errors, audit sink outages, or transient KMS unavailability) resume cleanly using `previous_key_providers` fallback unwrapping and leave destroyed records permanently undecryptable.

## 4. Audit Ledger Authentication & Checkpointing

- [`halflife-engine/audit/ledger.py`](../halflife-engine/audit/ledger.py) links every mutation into an append-only SHA-256 hash chain signed with HMAC-SHA256.
- `checkpoint_outbox` records `(seq, entry_hash)` inside the same SQLite transaction before shipping to `FileCheckpointSink`, `RemoteAppendCheckpointSink`, or `S3ObjectLockCheckpointSink`.
- `S3ObjectLockCheckpointSink` signs requests with AWS SigV4 SHA-256 and sets `x-amz-object-lock-mode` (`COMPLIANCE` / `GOVERNANCE`) and `x-amz-object-lock-retain-until-date`.
