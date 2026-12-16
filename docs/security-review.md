# SentinelCore v1.2 Security Review: Authentication, Key Custody & Deployment

This document reviews SentinelCore's security boundaries across authentication, cryptographic key custody, audit checkpoint durability, and deployment topology, distinguishing **verified controls** from **known operational gaps**.

---

## 1. Control Center Authentication, Authorization & Multi-Tenant Isolation

### Verified Controls
- **Default-Deny API Routes:** All `/api/*` endpoints in `backend/server.py` (except `/api/health`) require a `Bearer <token>` header validated via `AuthStore`.
- **RBAC Role Matrix:** Roles (`reader`, `operator`, `auditor`, `admin`) separate record inspection (`records:read`), record lifecycle/erasure (`records:write`), and compliance/audit verification (`audit:read`, `admin:tokens`).
- **Tenant Isolation (`org_id`):** Every tenant-sensitive operation (`/api/records`, `/api/records/<id>`, `/api/records/<id>/erase`, `/api/audit`, `/api/audit/verify`, `/api/reports/export`, `/api/sweep`) scopes queries and chain verification strictly by the authenticated caller's `org_id` (or explicit `org_id` only for cross-org admin tokens), verified in `backend/test_api.py`.
- **Server-Derived Identity & Boundary Checks:** Audit actors are derived from the authenticated token identity rather than caller-supplied JSON fields; strict CORS origin allowlisting (`SENTINELCORE_CORS_ORIGINS`) and `413 Payload Too Large` limits prevent arbitrary cross-origin calls and unbounded JSON buffering.

### Remaining Operational Gaps
- **Token Management Lifecycle:** Default tokens are loaded from environment/JSON configuration rather than an external OIDC/SSO IdP. Production use requires rotating static Bearer tokens regularly and issuing short-lived org-scoped tokens.

---

## 2. Cryptographic Key Custody & Erasure Guarantees

### Verified Controls
- **Per-Record DEKs & KEK Separation:** Each record is encrypted with a unique 256-bit random AES-256-GCM DEK (`aad = record_id || policy_id`), wrapped by a master KEK (`SENTINELCORE_MASTER_KEY`) with HKDF-separated audit signing (`SENTINELCORE_AUDIT_KEY`).
- **Idempotent Persistent Key Init:** `scripts/init_keys.py` generates keys **once** into `~/.config/sentinelcore/sentinelcore.env` (`0600`) outside `data/`, preventing accidental key regeneration across restarts.
- **Verified Cryptographic Erasure:** `destroy_record_key()` executes under `PRAGMA secure_delete = ON` (overwriting freed SQLite B-tree pages), zeroes `wrap_nonce` and `wrapped_dek`, and asserts `InvalidTag` on unwrap via `verify_deletion()`.

### Explicit Boundaries
- **Pre-Erasure Snapshot Vulnerability:** Deleting a DEK cannot retroactively invalidate a full VM/disk snapshot captured *before* erasure if the attacker also obtains `SENTINELCORE_MASTER_KEY`.
- **Local-Dev Fallback Warning:** If neither `SENTINELCORE_MASTER_KEY` nor `SENTINELCORE_KEY_PATH` is set, HalfLifeFS falls back to a `.master.key` file (`0600`) co-located with SQLite and flags `co_located_with_db: true`.
- **Python Memory Lifetimes:** `secure_zero()` wipes mutable `bytearray` buffers, whereas Python immutable `bytes` and OS page caches are reclaimed asynchronously by GC/kernel page reuse.
- **Symmetric HSM/KMS Gap:** Envelope wrapping uses a local environment/file KEK rather than cloud KMS/HSM hardware non-exportable keys.

---

## 3. Audit Ledger & Remote Checkpoint Persistence

### Verified Controls
- **Crash-Safe Outbox Reconciliation:** Audit events write to `audit_events` and `checkpoint_outbox` inside one SQLite transaction before external shipping (`FileCheckpointSink` or `RemoteAppendCheckpointSink`), verified under real child `os._exit(137)` crash-injection (`test_crash_subprocess.py`).
- **Cross-Process File Durability:** `FileCheckpointSink` coordinates parallel OS writers with `fcntl.flock`, calls `os.fsync()` on both files and parent directories, and raises `DirectorySyncError` explicitly on sync failure (`test_halflife.py`).
- **SQLite WAL Remote Reference Server & Hot Backup/Restore:** `IdempotentCheckpointStore` (`WAL`, `synchronous = FULL`) enforces constant-time `hmac.compare_digest` Bearer auth (`401`), `413` payload limits, `Idempotency-Key` deduplication (`200`), hash-conflict rejection (`409`), online `sqlite3.Connection.backup()` (`POST /checkpoints/backup`) with SHA-256 checksum verification, HTTP `503` recovery convergence (`test_remote_resilience.py`), and `8`-thread / `6`-process concurrency stress (`test_stress_concurrency.py`).
- **Disaster-Recovery Drill:** Executed automatically by `scripts/backup_restore_drill.py`.

### Explicit Boundaries
- **Local Checkpoints Are Not WORM:** `fcntl.flock` prevents concurrent write races; a root/host attacker with filesystem write access can still alter local files.
- **Reference Remote Server Scope:** `remote_server.py` demonstrates SQLite persistence, backup/restore, auth, and idempotency on a single host; multi-region consensus / WORM Object-Lock storage is out of prototype scope.

---

## 4. Deployment Security Posture

- **No Built-In TLS:** `backend/server.py` serves plain HTTP on `127.0.0.1:8080` by default and **refuses** non-loopback binds unless `SENTINELCORE_TLS_TERMINATED=1` acknowledges an external TLS reverse proxy.
- **Reverse Proxy Template:** `deploy/Caddyfile` configures HTTPS termination, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY`.
- **MirageCC Positioning:** SentinelCore is positioned accurately as a **cryptographic data-retention and tamper-evident audit platform paired with an experimental LLVM-based code-transformation research engine**, **not** an unbreakable anti-reverse-engineering product.
- **External KMS Option (`halflife-engine/encryption/kms.py`):** `HttpKmsKeyProvider` (activated via `SENTINELCORE_KMS_URL` + `SENTINELCORE_KMS_TOKEN` or `key_provider=...`) delegates DEK wrap/unwrap RPCs to an external KMS HTTP daemon (`start_reference_kms_server`), keeping master KEK bytes out of `HalfLifeEngine` (`_kek == b""`) and enforcing immediate global revocation (`/v1/revoke`).
- **WORM Object-Lock Simulation:** Setting `worm_retention_seconds > 0` on `IdempotentCheckpointStore` rejects `DELETE`/`PUT` mutations with HTTP `403`.
- **Provenance Verification:** CI benchmark bundles carry GitHub OIDC Sigstore attestations (`gh attestation verify ... --repo mildfriend3-blip/SentinelCore`) in addition to local Ed25519 integrity manifests.
- **External Review Gaps Remaining:** Production adoption still requires an enterprise KMS/HSM (e.g., AWS KMS / HashiCorp Vault beyond the Python reference server), managed cloud WORM/Object-Lock storage, external TLS reverse proxy termination, independent third-party security review of key custody & tenant isolation, and multi-region failover.
