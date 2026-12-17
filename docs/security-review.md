# SentinelCore v2.0.0 Release-Candidate Security Review: Authentication, Key Custody & Deployment

This document reviews SentinelCore's security boundaries across authentication, cryptographic key custody, audit checkpoint durability, and deployment topology, distinguishing **verified controls** from **known operational gaps**.

---

## 0. v2.0.0 Candidate Update — JWKS Egress

The release-candidate branch replaces hostname-based JWKS fetching with fail-closed DNS resolution and IP-pinned TCP connections. Every resolved address is validated; mixed public/private answers and DNS failures are rejected. HTTPS continues to validate the original hostname through SNI and certificate verification. Redirects are rejected, response bodies remain bounded, and TLS is explicitly restricted to TLS 1.2 or newer. Eleven focused regression tests are included in CI.

This is a code-level hardening change, not an independent security audit. The complete CI result for the candidate and all external production gates must be reviewed before final release.

## 1. Control Center Authentication, Authorization & Multi-Tenant Isolation

- **Verified Controls:** Bearer token authentication (`AuthStore`) with `production_mode=True` (`SENTINELCORE_PRODUCTION=1`) disabling static and bootstrap tokens, short-lived token expiration (`ttl_seconds`), strict stateless OIDC/JWT validation (`RS256`, RFC 7518 64-byte `R||S` -> DER `ES256`, and `HS256` with SSRF/redirect/256KB-capped `validate_jwks_url()`, **mandatory** `issuer`/`audience`/`sub`/`exp`/`nbf`/`kid`/JWK `kty`+`alg`/`accepted_algs` policy checks, duplicate-`kid` & `>16KB` token rejection, live JWKS key rollover, and explicit `role_map`/`org_map` claim mapping), `SlidingWindowRateLimiter` (`429 RATE_LIMITED`), `redact_sensitive_text()`, `.is_relative_to()` static path traversal guard, explicit user & JWT `jti` revocation (`POST /api/users/revoke`), spoofed header immunity (`X-Role`/`X-Org-Id`), RBAC roles, adversarial-tested cross-tenant `org_id` isolation (`test_api.py`), strict CORS allowlisting, and `413 Payload Too Large` limits.
- **Remaining Operational Gaps:** Configure your production OIDC IdP & short TTLs via [docs/production-deployment.md](production-deployment.md); terminate TLS in front of `backend/server.py` with `deploy/Caddyfile`.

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
- **Disaster-Recovery Drill:** Executed automatically by `scripts/backup_restore_drill.py` (`RPO=0` committed events, `RTO<=10s` measured recovery, corrupted backup rejection, and pre-erasure snapshot scope boundary; see [docs/disaster-recovery.md](disaster-recovery.md)).

### Explicit Boundaries
- **Local Checkpoints Are Not WORM:** `fcntl.flock` prevents concurrent write races; a root/host attacker with filesystem write access can still alter local files.
- **Reference Remote Server Scope:** `kms.py` (`start_reference_kms_server`) and `remote_server.py` (`start_reference_checkpoint_server`, `start_reference_s3_object_lock_server`) are loopback reference/verification daemons with optional TLS/mTLS support (`tls_transport.py`); production deployments should connect `VaultTransitKeyProvider` and `S3ObjectLockCheckpointSink` to real managed Vault clusters and AWS S3 Object-Lock buckets.

---

## 4. Deployment Security Posture

- **No Built-In TLS:** `backend/server.py` serves plain HTTP on `127.0.0.1:8080` by default and **refuses** non-loopback binds unless `SENTINELCORE_TLS_TERMINATED=1` acknowledges an external TLS reverse proxy.
- **Reverse Proxy Template:** `deploy/Caddyfile` configures HTTPS termination, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY`.
- **MirageCC Positioning:** SentinelCore is positioned accurately as a **cryptographic data-retention and tamper-evident audit platform paired with an experimental LLVM-based code-transformation research engine**, **not** an unbreakable anti-reverse-engineering product.
- **TLS-Enforced External KMS & HashiCorp Vault Transit (`halflife-engine/encryption/kms.py`):** Both `HttpKmsKeyProvider` and `VaultTransitKeyProvider` enforce `https://` for non-loopback endpoints (`tls_transport.validate_endpoint_url`) with TLS >= 1.2 CA/mTLS verification (`ca_file`, `client_cert`, `client_key`), keeping master KEK bytes out of `HalfLifeEngine` (`_kek == b""`) and enforcing immediate global revocation (`/v1/revoke`).
- **AWS SigV4 S3 Object-Lock Sink (`halflife-engine/audit/checkpoints.py`) & Reference WORM:** `S3ObjectLockCheckpointSink` signs `PutObject`/`GetObject` requests with AWS SigV4 SHA-256 and sets `x-amz-object-lock-mode: COMPLIANCE|GOVERNANCE` + `x-amz-object-lock-retain-until-date` over enforced TLS — tested in CI (`ubuntu-latest`) both against a standalone HTTPS `moto_server` S3 Object-Lock endpoint (cross-checked via AWS `boto3` SDK retention & `403` `delete_object` denial) and locally against `start_reference_s3_object_lock_server` on loopback. Live AWS account testing (`.github/workflows/aws-cloud-integration.yml` via `workflow_dispatch`) has **not yet been executed** against an external AWS account because no AWS credentials (`AWS_ROLE_ARN`) or test bucket are provisioned in repository secrets. Similarly, `VaultTransitKeyProvider` is tested in CI over HTTPS TLS (`ca_file`) against upstream HashiCorp `vault 1.18.3` (`vault server -dev -dev-tls` with `derived=true`). Resumable `rotate_kek()` recovery after partial rewrapping failure, restart during half-rotated state, post-rotation hot SQLite backup/restore, and failed+resumed audit verification are tested in `test_kms_and_worm.py`.
- **Provenance Verification:** Independent users can follow [docs/verification-package.md](verification-package.md) or run `./scripts/verify_release.sh` to verify local Ed25519 manifests, doc consistency, the full test suite, and GitHub OIDC Sigstore attestations (`gh attestation verify ... --repo mildfriend3-blip/SentinelCore`).
- **External Review Gaps Remaining:** Production adoption still requires executing `.github/workflows/aws-cloud-integration.yml` against a dedicated live AWS S3 Object Lock test bucket, connecting `VaultTransitKeyProvider` to live HA enterprise clusters, external TLS reverse-proxy termination in front of `backend/server.py`, independent third-party security review of key custody & tenant isolation, and multi-region failover.
