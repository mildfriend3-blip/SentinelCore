# SentinelCore v1.2 Threat Model & Honest Limitations

SentinelCore follows a strict evidence-first rule: **no security guarantee is claimed without empirical testing and explicit boundary documentation.** See also [docs/security-review.md](security-review.md).

## HalfLifeFS Threat Model
### What it mitigates
- **Post-expiry local key access & external KMS isolation**: Destroying a record's DEK scrubs `wrap_nonce` and `wrapped_dek` in SQLite with `PRAGMA secure_delete = ON` and verifies unwrap failure (`InvalidTag`). Under `HttpKmsKeyProvider` (`SENTINELCORE_KMS_URL`), the master KEK resides strictly outside the database process, and global KMS revocation blocks all future unwraps (`test_kms_and_worm.py`).
- **Ciphertext or metadata tampering**: AES-256-GCM authentication tags + AAD (`record_id`, `policy_id`) detect bit-flips or record swapping.
- **Database-only audit history rewrites, cross-process races & abrupt crashes**: Audit events are SHA-256 hash-chained, HMAC-SHA256 signed (`SENTINELCORE_AUDIT_KEY`), and committed locally before idempotent `(seq, entry_hash)` anchoring via `CheckpointSink`. `FileCheckpointSink` uses cross-process `fcntl.flock` locking, `os.fsync()`, and raises `DirectorySyncError`. `RemoteAppendCheckpointSink` is tested against `IdempotentCheckpointStore` surviving restarts with constant-time Bearer auth (`401`), `413` limits, `409` conflict rejection, WORM Object-Lock retention rejecting `DELETE`/`PUT` (`403`), online SQLite hot backup/restore, `503` recovery, and `resync_missing_checkpoints()` disaster drills.
- **Multi-tenant & API boundary enforcement**: All `/api/*` endpoints (except `/api/health`) require Bearer token authentication, RBAC permission checks, strict `org_id` scoping across records, audit events, org-scoped chain metadata, and expiry sweeps, strict CORS allowlisting, request-size limits (`413`), and server-derived audit actors.
- **Concurrent & multi-process database access**: `HalfLifeEngine`, `AuditLedger`, and `AuthStore` synchronize multi-threaded requests via a shared `RLock`, SQLite WAL mode, and `busy_timeout = 5000`, verified across `8` concurrent worker threads and `6` concurrent OS processes.

### Known Limitations (v1.2 Scope)
1. **Strict-mode rollback is compensating, not distributed 2PC**: If killed (`SIGKILL`) after SQLite commit and before strict-mode compensating delete, the event remains in `audit_events` + `checkpoint_outbox` and converges on restart via `reconcile_checkpoints()`.
2. **Local checkpoint files are not true WORM immutability**: `fcntl.flock` + `DirectorySyncError` prevent local write races and unsynced writes, **not** a privileged root attacker. Production deployments must configure a separate WORM / S3 Object-Lock service (simulated by `worm_retention_seconds` on `remote_server.py`).
3. **Reference KMS & checkpoint server scope**: `kms.py` and `remote_server.py` are single-host reference implementations proving protocol/isolation semantics; production requires cloud HSM/KMS and multi-region WORM storage.
4. **Pre-erasure disk/VM snapshots**: Deleting a DEK cannot retroactively invalidate a full snapshot captured prior to erasure if the snapshot also includes the KEK.
5. **Local-dev fallback key**: When `SENTINELCORE_KMS_URL`, `SENTINELCORE_MASTER_KEY`, and `SENTINELCORE_KEY_PATH` are unset, HalfLifeFS falls back to a `.master.key` file (`0600`) co-located with SQLite and flags `co_located_with_db: true`.
6. **TLS deployment**: `deploy/Caddyfile` is a configuration template; operators must verify that their deployed reverse proxy enforces TLS in production.
7. **Python memory lifetimes**: `bytearray` buffers are zeroed via `secure_zero()`, whereas immutable `bytes` and OS page caches are reclaimed asynchronously.

## MirageCC Threat Model (Experimental Research Platform)

<!-- BEGIN_CANONICAL_METRICS:THREAT_MODEL -->
### Canonical Measured MirageCC Evidence
Populated automatically from `benchmarks/latest_results.json`.
<!-- END_CANONICAL_METRICS:THREAT_MODEL -->

### Known Limitations (v1.2 Scope)
1. **Static pattern resistance vs. dynamic/symbolic recovery**: Two-share build-seeded XOR constant blinding (`MIRAGE_SEED`) hides literal constants from static binary/byte scanners (`llvm-objdump` / `.rodata`), **NOT** from dynamic execution, memory inspection, or symbolic solvers (demonstrated directly by Z3 recovering shares in `re_workflow_eval.py`).
2. **Global `.rodata` arrays remain exposed**: Global read-only initializer tables (such as `quicksort_bench.c`) remain visible in stripped binaries without dynamic table obfuscation.
3. **LLVM `nsw`/`nuw` semantics**: MiragePass clears `nsw`/`nuw` flags on intermediate MBA bit-slices (`test_llvm_ir_semantics.py`) so signed/unsigned bit-slices never trigger spurious poison; full formal translation validation (`Alive2`) across arbitrary pointer/UB patterns remains out of prototype scope.
4. **Provenance trust separation**: Local manifests (`ephemeral-run-ed25519`) check file integrity only; independent signer identity relies on GitHub OIDC Sigstore attestations (`gh attestation verify`).
