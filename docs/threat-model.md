# SentinelCore v2.0.0-rc.1 Threat Model & Honest Limitations

SentinelCore follows a strict evidence-first rule: **no security guarantee is claimed without empirical testing and explicit boundary documentation.** See also [docs/security-review.md](security-review.md).

## Control Center / OIDC Egress Threat Model

### What it mitigates
- **JWKS SSRF and DNS-rebinding TOCTOU:** DNS failures and empty answers fail closed; every resolved address is validated and mixed public/private answers are rejected. Outbound TCP connects to a validated IP literal while TLS SNI and certificate hostname verification retain the configured hostname. Non-loopback JWKS endpoints require HTTPS and TLS 1.2 or newer. Redirects and oversized or malformed responses are rejected (`backend/test_jwks_ssrf.py`).

### Explicit boundaries
- **Application-layer egress is not a network firewall:** DNS/IP validation narrows the JWKS fetch path, but production deployments should independently restrict outbound network access to approved identity-provider endpoints and monitor egress. This control does not replace independent security review or production network testing.

## HalfLifeFS Threat Model
### What it mitigates
- **Post-expiry local key access, KEK rotation & external KMS isolation**: Destroying a record's DEK scrubs `wrap_nonce` and `wrapped_dek` in SQLite with `PRAGMA secure_delete = ON` and verifies unwrap failure (`InvalidTag`). `rotate_kek()` re-wraps active DEKs onto new local/KMS/Vault KEK versions while leaving destroyed keys scrubbed (`test_kms_and_worm.py`). Temporary KMS outage fails safely without corrupting SQLite (`test_remote_resilience.py`). Under `VaultTransitKeyProvider` or TLS-enforced `HttpKmsKeyProvider`, the master KEK resides strictly outside the database process (`_kek == b""`), non-loopback `http://` URLs are rejected unless explicitly overridden, and KMS key revocation blocks all future unwraps.
- **Ciphertext or metadata tampering**: AES-256-GCM authentication tags + AAD (`record_id`, `policy_id`) detect bit-flips or record swapping.
- **Database-only audit history rewrites, cross-process races & abrupt crashes**: Audit events are SHA-256 hash-chained, HMAC-SHA256 signed (`SENTINELCORE_AUDIT_KEY`), and committed locally before idempotent `(seq, entry_hash)` anchoring via `CheckpointSink`: `FileCheckpointSink` (`fcntl.flock`, `os.fsync()`, `DirectorySyncError`), **AWS SigV4 `S3ObjectLockCheckpointSink`** (`x-amz-object-lock-mode: COMPLIANCE|GOVERNANCE` over enforced TLS), or `RemoteAppendCheckpointSink` tested against the TLS-capable loopback SQLite WAL `IdempotentCheckpointStore` reference server (`401`, `413`, `409`, `403` retention lock, online backup/restore, `503` recovery, and `resync_missing_checkpoints()`).
- **Multi-tenant & API boundary enforcement**: All `/api/*` endpoints (except `/api/health`) require Bearer or OIDC/JWT token authentication (`exp`, `iss`, `aud`, `/api/users/revoke`), RBAC permission checks, strict `org_id` scoping across records, audit events, org-scoped chain metadata, report exports, and expiry sweeps (`test_api.py`), strict CORS allowlisting, request-size limits (`413`), and server-derived audit actors.
- **Concurrent & multi-process database access**: `HalfLifeEngine`, `AuditLedger`, and `AuthStore` synchronize multi-threaded requests via a shared `RLock`, SQLite WAL mode, and `busy_timeout = 5000`, verified across `8` concurrent worker threads and `6` concurrent OS processes.

### Known Limitations (v2.0.0-rc.1 Scope)
1. **Strict-mode rollback is compensating, not distributed 2PC**: If killed (`SIGKILL`) after SQLite commit and before strict-mode compensating delete, the event remains in `audit_events` + `checkpoint_outbox` and converges on restart via `reconcile_checkpoints()`.
2. **Loopback reference servers vs managed cloud infrastructure**: `start_reference_kms_server`, `start_reference_checkpoint_server`, and `start_reference_s3_object_lock_server` are single-host TLS/HTTP reference and contract-test harnesses — NOT managed cloud HSMs or multi-region AWS S3 buckets. Production deployments must point `VaultTransitKeyProvider` and `S3ObjectLockCheckpointSink` at real TLS-backed enterprise clusters.
3. **External infrastructure verification**: Repository CI uses local reference services and Moto-compatible S3 tests; it does not establish behavior against a real AWS account, multi-node Vault HA cluster, production reverse proxy, or multi-region recovery topology. Those require separately recorded deployment evidence.
4. **Pre-erasure disk/VM snapshots**: Deleting a DEK cannot retroactively invalidate a full snapshot captured prior to erasure if the snapshot also includes the KEK.
5. **Local-dev fallback key**: When `SENTINELCORE_KMS_URL`, `SENTINELCORE_MASTER_KEY`, and `SENTINELCORE_KEY_PATH` are unset, HalfLifeFS falls back to a `.master.key` file (`0600`) co-located with SQLite and flags `co_located_with_db: true`.
6. **TLS deployment**: `deploy/Caddyfile` is a configuration template; operators must verify that their deployed reverse proxy enforces TLS in production.
7. **Python memory lifetimes**: `bytearray` buffers are zeroed via `secure_zero()`, whereas immutable `bytes` and OS page caches are reclaimed asynchronously.

## MirageCC Threat Model (Experimental Research Platform)

<!-- BEGIN_CANONICAL_METRICS:THREAT_MODEL -->
### Canonical Measured MirageCC Evidence (`Android` / `aarch64`, commit `48b7e1c`, `ci_run_id=None`)
- **Provenance & Variance Scope:** This committed block measures the local snapshot (`Android/aarch64` when regenerated locally, `ci_run_id=null`); the `Linux/x86_64` CI runner regenerates its own OIDC-attested measurements on GitHub Pages. Negative `balanced` deltas are timing jitter within stdev, not speedups.
- **Static Constant & CFG Surface:** Two-share entry-hoisted XOR blinding reduces 40-kernel stripped-object hex constant exposure to **`0/50` (`0.0`)** (`0.2` across the 5 sample executables due to a `.rodata` array in `quicksort_bench.c`). Decoy CFG diamonds and MBA expand stripped-ELF (`-s`) instructions by **`+95.83%`** and stripped-object native basic blocks by **`+86.67%`** (validated against LLVM `opt -passes=dot-cfg`: `MAE=1.95` BBs, `r=0.968` across 80 graphs).
- **Classifier Feature Shift (40 Kernels):** `NearestCentroid` `67.5% → 60.0%`, `kNN-3` `67.5% → 35.0%` (`40.0%` post-`O3`), `GaussianNB` `60.0% → 47.5%` (`47.5%` post-`O3`).
- **Pattern, Formal Z3 Translation & Symbolic Recovery:** Our SSA MBA pattern oracle identifies `422` injected patterns pre-`O3` and `137` post-`O3`; `test_llvm_formal_translation.py` + `Z3` (`ubuntu-latest` CI) prove Alive2-style target path coverage AND `base_defined => mir_defined & base_ret == mir_ret` across loop-free integer IR (failing closed with `solver_timeout` on any Z3 `unknown`), while demonstrating that 2-share constant blinding resists static scanning yet remains recoverable from live shares.
- **Realistic Workload Latency (`full` vs `balanced` `MIRAGE_PROFILE`, `internal_clock_monotonic`, `N=30`):**
  - `matrix_convolve.c` (`28.925ms` base med): `+121.86%` (`full`) → **`-0.09%`** (`balanced`, paired 95% CI `[-3.26%, +0.17%]`, status `pass`)
  - `sha256_merkle_batch.c` (`29.797ms` base med): `+130.58%` (`full`) → **`+0.70%`** (`balanced`, paired 95% CI `[-1.55%, +2.99%]`, status `pass`)
  - `spn_stream_cipher.c` (`21.056ms` base med): `+19.02%` (`full`) → **`-3.89%`** (`balanced`, paired 95% CI `[-2.81%, +0.41%]`, status `pass`)
<!-- END_CANONICAL_METRICS:THREAT_MODEL -->

### Known Limitations (v2.0.0-rc.1 Scope — MirageCC)
1. **Static pattern resistance vs. dynamic/symbolic recovery**: Two-share build-seeded XOR constant blinding (`MIRAGE_SEED`) hides literal constants from static binary/byte scanners (`llvm-objdump` / `.rodata`), **NOT** from dynamic execution, memory inspection, or symbolic solvers (demonstrated directly by Z3 recovering shares in `re_workflow_eval.py`).
2. **Global `.rodata` arrays remain exposed**: Global read-only initializer tables (such as `quicksort_bench.c`) remain visible in stripped binaries without dynamic table obfuscation.
3. **Formal IR translation validation boundary**: `llvm_z3_validator.py` + `test_llvm_formal_translation.py` prove Alive2-style target path coverage AND `base_defined => mir_defined & base_ret == mir_ret` (failing closed with `solver_timeout` if Z3 returns `unknown` at any branch/reachability/refinement check) strictly across the **restricted loop-free integer IR subset**; arbitrary LLVM IR (pointer aliasing, floating-point, or unbounded loops) is outside formal proof scope and relies on runtime differential fuzzing (`100/100`) and `opt -passes=verify` + `default<O3>`.
4. **Provenance trust separation**: Local manifests (`ephemeral-run-ed25519`) check file integrity only; independent signer identity relies on GitHub OIDC Sigstore attestations (`./scripts/verify_release.sh` / `gh attestation verify`).
