# SentinelCore v0.9 Threat Model & Honest Limitations

SentinelCore follows a strict evidence-first rule: **no security guarantee is claimed without empirical testing and explicit boundary documentation.**

## HalfLifeFS Threat Model
### What it mitigates
- **Post-expiry local key access**: Destroying a record's DEK scrubs `wrap_nonce` and `wrapped_dek` in SQLite with `PRAGMA secure_delete = ON` (zeroing freed B-tree pages) and verifies KEK unwrap failure (`InvalidTag`).
- **Ciphertext or metadata tampering**: AES-256-GCM authentication tags + AAD (`record_id`, `policy_id`) detect bit-flips or record swapping.
- **Database-only audit history rewrites, cross-process races & abrupt crashes**: Audit events are SHA-256 hash-chained, HMAC-SHA256 signed (`SENTINELCORE_AUDIT_KEY`), and committed locally before idempotent `(seq, entry_hash)` anchoring via `CheckpointSink`. `FileCheckpointSink` uses cross-process `fcntl.flock` locking, `os.fsync()` on files/directories, and raises `DirectorySyncError` on sync failure (no silent error swallowing). `RemoteAppendCheckpointSink` is tested against the SQLite WAL `IdempotentCheckpointStore` reference server surviving restarts, enforcing constant-time Bearer auth (`401`), `413` body limits, `409` hash-conflict rejection, online SQLite hot backup/restore with SHA-256 verification, and HTTP `503` recovery reconciliation.
- **Multi-tenant & API boundary enforcement**: All `/api/*` endpoints (except `/api/health`) require Bearer token authentication, RBAC permission checks, strict `org_id` scoping across records, audit events, org-scoped chain metadata, and expiry sweeps, strict CORS allowlisting, request-size limits (`413`), and server-derived audit actors.
- **Concurrent & multi-process database access**: `HalfLifeEngine`, `AuditLedger`, and `AuthStore` synchronize multi-threaded requests via a shared `RLock`, SQLite WAL mode, and `busy_timeout = 5000`, verified across `8` concurrent worker threads (`120` mixed record ops) and `6` concurrent OS processes (`150` dual-sink checkpoints).

### Known Limitations (v0.9 Prototype Scope)
1. **Strict-mode rollback is compensating, not distributed 2PC**: If the process is killed (`SIGKILL`) in the narrow window *after* SQLite commits and *before* the strict-mode compensating delete completes, the event remains durably in `audit_events` + `checkpoint_outbox` and converges on restart via `reconcile_checkpoints()`.
2. **Local checkpoint files are not true WORM immutability**: `fcntl.flock` + `DirectorySyncError` prevent concurrent local write races and unsynced writes, **not** a privileged host/root attacker modifying local files. Production deployments require a separate WORM / S3 Object-Lock service.
3. **Remote server is a reference implementation**: `IdempotentCheckpointStore` proves SQLite persistence, auth, hot backup/restore, and idempotent replay in tests, **not** multi-region high availability, replicated consensus, or managed key custody.
4. **Pre-erasure disk/VM snapshots**: If an attacker captures a full filesystem/VM snapshot *before* key destruction (and obtains `SENTINELCORE_MASTER_KEY`), cryptographic erasure after the snapshot cannot retroactively invalidate the snapshot copy.
5. **Local-dev fallback key**: When `SENTINELCORE_MASTER_KEY` and `SENTINELCORE_KEY_PATH` are unset, HalfLifeFS falls back to a `.master.key` file (`0600`) co-located with the database and flags `co_located_with_db: true`.
6. **TLS deployment**: `deploy/Caddyfile` is a configuration template; operators must verify that their deployed reverse proxy enforces TLS in production.
7. **Python memory lifetimes**: `bytearray` buffers are zeroed via `secure_zero()`, but Python immutable `bytes` objects and OS/SQLite caches may retain transient copies until garbage collection or OS page reuse.

## MirageCC Threat Model
### What it mitigates
- **Naive AST / pattern-matching static signatures**: MBA identities (`add`, `sub`, `xor`) and algebraic opaque predicates expand stripped-ELF (`-s`) disassembly instructions (`+23.47%`) and boolean/arithmetic operations (`+95.14%`) across 40 kernels while preserving exact runtime outputs across all `N=15` trials (`all_trials_consistent`) and 100 randomized compiler pairs.

### Known Limitations (v0.9 Prototype Scope)
1. **Structural MBA & opaque predicates remain statically pattern-recognizable**: On the 40-kernel corpus, our SSA MBA pattern-deobfuscation oracle (`re_workflow_eval.py`) identifies `410` injected MBA/opaque-predicate patterns pre-`O3` and `107` residual patterns surviving LLVM `opt -passes='default<O3>'`. Meanwhile, LLVM backend optimization folds most `((v*(v+1))&1)==0` branches on stripped objects, yielding only `+0.81%` native basic-block expansion and `+0.05` McCabe cyclomatic delta.
2. **Mixed classifier effects — not proof against human/AI reverse engineering**: On the 40-kernel corpus, `NearestCentroid` (`-7.5` pp) and `kNN-3` (`-5.0` pp) drop after MirageCC, whereas `GaussianNB` increases (`60.0% → 72.5%`) prior to `-O3` before dropping to `50.0%` post-`O3`. Structural classifier shifts do **not** prove resistance against interactive decompilers (Ghidra/IDA), symbolic execution (angr/Z3), or LLM reverse-engineering agents (note: `radare2/rizin` is probed dynamically and reported `not_installed_on_host` on Termux/aarch64).
3. **High `opt -O3` recovery on simple CFG & partial MBA folding**: LLVM `opt -passes='default<O3>'` simplifies `85.0%` of added IR basic blocks and `47.2%` of added arithmetic/bitwise expressions, leaving `52.9%` IR expansion surviving.
4. **Literal constants & hot-loop CPU overhead**: Magic constants in `.text`/`.rodata` remain recoverable without constant-blinding, and tight arithmetic loops (`xorshift_cipher.c`) incur heavy overhead on current reconciled `N=15` measurements ([docs/benchmark-report.md](benchmark-report.md)): `+162.01%` `internal_clock_monotonic` in-loop time (`+107.20%` `subprocess_wall_median` including process launch).
