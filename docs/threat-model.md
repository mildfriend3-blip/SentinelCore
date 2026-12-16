# SentinelCore v1.0 Threat Model & Honest Limitations

SentinelCore follows a strict evidence-first rule: **no security guarantee is claimed without empirical testing and explicit boundary documentation.** See also [docs/security-review.md](security-review.md).

## HalfLifeFS Threat Model
### What it mitigates
- **Post-expiry local key access**: Destroying a record's DEK scrubs `wrap_nonce` and `wrapped_dek` in SQLite with `PRAGMA secure_delete = ON` (zeroing freed B-tree pages) and verifies KEK unwrap failure (`InvalidTag`).
- **Ciphertext or metadata tampering**: AES-256-GCM authentication tags + AAD (`record_id`, `policy_id`) detect bit-flips or record swapping.
- **Database-only audit history rewrites, cross-process races & abrupt crashes**: Audit events are SHA-256 hash-chained, HMAC-SHA256 signed (`SENTINELCORE_AUDIT_KEY`), and committed locally before idempotent `(seq, entry_hash)` anchoring via `CheckpointSink`. `FileCheckpointSink` uses cross-process `fcntl.flock` locking, `os.fsync()` on files/directories, and raises `DirectorySyncError` on sync failure. `RemoteAppendCheckpointSink` is tested against the SQLite WAL `IdempotentCheckpointStore` reference server surviving restarts, enforcing constant-time Bearer auth (`401`), `413` body limits, `409` hash-conflict rejection, online SQLite hot backup/restore with SHA-256 verification, HTTP `503` recovery reconciliation, and automated disaster-recovery backup-lag backfills (`resync_missing_checkpoints()`, verified by `scripts/backup_restore_drill.py`).
- **Multi-tenant & API boundary enforcement**: All `/api/*` endpoints (except `/api/health`) require Bearer token authentication, RBAC permission checks, strict `org_id` scoping across records, audit events, org-scoped chain metadata, and expiry sweeps, strict CORS allowlisting, request-size limits (`413`), and server-derived audit actors.
- **Concurrent & multi-process database access**: `HalfLifeEngine`, `AuditLedger`, and `AuthStore` synchronize multi-threaded requests via a shared `RLock`, SQLite WAL mode, and `busy_timeout = 5000`, verified across `8` concurrent worker threads (`120` mixed record ops) and `6` concurrent OS processes (`150` dual-sink checkpoints).

### Known Limitations (v1.0 Scope)
1. **Strict-mode rollback is compensating, not distributed 2PC**: If the process is killed (`SIGKILL`) in the narrow window *after* SQLite commits and *before* the strict-mode compensating delete completes, the event remains durably in `audit_events` + `checkpoint_outbox` and converges on restart via `reconcile_checkpoints()`.
2. **Local checkpoint files are not true WORM immutability**: `fcntl.flock` + `DirectorySyncError` prevent concurrent local write races and unsynced writes, **not** a privileged host/root attacker modifying local files. Production deployments require a separate WORM / S3 Object-Lock service.
3. **Remote server is a reference implementation**: `IdempotentCheckpointStore` proves SQLite persistence, auth, hot backup/restore, and idempotent replay in tests, **not** multi-region high availability, replicated consensus, or managed key custody.
4. **Pre-erasure disk/VM snapshots**: If an attacker captures a full filesystem/VM snapshot *before* key destruction (and obtains `SENTINELCORE_MASTER_KEY`), cryptographic erasure after the snapshot cannot retroactively invalidate the snapshot copy.
5. **Local-dev fallback key**: When `SENTINELCORE_MASTER_KEY` and `SENTINELCORE_KEY_PATH` are unset, HalfLifeFS falls back to a `.master.key` file (`0600`) co-located with the database and flags `co_located_with_db: true`.
6. **TLS deployment**: `deploy/Caddyfile` is a configuration template; operators must verify that their deployed reverse proxy enforces TLS in production.
7. **Python memory lifetimes**: `bytearray` buffers are zeroed via `secure_zero()`, but Python immutable `bytes` objects and OS/SQLite caches may retain transient copies until garbage collection or OS page reuse.

## MirageCC Threat Model (Experimental Research Platform)
### What it mitigates
- **Naive AST / pattern-matching & simple CFG stripping**: Volatile-backed decoy diamonds and MBA identities expand stripped-ELF (`-s`) disassembly instructions (`+39.41%`), boolean/arithmetic ops (`+113.75%`), and stripped-object native basic blocks (`+86.67%`) across 40 kernels, while `opt -O3` simplifies `0.0%` of injected IR CFG blocks and leaves `86.3%` overall IR expansion surviving; `MIRAGE_PROFILE=balanced` reduces `xorshift_cipher.c` latency from `+157.33%` (`full`) to `+4.61%`.

### Known Limitations (v1.0 Scope)
1. **Structural MBA & opaque predicates remain pattern-recognizable**: On the 40-kernel corpus, `re_workflow_eval.py`'s SSA pattern oracle detects `410` injected MBA/opaque patterns pre-`O3` and `106` residual patterns post-`O3`. `radare2` + `z3-solver` run automatically on CI `ubuntu-latest` runners (and report `not_installed_on_host` when absent locally on Termux/aarch64).
2. **Mixed classifier effects — not proof against human/AI reverse engineering**: `kNN-3` accuracy drops `67.5% → 45.0%` (`42.5%` post-`O3`), whereas `NearestCentroid` (`67.5% → 72.5%`) and `GaussianNB` (`60.0% → 67.5%`) shift positively due to expanded arithmetic ratios. Structural classifier metrics do **not** prove resistance against interactive decompilers (Ghidra/IDA) or LLM agents.
3. **High literal-constant exposure**: `44/50` (`88.0%`) hex literals across the 40-kernel corpus remain recoverable in stripped objects because constant blinding is not yet implemented.
4. **Hot-loop CPU overhead under `full` mode**: `xorshift_cipher.c` incurs `+157.33%` `internal_clock_monotonic` overhead under `full` (`+96.43%` wall) vs `+4.61%` under `MIRAGE_PROFILE=balanced` ([docs/benchmark-report.md](benchmark-report.md)).
