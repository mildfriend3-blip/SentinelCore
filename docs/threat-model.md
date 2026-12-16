# SentinelCore v0.7 Threat Model & Honest Limitations

SentinelCore follows a strict evidence-first rule: **no security guarantee is claimed without empirical testing and explicit boundary documentation.**

## HalfLifeFS Threat Model
### What it mitigates
- **Post-expiry local key access**: Destroying a record's DEK scrubs `wrap_nonce` and `wrapped_dek` in SQLite with `PRAGMA secure_delete = ON` (zeroing freed B-tree pages) and verifies KEK unwrap failure (`InvalidTag`).
- **Ciphertext or metadata tampering**: AES-256-GCM authentication tags + AAD (`record_id`, `policy_id`) detect bit-flips or record swapping.
- **Database-only audit history rewrites & abrupt process crashes**: Audit events are SHA-256 hash-chained, HMAC-SHA256 signed (`SENTINELCORE_AUDIT_KEY`), and committed locally before idempotent `(seq, entry_hash)` anchoring via `CheckpointSink`. Local `FileCheckpointSink` and ciphertext blob writes (`atomic_write_bytes`) explicitly call `os.fsync()` on files and parent directories. Subprocess abrupt-termination tests (`os._exit(137)`) verify recovery across all boundaries, and `IdempotentCheckpointServer` tests verify `Idempotency-Key` replay deduplication and `409` hash-conflict rejection.
- **Multi-tenant & API boundary enforcement**: All `/api/*` endpoints (except `/api/health`) require Bearer token authentication, RBAC permission checks, strict `org_id` scoping across records, audit events, org-scoped chain metadata, and expiry sweeps, strict CORS allowlisting, request-size limits (`413`), and server-derived audit actors.
- **Concurrent database access**: `HalfLifeEngine`, `AuditLedger`, and `AuthStore` synchronize multi-threaded requests via a shared `RLock`, SQLite WAL mode, and `busy_timeout = 5000`.

### Known Limitations (v0.7 Prototype Scope)
1. **Strict-mode rollback is compensating, not distributed 2PC**: If the process is killed (`SIGKILL`) in the narrow window *after* SQLite commits and *before* the strict-mode compensating delete completes, the event remains durably in `audit_events` + `checkpoint_outbox` and converges on restart via `reconcile_checkpoints()`.
2. **Local checkpoint files are not true WORM immutability**: Separating `FileCheckpointSink` outside `data/` and `~/.config/sentinelcore/` with `os.fsync()` improves durability and raises the bar against DB-only corruption, but an attacker with host root/filesystem permissions can still alter local files. Production deployments require a remote append-only WORM / Object-Lock service (`RemoteAppendCheckpointSink`).
3. **Pre-erasure disk/VM snapshots**: If an attacker captures a full filesystem/VM snapshot *before* key destruction (and obtains `SENTINELCORE_MASTER_KEY`), cryptographic erasure after the snapshot cannot retroactively invalidate the snapshot copy.
4. **Local-dev fallback key**: When `SENTINELCORE_MASTER_KEY` and `SENTINELCORE_KEY_PATH` are unset, HalfLifeFS falls back to a `.master.key` file (`0600`) co-located with the database and flags `co_located_with_db: true`.
5. **TLS deployment**: `deploy/Caddyfile` is a configuration template; operators must verify that their deployed reverse proxy enforces TLS in production.
6. **Python memory lifetimes**: `bytearray` buffers are zeroed via `secure_zero()`, but Python immutable `bytes` objects and OS/SQLite caches may retain transient copies until garbage collection or OS page reuse.

## MirageCC Threat Model
### What it mitigates
- **Naive AST / pattern-matching static signatures**: MBA identities (`add`, `sub`, `xor`) and algebraic opaque predicates expand IR/disassembly instructions across `-O0`, `-O1`, `-O2`, and `-O3` while preserving exact runtime outputs (verified on 100 randomized compiler pairs and a 32-kernel corpus).

### Known Limitations (v0.7 Prototype Scope)
1. **Mixed classifier effects — not proof against AI reverse engineering**: On the 32-kernel corpus, `kNN-3` (`-15.6` pp) and `NearestCentroid` (`-3.1` pp) drop after MirageCC, whereas `GaussianNB` accuracy *increases* (`56.2% → 68.8%`) prior to `-O3` before dropping to `37.5%` post-`O3`. Structural classifier shifts demonstrate syntactic/IR feature drift, **not** resistance against human analysts, interactive decompilers (Ghidra/IDA), symbolic execution (angr/Triton), or LLM reverse-engineering agents.
2. **High `opt -O3` recovery on simple CFG & partial MBA folding**: LLVM `opt -passes='default<O3>'` simplifies `84.4%` of MirageCC's added basic blocks (`avg_cfg_simplification_rate = 0.844`) and `47.1%` of added arithmetic/bitwise expressions (`avg_expression_recovery_rate = 0.471`), leaving `52.6%` overall IR expansion surviving.
3. **Literal constants & hot-loop CPU overhead**: Magic constants in `.text`/`.rodata` remain recoverable (no constant-blinding yet), and rewriting tight arithmetic loops (`xorshift_cipher.c`) incurs ~2.5× CPU overhead (`+150%` median) due to 4× MBA instruction expansion inside every loop iteration.
