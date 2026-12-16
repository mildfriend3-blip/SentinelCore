# SentinelCore v0.6 Threat Model & Honest Limitations

SentinelCore follows a strict evidence-first rule: **no security guarantee is claimed without empirical testing and explicit boundary documentation.**

## HalfLifeFS Threat Model
### What it mitigates
- **Post-expiry local key access**: Destroying a record's DEK scrubs `wrap_nonce` and `wrapped_dek` in SQLite with `PRAGMA secure_delete = ON` (zeroing freed B-tree pages) and verifies KEK unwrap failure (`InvalidTag`).
- **Ciphertext or metadata tampering**: AES-256-GCM authentication tags + AAD (`record_id`, `policy_id`) detect bit-flips or record swapping.
- **Database-only audit history rewrites & crash boundaries**: Audit events are SHA-256 hash-chained, HMAC-SHA256 signed (`SENTINELCORE_AUDIT_KEY`), and committed locally before idempotent `(seq, entry_hash)` anchoring via `CheckpointSink` (`FileCheckpointSink` or `RemoteAppendCheckpointSink`). Crash-recovery outbox reconciliation (`reconcile_checkpoints()`) avoids duplicate checkpoints, strict mode (`SENTINELCORE_STRICT_CHECKPOINTS=1`) compensates local SQLite on remote sink failure, and `verify_chain()` rejects missing, conflicting, or phantom checkpoints.
- **Multi-tenant & API boundary enforcement**: All `/api/*` endpoints (except `/api/health`) require Bearer token authentication, RBAC permission checks, strict `org_id` scoping across records, audit events, org-scoped chain metadata, and expiry sweeps, strict CORS allowlisting, request-size limits (`413`), and server-derived audit actors.
- **Concurrent database access**: `HalfLifeEngine`, `AuditLedger`, and `AuthStore` synchronize multi-threaded requests via a shared `RLock`, SQLite WAL mode, and `busy_timeout = 5000`.

### Known Limitations (v0.6 Prototype Scope)
1. **Local checkpoint files are not true WORM immutability**: Separating `FileCheckpointSink` outside `data/` and `~/.config/sentinelcore/` raises the bar against accidental or DB-only corruption, but an attacker with host root/filesystem permissions can still alter local files. Production deployments require a remote append-only WORM / Object-Lock service (`RemoteAppendCheckpointSink`).
2. **Pre-erasure disk/VM snapshots**: If an attacker captures a full filesystem/VM snapshot *before* key destruction (and obtains `SENTINELCORE_MASTER_KEY`), cryptographic erasure after the snapshot cannot retroactively invalidate the snapshot copy.
3. **Local-dev fallback key**: When `SENTINELCORE_MASTER_KEY` and `SENTINELCORE_KEY_PATH` are unset, HalfLifeFS falls back to a `.master.key` file (`0600`) co-located with the database and flags `co_located_with_db: true`.
4. **TLS deployment**: `deploy/Caddyfile` is a configuration template; operators must verify that their deployed reverse proxy enforces TLS in production.
5. **Python memory lifetimes**: `bytearray` buffers are zeroed via `secure_zero()`, but Python immutable `bytes` objects and OS/SQLite caches may retain transient copies until garbage collection or OS page reuse.

## MirageCC Threat Model
### What it mitigates
- **Naive AST / pattern-matching static signatures**: MBA identities (`add`, `sub`, `xor`) and algebraic opaque predicates expand IR/disassembly instructions across `-O0`, `-O1`, `-O2`, and `-O3` while preserving exact runtime outputs (verified on 100 randomized compiler pairs and a 32-kernel corpus).

### Known Limitations (v0.6 Prototype Scope)
1. **Not a cryptographic guarantee or proof against AI reverse engineering**: Structural classifier shifts on 32 small C kernels demonstrate syntactic/IR feature drift, **not** resistance against human analysts, interactive decompilers (Ghidra/IDA), symbolic execution (angr/Triton), or LLM reverse-engineering agents.
2. **High `opt -O3` recovery on simple CFG & partial MBA folding**: Our 32-kernel `deobfuscation_eval.py` benchmark explicitly measures that LLVM `opt -passes='default<O3>'` simplifies `84.4%` of MirageCC's added basic blocks (`avg_cfg_simplification_rate = 0.844`) and `47.1%` of added arithmetic/bitwise expressions (`avg_expression_recovery_rate = 0.471`), leaving `52.6%` overall IR expansion surviving.
3. **Literal constants remain visible**: Our `adversarial_eval.py` benchmark shows magic constants in `.text`/`.rodata` remain recoverable because constant-blinding/string encryption is not yet implemented in v0.6.
