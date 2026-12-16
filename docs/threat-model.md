# SentinelCore v0.2 Threat Model & Honest Limitations

SentinelCore follows a strict evidence-first rule: **no security guarantee is claimed without empirical testing and explicit boundary documentation.**

## HalfLifeFS Threat Model
### What it mitigates
- **Post-expiry local key access**: Destroying a record's DEK scrubs `wrap_nonce` and `wrapped_dek` in SQLite with `PRAGMA secure_delete = ON` (zeroing freed B-tree pages) and verifies KEK unwrap failure (`InvalidTag`).
- **Ciphertext or metadata tampering**: AES-256-GCM authentication tags + AAD (`record_id`, `policy_id`) detect bit-flips or record swapping.
- **Database-only audit history rewrites & incomplete checkpoints**: Audit events are chained via SHA-256, signed with HMAC-SHA256 (`SENTINELCORE_AUDIT_KEY`), and anchored to an independent checkpoint log (`SENTINELCORE_CHECKPOINT_PATH`, defaulting outside `data/`). `verify_chain()` fails if the checkpoint file is missing, truncated, or lacks coverage for any sequence number.
- **Multi-tenant & API boundary enforcement**: All `/api/*` endpoints (except `/api/health`) require Bearer token authentication, RBAC permission checks, strict `org_id` scoping across records, audit queries, and expiry sweeps, strict CORS allowlisting, request-size limits (`413`), and server-derived audit actors.
- **Concurrent database access**: `HalfLifeEngine`, `AuditLedger`, and `AuthStore` synchronize multi-threaded requests via a shared `RLock`, SQLite WAL mode, and `busy_timeout = 5000`.

### Known Limitations (v0.2 Prototype Scope)
1. **Pre-erasure disk/VM snapshots**: If an attacker captures a full filesystem/VM snapshot *before* key destruction (and also obtains `SENTINELCORE_MASTER_KEY`), cryptographic erasure after the snapshot cannot retroactively invalidate the snapshot copy. Production deployments should use an external KMS/HSM with epoch key rotation.
2. **Local-dev fallback key**: When `SENTINELCORE_MASTER_KEY` and `SENTINELCORE_KEY_PATH` are unset, HalfLifeFS falls back to a `.master.key` file (`0600`) co-located with the database and flags `co_located_with_db: true` in `key_management_status()`.
3. **Python memory lifetimes**: `bytearray` buffers are zeroed via `secure_zero()`, but Python immutable `bytes` objects and OS/SQLite caches may retain transient copies until garbage collection or OS page reuse.

## MirageCC Threat Model
### What it mitigates
- **Naive AST / pattern-matching static signatures**: MBA identities (`add`, `sub`, `xor`) and algebraic opaque predicates expand IR/disassembly instructions and boolean-arithmetic complexity across `-O0`, `-O1`, `-O2`, and `-O3` while preserving exact outputs (tested on randomized programs and 5 benchmark workloads).

### Known Limitations (v0.3 Prototype Scope)
1. **Not a cryptographic guarantee**: Code obfuscation raises reverse-engineering cost; it does **not** make embedded secrets mathematically unrecoverable against determined dynamic tracing, symbolic execution (e.g., angr/Triton), or human reverse engineering.
2. **Literal constants remain visible**: Our `adversarial_eval.py` benchmark explicitly shows that magic constants in `.text`/`.rodata` remain recoverable (`constant_recovery_rate = 1.0`) because constant-blinding/string encryption is not yet implemented in v0.3.
3. **Full decompiler / AI-agent evaluation**: Evaluating against external decompilers (Ghidra headless, IDA) and LLM decompilation agents remains the next research milestone.
