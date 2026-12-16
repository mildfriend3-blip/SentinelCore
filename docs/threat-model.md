# SentinelCore v0.2 Threat Model & Honest Limitations

SentinelCore follows a strict evidence-first rule: **no security guarantee is claimed without empirical testing and explicit boundary documentation.**

## HalfLifeFS Threat Model
### What it mitigates
- **Post-expiry local key access**: Destroying a record's DEK scrubs `wrap_nonce` and `wrapped_dek` in SQLite with `PRAGMA secure_delete = ON` (zeroing freed B-tree pages) and verifies KEK unwrap failure (`InvalidTag`).
- **Ciphertext or metadata tampering**: AES-256-GCM authentication tags + AAD (`record_id`, `policy_id`) detect bit-flips or record swapping.
- **Database-only audit history rewrites**: Audit events are chained via SHA-256, signed with HMAC-SHA256 (`SENTINELCORE_AUDIT_KEY`), and anchored to an external checkpoint log (`audit_checkpoints.jsonl`). Rewriting SQLite rows and recomputing SHA-256 hashes without the audit key fails verification.
- **Unauthenticated or cross-tenant API access**: All `/api/*` endpoints (except `/api/health`) require Bearer token authentication, RBAC permission checks, organization scoping, strict CORS allowlisting, and server-derived audit actors.

### Known Limitations (v0.2 Prototype Scope)
1. **Pre-erasure disk/VM snapshots**: If an attacker captures a full filesystem/VM snapshot *before* key destruction (and also obtains `SENTINELCORE_MASTER_KEY`), cryptographic erasure after the snapshot cannot retroactively invalidate the snapshot copy. Production deployments should use an external KMS/HSM with epoch key rotation.
2. **Local-dev fallback key**: When `SENTINELCORE_MASTER_KEY` and `SENTINELCORE_KEY_PATH` are unset, HalfLifeFS falls back to a `.master.key` file (`0600`) co-located with the database and flags `co_located_with_db: true` in `key_management_status()`.
3. **Python memory lifetimes**: `bytearray` buffers are zeroed via `secure_zero()`, but Python immutable `bytes` objects and OS/SQLite caches may retain transient copies until garbage collection or OS page reuse.

## MirageCC Threat Model
### What it mitigates
- **Naive AST / pattern-matching static signatures**: MBA identities (`add`, `sub`, `xor`) and algebraic opaque predicates expand IR/disassembly instructions and boolean-arithmetic complexity across `-O0`, `-O1`, `-O2`, and `-O3` while preserving exact outputs (tested on randomized programs and 5 benchmark workloads).

### Known Limitations (v0.2 Prototype Scope)
1. **Not a cryptographic guarantee**: Code obfuscation raises reverse-engineering cost; it does **not** make embedded secrets mathematically unrecoverable against determined dynamic tracing, symbolic execution (e.g., angr/Triton), or human reverse engineering.
2. **Decompiler evaluation**: Full adversarial scoring against external decompilers (Ghidra headless, IDA, LLM decompilers) remains an open research evaluation target beyond local disassembly metrics.
