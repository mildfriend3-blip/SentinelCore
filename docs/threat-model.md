# SentinelCore Threat Model & Honest Limitations

SentinelCore follows a strict evidence-first rule: **no security guarantee is claimed without empirical testing and explicit boundary documentation.**

## HalfLifeFS Threat Model
### What it mitigates
- **Post-expiry data access**: Once a record's DEK is destroyed, retaining the ciphertext blob alone does not allow recovery of plaintext (verified via `verify_deletion()`).
- **Ciphertext or metadata tampering**: AES-256-GCM authentication tags + AAD (`record_id`, `policy_id`) detect bit-flips or record swapping.
- **Audit log tampering**: Any modification, deletion, or reordering of past audit events breaks the SHA-256 hash chain (`verify_chain()`).

### Known Limitations (Prototype Scope)
1. **Master KEK & Keystore Snapshots**: If a host-level attacker acquires a full filesystem/VM snapshot taken *before* key destruction (including `.master.key` and `halflife.db`), cryptographic erasure after the snapshot cannot retroactively invalidate the snapshot copy. Production deployments require an external HSM/KMS or ephemeral hardware-backed KEK rotation.
2. **Python Memory Lifetimes**: `bytearray` buffers are zeroed via `secure_zero()`, but Python immutable `bytes` objects and SQLite page caches may retain transient copies until garbage collection or OS page reuse.
3. **Userspace Vault vs. Kernel FUSE**: This MVP uses a portable userspace encrypted vault so it runs across Linux, macOS, Docker, and Android/Termux without privileged `/dev/fuse` access. A Linux FUSE adapter is designed as an additive mount layer.

## MirageCC Threat Model
### What it mitigates
- **Naive AST / pattern-matching static signatures**: MBA rewrites and decoy control-flow edges increase IR instruction and branch counts, raising effort for trivial signature scanners.

### Known Limitations (Prototype Scope)
1. **Not a cryptographic guarantee**: Code obfuscation raises analysis cost; it does **not** make secrets inside a client binary mathematically unrecoverable against determined dynamic tracing, symbolic execution (e.g., angr/Triton), or human reverse engineering.
2. **Volatile opaque-predicate cost**: Using a volatile stack seed prevents LLVM's own `-O2` optimizer from folding the opaque predicate, which adds measurable instruction overhead on tiny leaf functions.
3. **Resilience evaluation**: Automated evaluation against external decompilers (Ghidra headless / LLM decompilation benchmarks) requires installing those external analyzers in CI or a dedicated research environment.
