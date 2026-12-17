# SentinelCore Technical Case Study: Engineering & Research Boundaries

> **Positioning:** SentinelCore is an **experimental data-retention and cryptographic audit platform paired with an LLVM-based code-transformation research engine featuring SMT-backed translation validation and reproducible security evaluations.**

---

## 1. System Separation: Verified Storage Engineering vs. Compiler Research

SentinelCore explicitly separates two domains with different threat models and verification rigor:

1. **HalfLifeFS (`halflife-engine/`)** — Bounded cryptographic retention and tamper-evident audit persistence:
   - Per-record 256-bit AES-GCM DEKs (`aad = record_id || policy_id`), wrapped by an isolated `KeyProvider` (`VaultTransitKeyProvider` or TLS-enforced `HttpKmsKeyProvider`, leaving `_kek == b""` inside `HalfLifeEngine`).
   - Verified deletion via `PRAGMA secure_delete = ON`, keystore DEK scrubbing, and `InvalidTag` unwrap verification (`destroy_record_key()` / `verify_deletion()`).
   - Hash-chained + HMAC-SHA256-signed audit ledger backed by an atomic SQLite `checkpoint_outbox`, idempotent external anchoring (`FileCheckpointSink` with `fcntl.flock` + `os.fsync()` + `DirectorySyncError`, `S3ObjectLockCheckpointSink` with AWS SigV4 SHA-256 + `COMPLIANCE`/`GOVERNANCE` retention headers, or `RemoteAppendCheckpointSink`), and recovery reconciliation (`resync_missing_checkpoints()`).
2. **MirageCC (`mirage-engine/`)** — Experimental LLVM 21 New Pass Manager research plugin (`libMirageCC.so`):
   - Semantics-preserving MBA identities (`add`, `sub`, `xor` with intermediate `nsw`/`nuw` cleared), two-share build-seeded XOR constant blinding (`MIRAGE_SEED`), volatile-backed decoy CFG diamonds, and `DominatorTree`/`LoopInfo` inter-procedural heat analysis.
   - **`balanced` is the default profile** (`MIRAGE_PROFILE=balanced`), retaining constant blinding and non-loop obfuscation while skipping MBA/decoy transforms on hot loops (`loopDepth > 0` or functions called from inside loops). `MIRAGE_PROFILE=full` is explicit opt-in for maximum structural expansion where execution overhead (`+111%` to `+193%` on tight arithmetic/crypto loops) is acceptable.

---

## 2. Formal LLVM Translation Validation & Its Boundaries

In [llvm_z3_validator.py](../mirage-engine/analysis/llvm_z3_validator.py) and [test_llvm_formal_translation.py](../mirage-engine/tests/test_llvm_formal_translation.py), SentinelCore implements Alive2-style formal translation checks strictly for the **restricted loop-free integer IR subset**:

- **Target Path Completeness:** Proves that every defined baseline execution path $bp$ is covered by at least one transformed path ($\text{bp.path\_cond} \land \text{bp.defined\_cond} \implies \bigvee mp.\text{path\_cond}$), rejecting dropped branches (`uncovered_target_path`).
- **Pairwise Definedness & Value Refinement:** Proves no new `nsw`/`nuw`/`exact` poison is introduced and exact return values match across jointly feasible paths (`counterexample_found` rejects injected `shl nsw` or `lshr exact` poison bugs).
- **Fail-Closed Solver Soundness:** Every branch feasibility check (`_is_feasible`), coverage obligation, reachability query, equivalence query, and compositional axiom proof strictly distinguishes `sat`, `unsat`, and `unknown` — any `unknown` result fails closed with `solver_timeout` and `proven: False`.

**What remains out of formal proof scope:** Unbounded loops, arbitrary pointer-aliasing memory loads/stores, external calls, and floating-point arithmetic (`status="unsupported_ir"`), which are instead covered by `100/100` randomized differential fuzzing (`-O0`..`-O3`) and `opt -passes=verify` + `default<O3>`.

---

## 3. Multi-Architecture & External Service Verification Discipline

- **Multi-Architecture Provenance Separation:**
  - Committed repository benchmarks (`benchmarks/latest_results.json`, `ci_run_id=None`) reflect local `Android/aarch64` (`clang 21.1.8`) reproduction with local Ed25519 signing and SHA-256 `source_tree_sha256` binding.
  - GitHub Actions CI (`ubuntu-latest`, `Linux/x86_64`) regenerates independent measurements, runs live `z3 5.5.0` and `radare2 6.2.6`, signs artifacts with GitHub OIDC Sigstore (`actions/attest-build-provenance@v2`), and publishes live reports to GitHub Pages.
  - Negative `balanced` percentage deltas (e.g. `-0.87%`, `-1.75%`) sit inside run-to-run timing noise and must not be interpreted as optimization speedups.
- **External Service Scope (CI vs. Production):**
  - CI boots upstream **HashiCorp Vault 1.18.3** (`vault server -dev -dev-tls`, `derived=true`) and standalone HTTPS **`moto_server`** S3 Object Lock (cross-checked via `boto3` `head_object` `COMPLIANCE` and versioned `delete_object` `403` denial).
  - These validate TLS/SigV4/protocol wire contracts, while HA Vault cluster operations, real AWS S3 buckets, external TLS reverse-proxy termination in front of `backend/server.py`, and third-party security review remain deployment prerequisites.
