# SentinelCore v0.5 — Research Methodology & Empirical Results

## 1. Abstract
SentinelCore evaluates two complementary systems-security mechanisms behind a unified multi-tenant control plane:
1. **HalfLifeFS:** Bounded cryptographic data retention using per-record AES-256-GCM DEKs, `PRAGMA secure_delete = ON`, externalized key management, and an HMAC-checkpointed SHA-256 audit ledger with durable `checkpoint_outbox` reconciliation, optional strict fail-closed rollback, and sequence-completeness verification.
2. **MirageCC:** Semantics-preserving LLVM 21 New Pass Manager transformations (`add`/`sub`/`xor` Mixed Boolean-Arithmetic identities and volatile-seeded algebraic opaque predicates) evaluated for functional equivalence, compiler re-simplification survival, multi-classifier structural degradation, and size/latency overhead.

## 2. Benchmark & Evaluation Methodology

### 2.1 HalfLifeFS Verification
- **Local Keystore Erasure:** `verify_deletion()` asserts `keystore` scrubbing (`wrap_nonce` & `wrapped_dek` overwritten), `InvalidTag` on KEK unwrapping, and SQLite `PRAGMA secure_delete = ON`.
- **Audit Integrity, Outbox Reconciliation & Remote Sink:** Every event is SHA-256 hash-chained, HMAC-SHA256 signed (`SENTINELCORE_AUDIT_KEY`), and anchored via `CheckpointSink` (`FileCheckpointSink` or `RemoteAppendCheckpointSink`) with `checkpoint_outbox` retry/reconciliation and optional `SENTINELCORE_STRICT_CHECKPOINTS=1` rollback.
- **Concurrency & Crash Consistency:** Shared `RLock` + SQLite WAL mode verified under concurrent read/write/erasure threads, concurrent HTTP requests, and uncommitted partial-blob crash recovery (`audit_crash_recovery()`).

### 2.2 MirageCC Evaluation
1. **Equivalence Fuzzing (`mirage-engine/tests/fuzz_equivalence.py`):** 25 randomized C kernels compiled at `-O0`, `-O1`, `-O2`, and `-O3` with and without `libMirageCC.so` (100 compiler pairs), checking identical stdout and exit codes.
2. **Multi-Optimization Workload Benchmarks (`mirage-engine/benchmarks/run_benchmarks.py`):** 5 C workloads measured across `-O0`, `-O2`, `-O3`, using internal `clock_gettime(CLOCK_MONOTONIC)` for hot-loop CPU timing (`xorshift_cipher.c`).
3. **Adversarial Feature & Constant Recovery (`mirage-engine/analysis/adversarial_eval.py`):** Measures `llvm-objdump` mnemonic Shannon entropy, boolean-to-add instruction ratios, and raw binary constant visibility.
4. **24-Kernel Multi-Classifier & `opt -O3` Baseline (`mirage-engine/analysis/deobfuscation_eval.py`):**
   - Evaluates 24 labeled C kernels across 4 categories (`algo`, `auth`, `cipher`, `hash`, 6 kernels each).
   - Tests whether LLVM `opt -passes='default<O3>'` collapses MirageCC's IR expansion.
   - Measures leave-one-out classification accuracy of 3 independent classifiers (`NearestCentroid`, `kNN-3`, `GaussianNB`) on `@kernel` IR features before MirageCC, after MirageCC, and after `opt -O3` recovery.

## 3. Observed Raw Results (aarch64 / LLVM 21.1.8)
Full raw JSON outputs are published in [benchmarks/latest_results.json](../benchmarks/latest_results.json).

- **Fuzz Equivalence:** `100 / 100` pairs (`25` seeds × `4` optimization levels) preserved exact runtime outputs.
- **24-Kernel Multi-Classifier & `opt -O3` Baseline (`deobfuscation_eval.py`):**
  - Behaviour preservation: `24 / 24` (`100%`)
  - `NearestCentroid`: `79.2%` baseline → `58.3%` post-MirageCC (`-20.8` pp), `58.3%` post-`opt -O3`
  - `kNN-3`: `66.7%` baseline → `50.0%` post-MirageCC (`-16.7` pp), `54.2%` post-`opt -O3`
  - `GaussianNB`: `70.8%` baseline → `50.0%` post-MirageCC (`-20.8` pp), `29.2%` post-`opt -O3`
  - Average IR expansion survival after `opt -O3`: `53.9%` (`0.539`)
- **Explicit Limitation:** Accuracy degradation on structural IR classifiers demonstrates syntactic/IR feature-distribution shift, **not** proof of resistance against human analysts, interactive decompilers (Ghidra/IDA), or AI reverse-engineering agents. Literal constants in `.text`/`.rodata` also remain recoverable until constant-blinding is implemented.
