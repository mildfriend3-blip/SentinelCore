# SentinelCore v0.6 — Research Methodology & Empirical Results

## 1. Abstract
SentinelCore evaluates two complementary systems-security mechanisms behind a unified multi-tenant control plane:
1. **HalfLifeFS:** Bounded cryptographic data retention using per-record AES-256-GCM DEKs, `PRAGMA secure_delete = ON`, externalized key management, and an HMAC-checkpointed SHA-256 audit ledger with idempotent `(seq, entry_hash)` checkpoint sinks, crash-safe outbox reconciliation, and compensating strict rollback.
2. **MirageCC:** Semantics-preserving LLVM 21 New Pass Manager transformations (`add`/`sub`/`xor` Mixed Boolean-Arithmetic identities and volatile-seeded algebraic opaque predicates) evaluated for functional equivalence, compiler/decompiler expression and CFG recovery, multi-classifier structural shifts, and size/latency overhead.

## 2. Benchmark & Evaluation Methodology

### 2.1 HalfLifeFS Verification
- **Local Keystore Erasure:** `verify_deletion()` asserts `keystore` scrubbing (`wrap_nonce` & `wrapped_dek` overwritten), `InvalidTag` on KEK unwrapping, and SQLite `PRAGMA secure_delete = ON`.
- **Idempotent Checkpoints & Crash Injection:** Every event is committed locally to `audit_events` + `checkpoint_outbox` before flushing idempotently (`Idempotency-Key: <seq>-<entry_hash>`) to `FileCheckpointSink` or `RemoteAppendCheckpointSink`. Crash-injection tests cover: outbox retry after remote outage, duplicate-write crash window (`checkpoint_sink.append` before outbox delete), strict-mode compensating rollback, conflicting checkpoint rejection, and phantom external checkpoint detection.
- **Concurrency & Crash Consistency:** Shared `RLock` + SQLite WAL mode verified under concurrent read/write/erasure threads, concurrent HTTP requests, and uncommitted partial-blob crash recovery (`audit_crash_recovery()`).

### 2.2 MirageCC Evaluation
1. **Equivalence Fuzzing (`mirage-engine/tests/fuzz_equivalence.py`):** 25 randomized C kernels compiled at `-O0`, `-O1`, `-O2`, and `-O3` with and without `libMirageCC.so` (100 compiler pairs), checking identical stdout and exit codes.
2. **Multi-Optimization Workload Benchmarks (`mirage-engine/benchmarks/run_benchmarks.py`):** 5 C workloads measured across `-O0`, `-O2`, `-O3`, using internal `clock_gettime(CLOCK_MONOTONIC)` for hot-loop CPU timing (`xorshift_cipher.c`).
3. **Adversarial Feature & Constant Recovery (`mirage-engine/analysis/adversarial_eval.py`):** Measures `llvm-objdump` mnemonic Shannon entropy, boolean-to-add instruction ratios, and raw binary constant visibility.
4. **32-Kernel Multi-Classifier & Expression/CFG Recovery Evaluation (`mirage-engine/analysis/deobfuscation_eval.py`):**
   - Evaluates 32 labeled C kernels across 4 categories (`algo`, `auth`, `cipher`, `hash`, 8 kernels each).
   - Measures **Expression Recovery Rate** and **CFG Simplification Rate** when feeding MirageCC-transformed IR into LLVM `opt -passes='default<O3>'`.
   - Measures leave-one-out classification accuracy of 3 independent classifiers (`NearestCentroid`, `kNN-3`, `GaussianNB`) on `@kernel` IR features before MirageCC, after MirageCC, and after `opt -O3` recovery.

## 3. Observed Raw Results (aarch64 / LLVM 21.1.8)
Full raw JSON outputs (sanitized to repo-relative paths) are published in [benchmarks/latest_results.json](../benchmarks/latest_results.json).

- **Fuzz Equivalence:** `100 / 100` pairs (`25` seeds × `4` optimization levels) preserved exact runtime outputs.
- **32-Kernel Recovery & Multi-Classifier Baseline (`deobfuscation_eval.py`):**
  - Behaviour preservation: `32 / 32` (`100%`)
  - Average post-`O3` IR expansion survival ratio: `52.6%` (`0.526`)
  - Average `opt -O3` expression recovery rate: `47.1%` (`0.471`)
  - Average `opt -O3` CFG simplification rate: `84.4%` (`0.844`) — showing `SimplifyCFG` eliminates most empty decoy blocks
  - `NearestCentroid`: `59.4%` baseline → `56.2%` post-MirageCC (`-3.1` pp), `46.9%` post-`opt -O3`
  - `kNN-3`: `68.8%` baseline → `53.1%` post-MirageCC (`-15.6` pp), `46.9%` post-`opt -O3`
  - `GaussianNB`: `56.2%` baseline → `68.8%` post-MirageCC (`-12.5` pp gain prior to `-O3`), `37.5%` post-`opt -O3`
- **Explicit Limitation:** Structural classifier shifts and `opt -O3` survival ratios do **not** prove resistance against human reverse engineers, interactive decompilers (Ghidra/IDA), or AI reverse-engineering agents. Literal constants in `.text`/`.rodata` also remain recoverable until constant-blinding is implemented.
