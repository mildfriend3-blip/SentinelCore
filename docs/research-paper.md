# SentinelCore v0.4 — Research Methodology & Empirical Results

## 1. Abstract
SentinelCore evaluates two complementary systems-security mechanisms behind a unified multi-tenant control plane:
1. **HalfLifeFS:** Bounded cryptographic data retention using per-record AES-256-GCM DEKs, `PRAGMA secure_delete = ON`, externalized key management, and an HMAC-checkpointed SHA-256 audit ledger with complete sequence-coverage verification.
2. **MirageCC:** Semantics-preserving LLVM 21 New Pass Manager transformations (`add`/`sub`/`xor` Mixed Boolean-Arithmetic identities and volatile-seeded algebraic opaque predicates) evaluated for functional equivalence, compiler/decompiler re-simplification survival, structural classification degradation, and size/latency overhead.

## 2. Benchmark & Evaluation Methodology

### 2.1 HalfLifeFS Verification
- **Local Keystore Erasure:** `verify_deletion()` asserts `keystore` scrubbing (`wrap_nonce` & `wrapped_dek` overwritten), `InvalidTag` on KEK unwrapping, and SQLite `PRAGMA secure_delete = ON`.
- **Audit Integrity & Checkpoint Independence:** Every event is SHA-256 hash-chained, HMAC-SHA256 signed (`SENTINELCORE_AUDIT_KEY`), and anchored to either an independent local directory (`FileCheckpointSink`) or an authenticated remote HTTP append-only sink (`RemoteAppendCheckpointSink`). `verify_chain()` fails if any sequence number `1..max_seq` is missing.
- **Concurrency & Crash Consistency:** Multi-threaded `RLock` + SQLite WAL mode verified under concurrent read/write/erasure threads and concurrent HTTP requests, plus simulated interrupted-write reconciliation (`audit_crash_recovery()`).

### 2.2 MirageCC Evaluation
1. **Equivalence Fuzzing (`mirage-engine/tests/fuzz_equivalence.py`):** 25 randomized C kernels compiled at `-O0`, `-O1`, `-O2`, and `-O3` with and without `libMirageCC.so` (100 compiler pairs), checking identical stdout and exit codes.
2. **Multi-Optimization Workload Benchmarks (`mirage-engine/benchmarks/run_benchmarks.py`):** 5 C workloads (`crc_checksum.c`, `license_verify.c`, `quicksort_bench.c`, `sub_overflow_edge.c`, `xorshift_cipher.c`) measured across `-O0`, `-O2`, `-O3`, using internal `clock_gettime(CLOCK_MONOTONIC)` for hot-loop CPU timing (`xorshift_cipher.c`).
3. **Adversarial Feature & Constant Recovery (`mirage-engine/analysis/adversarial_eval.py`):** Compares `llvm-objdump` mnemonic Shannon entropy, boolean-to-add instruction ratios, and raw binary constant visibility.
4. **12-Kernel De-obfuscation & Code-Understanding Baseline (`mirage-engine/analysis/deobfuscation_eval.py`):**
   - Evaluates 12 labeled C kernels across 4 categories (`algo`, `auth`, `cipher`, `hash`).
   - Tests whether LLVM's own `opt -passes='default<O3>'` collapses MirageCC's IR expansion.
   - Measures leave-one-out structural nearest-centroid classifier accuracy on `@kernel` IR features before MirageCC, after MirageCC, and after `opt -O3` recovery.

## 3. Observed Raw Results (aarch64 / LLVM 21.1.8)
Full raw JSON outputs are published in [benchmarks/latest_results.json](../benchmarks/latest_results.json).

- **Fuzz Equivalence:** `100 / 100` pairs (`25` seeds × `4` optimization levels) preserved exact runtime outputs.
- **12-Kernel De-obfuscation & Baseline Classifier (`deobfuscation_eval.py`):**
  - Behaviour preservation: `12 / 12` (`100%`)
  - Baseline structural classifier accuracy: `66.7%` (`0.667`)
  - Post-MirageCC classifier accuracy: `41.7%` (`0.417`, **`-25.0` pp drop**)
  - Post-`opt -O3` recovery classifier accuracy: `33.3%` (`0.333`)
  - Average IR expansion survival after `opt -O3`: `52.9%` (`0.529`)
- **Explicit Limitation:** Literal constants in `.text`/`.rodata` remain recoverable (`sub_overflow_edge.c` constant recovery rate `0.5`) because constant-blinding/string encryption is not yet implemented, and adversarial evaluation against interactive decompilers (Ghidra/IDA) or LLM decompilation agents remains future work.
