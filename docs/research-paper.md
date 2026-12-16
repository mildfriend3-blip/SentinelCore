# SentinelCore v0.8 — Research Methodology & Empirical Results

## 1. Abstract
SentinelCore evaluates two complementary systems-security mechanisms behind a unified multi-tenant control plane:
1. **HalfLifeFS:** Bounded cryptographic data retention using per-record AES-256-GCM DEKs, `PRAGMA secure_delete = ON`, persistent key management, and an HMAC-checkpointed SHA-256 audit ledger with `fcntl.flock` cross-process locking, explicit `DirectorySyncError` handling, a SQLite-persistent `IdempotentCheckpointStore` surviving server restarts, and subprocess abrupt-termination recovery.
2. **MirageCC:** Semantics-preserving LLVM 21 New Pass Manager transformations (`add`/`sub`/`xor` Mixed Boolean-Arithmetic identities and volatile-seeded algebraic opaque predicates) evaluated across 100 randomized compiler pairs, 15-trial statistical timing benchmarks verifying every trial, stripped-ELF (`-s`) disassembly expansion, and a 40-kernel `opt -O3` expression/CFG recovery & multi-classifier baseline.

## 2. Benchmark & Evaluation Methodology

### 2.1 HalfLifeFS Verification
- **Local Keystore Erasure & Directory Durability:** `verify_deletion()` asserts `keystore` scrubbing (`wrap_nonce` & `wrapped_dek` overwritten), `InvalidTag` on KEK unwrapping, and SQLite `PRAGMA secure_delete = ON`. `fsync_dir()` raises `DirectorySyncError` on sync failure (tested via injected `EIO`), and `FileCheckpointSink` coordinates concurrent OS processes with `fcntl.flock`.
- **Persistent Remote Checkpoints & Subprocess Crash Injection:** `IdempotentCheckpointStore` persists to SQLite (`WAL` + `synchronous = FULL`), tested across server restarts, `Idempotency-Key` replays, and `409` hash-conflict rejection. Separate child-process abrupt-termination tests (`os._exit(137)`) verify recovery across all boundaries.

### 2.2 MirageCC Evaluation
1. **Equivalence Fuzzing (`mirage-engine/tests/fuzz_equivalence.py`):** 25 randomized C kernels compiled at `-O0`, `-O1`, `-O2`, and `-O3` with and without `libMirageCC.so` (100 compiler pairs), checking identical stdout and exit codes.
2. **Multi-Optimization Workload Benchmarks (`mirage-engine/benchmarks/run_benchmarks.py`):** 5 C workloads measured across `-O0`, `-O2`, `-O3` over **15 repeated trials** (`2` warmup discarded), validating **every single measured trial's** output and exit code and reporting `median`, `mean`, `stdev`, `variance`, `IQR`, `min`, and `max`.
3. **Adversarial Feature & Constant Recovery (`mirage-engine/analysis/adversarial_eval.py`):** Measures `llvm-objdump` mnemonic Shannon entropy, boolean-to-add instruction ratios, and raw binary constant visibility.
4. **40-Kernel Stripped-ELF & `opt -O3` Recovery Evaluation (`mirage-engine/analysis/deobfuscation_eval.py`):**
   - Evaluates 40 labeled C kernels across 4 categories (`algo`, `auth`, `cipher`, `hash`, 10 kernels each).
   - Compiles stripped (`-O2 -s`) ELF binaries to measure stripped-binary machine-instruction and boolean/arithmetic expansion.
   - Measures **Expression Recovery Rate** and **CFG Simplification Rate** under LLVM `opt -passes='default<O3>'`, plus 3 leave-one-out `@kernel` IR classifiers (`NearestCentroid`, `kNN-3`, `GaussianNB`).

## 3. Observed Raw Results (aarch64 / LLVM 21.1.8)
Full raw JSON outputs (sanitized to repo-relative paths) are published in [benchmarks/latest_results.json](../benchmarks/latest_results.json).

- **Fuzz Equivalence:** `100 / 100` pairs (`25` seeds × `4` optimization levels) preserved exact runtime outputs.
- **40-Kernel Stripped-ELF & `opt -O3` Recovery (`deobfuscation_eval.py`):**
  - Behaviour preservation: `40 / 40` (`100%`)
  - Stripped ELF (`-s`) machine-instruction expansion: `+23.47%` (`avg_stripped_binary_instruction_expansion_pct`)
  - Stripped ELF (`-s`) boolean/arithmetic expansion: `+95.14%` (`avg_stripped_binary_bool_arith_expansion_pct`)
  - Average post-`O3` IR expansion survival ratio: `52.9%` (`0.529`)
  - Average `opt -O3` expression recovery rate: `47.2%` (`0.472`)
  - Average `opt -O3` CFG simplification rate: `85.0%` (`0.850`)
  - `NearestCentroid`: `67.5%` baseline → `60.0%` post-MirageCC (`-7.5` pp), `50.0%` post-`opt -O3`
  - `kNN-3`: `67.5%` baseline → `62.5%` post-MirageCC (`-5.0` pp), `60.0%` post-`opt -O3`
  - `GaussianNB`: `60.0%` baseline → `72.5%` post-MirageCC (`-12.5` pp, increases prior to `-O3`, drops to `50.0%` post-`opt -O3`)
- **Explicit Limitation:** Results across classifiers are mixed, and structural/stripped-ELF expansion metrics do **not** prove resistance against human reverse engineers, interactive decompilers (Ghidra/IDA), or AI reverse-engineering agents. Tight arithmetic loops exhibit meaningful CPU overhead (`+59.42%` median on `xorshift_cipher.c`), and literal constants remain recoverable until constant-blinding is implemented.
