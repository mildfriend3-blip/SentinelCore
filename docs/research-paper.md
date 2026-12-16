# SentinelCore v0.9 — Research Methodology & Empirical Results

## 1. Abstract
SentinelCore evaluates two complementary systems-security mechanisms behind a unified multi-tenant control plane:
1. **HalfLifeFS:** Bounded cryptographic data retention using per-record AES-256-GCM DEKs, `PRAGMA secure_delete = ON`, persistent key management, and an HMAC-checkpointed SHA-256 audit ledger with `fcntl.flock` cross-process locking, explicit `DirectorySyncError` handling, a SQLite WAL `IdempotentCheckpointStore` reference server with authenticated hot backup/restore (`POST /checkpoints/backup`) and `503` recovery verification, plus multi-thread & multi-process stress tests.
2. **MirageCC:** Semantics-preserving LLVM 21 New Pass Manager transformations (`add`/`sub`/`xor` Mixed Boolean-Arithmetic identities and volatile-seeded algebraic opaque predicates) evaluated across 100 randomized compiler pairs, reconciled `N=15` timing benchmarks distinguishing `internal_clock_monotonic` vs `subprocess_wall_median`, stripped-ELF native CFG recovery, an automated SSA MBA pattern-deobfuscation oracle, and a 40-kernel `opt -O3` recovery & multi-classifier baseline.

## 2. Benchmark & Evaluation Methodology

### 2.1 HalfLifeFS Verification
- **Local Keystore & Directory Durability:** `verify_deletion()` asserts `keystore` scrubbing, `InvalidTag` on KEK unwrapping, and SQLite `PRAGMA secure_delete = ON`. `fsync_dir()` raises `DirectorySyncError` on failure (`test_halflife.py`), and `FileCheckpointSink` coordinates parallel OS writers with `fcntl.flock`.
- **Remote Persistence, Hot Backup/Restore & Stress (`test_remote_resilience.py`, `test_stress_concurrency.py`):** `IdempotentCheckpointStore` (`WAL` + `synchronous = FULL`) enforces Bearer auth (`401`), `413` body limits, SHA-256 verified SQLite hot backups & restoration after DB corruption, HTTP `503` recovery convergence, `8`-thread mixed lifecycle stress (`120` records), and `6`-process concurrent dual-sink contention (`150` checkpoints + live hot backup).

### 2.2 MirageCC Evaluation
1. **Equivalence Fuzzing (`mirage-engine/tests/fuzz_equivalence.py`):** 25 randomized C kernels × 4 optimization levels (`-O0`..`-O3`) = `100` pairs asserting identical stdout and exit codes.
2. **Reconciled Multi-Optimization Workload Benchmarks (`mirage-engine/benchmarks/run_benchmarks.py`):** 5 workloads over **15 measured runs + 2 warmup discarded**, validating every trial (`all_trials_consistent`) and reporting both `internal_clock_monotonic` (in-loop CPU clock when emitted) and `subprocess_wall_median` (full process execution) alongside `stdev` and `IQR`. `adversarial_eval.py` reuses these exact `N=15` measurements inside `run_suite.py` so no mismatched percentages appear.
3. **40-Kernel RE Workflow & Recovery (`mirage-engine/analysis/deobfuscation_eval.py`, `re_workflow_eval.py`):**
   - Evaluates 40 kernels (`algo`, `auth`, `cipher`, `hash`, 10 each) with stripped (`clang -O2 -s` / `--strip-all`) ELF native CFG & McCabe complexity reconstruction via `llvm-objdump`.
   - Runs both LLVM `opt -passes='default<O3>'` and a structural SSA **MBA & Opaque-Predicate Pattern De-obfuscation Oracle**, plus dynamic probing for `radare2`/`rizin`.

## 3. Observed Raw Results (Android / `aarch64` / Clang 21.1.8)
Full machine-generated tables, variance distributions, and raw JSON (repo-relative paths) are published directly from `python3 benchmarks/run_suite.py` in [docs/benchmark-report.md](benchmark-report.md) and [benchmarks/latest_results.json](../benchmarks/latest_results.json).

- **Fuzz Equivalence:** `100 / 100` pairs preserved exact runtime outputs.
- **Hot-Loop Reconciled Overhead (`xorshift_cipher.c`, `-O2`, `N=15`):** `+162.01%` (`internal_clock_monotonic`, `9.129ms → 23.919ms`, `IQR=0.149ms`) and `+107.20%` (`subprocess_wall_median`, including process launch).
- **40-Kernel Stripped-ELF & De-obfuscation Baseline:**
  - Behaviour preservation: `40 / 40` (`100%`)
  - Stripped ELF (`-s`) machine instructions / bool-arith expansion: `+23.47%` / `+95.14%`
  - Stripped object native basic-block expansion / McCabe delta: `+0.81%` / `+0.05`
  - `opt -O3` expression recovery / CFG simplification / survival ratio: `47.2%` / `85.0%` / `52.9%`
  - Structural SSA MBA pattern-oracle hits (Pre-`O3` → Post-`O3` residual): `410` → `107`
  - Structural IR classifiers: `NearestCentroid` `67.5% → 60.0%` (`50.0%` post-`O3`), `kNN-3` `67.5% → 62.5%` (`60.0%` post-`O3`), `GaussianNB` `60.0% → 72.5%` (`50.0%` post-`O3`).
- **Explicit Limitation:** Single-layer MBA identities (`107` patterns matched post-`O3`) and simple `((v*(v+1))&1)==0` predicates (`+0.81%` native BB delta) do **not** stop interactive decompilers (Ghidra/IDA) or targeted de-obfuscation passes; multi-round composite MBA and constant-blinding remain open research work.
