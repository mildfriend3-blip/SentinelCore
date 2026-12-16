# SentinelCore v1.0 — Research Methodology & Empirical Results

## 1. Abstract
SentinelCore combines a cryptographic data-retention engine (**HalfLifeFS**) with an experimental LLVM 21 code-transformation research platform (**MirageCC**) behind a multi-tenant REST control plane:
1. **HalfLifeFS:** Bounded cryptographic data retention using per-record AES-256-GCM DEKs, `PRAGMA secure_delete = ON`, persistent key management, an HMAC-checkpointed SHA-256 audit ledger with `fcntl.flock` locking, explicit `DirectorySyncError` handling, `resync_missing_checkpoints()` backup-gap reconciliation, a SQLite WAL `IdempotentCheckpointStore` reference server with authenticated hot backup/restore, disaster-recovery drills (`scripts/backup_restore_drill.py`), and `8`-thread / `6`-process stress suites.
2. **MirageCC:** Semantics-preserving LLVM 21 New Pass Manager transformations (`add`/`sub`/`xor` MBA identities, volatile-backed decoy CFG diamonds surviving native codegen, and `DominatorTree`/`LoopInfo` inter-procedural performance budgets `full` vs `balanced`), evaluated across 100 randomized compiler pairs, reconciled `N=15` benchmarks, 40-kernel stripped-ELF native CFG + constant exposure + MBA pattern oracle + `radare2`/`z3-solver` CI evaluation, and Ed25519-signed provenance manifests.

## 2. Benchmark & Evaluation Methodology

### 2.1 HalfLifeFS Verification
- **Local Keystore, Disaster Drills & Stress (`test_halflife.py`, `test_crash_subprocess.py`, `test_remote_resilience.py`, `test_stress_concurrency.py`, `scripts/backup_restore_drill.py`):** Verifies DEK scrubbing under `secure_delete`, `DirectorySyncError`, child `os._exit(137)` crash recovery, Bearer `401`/`400`/`413` boundaries, SQLite hot backup & restoration with `resync_missing_checkpoints()` catchup, HTTP `503` recovery, and concurrent load (`8` threads / `6` OS processes).

### 2.2 MirageCC Evaluation
1. **Equivalence Fuzzing (`fuzz_equivalence.py`):** 25 randomized C kernels × 4 optimization levels = `100` pairs asserting identical stdout & exit codes.
2. **Reconciled Multi-Profile Benchmarks (`run_benchmarks.py`):** Compares `full` (`N=15`, `warmup=2`) vs `balanced` (`N=9`, `warmup=2`, skipping hot loops via `LoopInfo` + callsite heat) across both `internal_clock_monotonic` and `subprocess_wall_median`.
3. **40-Kernel RE Workflow & Signed Provenance (`deobfuscation_eval.py`, `re_workflow_eval.py`, `benchmarks/provenance.py`):** Measures stripped-ELF (`-s`/`--strip-all`) native CFG BB expansion, 40-kernel constant exposure, `opt -O3` + SSA MBA pattern cracking, optional `radare2` `pdc`/`agj` + `z3-solver` bitvector proofs, and signs artifacts with Ed25519 (`benchmarks/verify_artifact.py`).

## 3. Observed Raw Results (`Android` / `aarch64` / Clang 21.1.8 & Signed Provenance)
Full machine-generated tables and Ed25519 manifest hashes are in [docs/benchmark-report.md](benchmark-report.md), [benchmarks/latest_results.manifest.json](../benchmarks/latest_results.manifest.json), and [benchmarks/latest_results.json](../benchmarks/latest_results.json) (fresh `x86_64` `ubuntu-latest` runs with `radare2 6.2.6` and `z3-solver` are published via GitHub Actions CI & GitHub Pages).

- **Fuzz Equivalence:** `100 / 100` pairs preserved exact runtime outputs.
- **Hot-Loop `full` vs `balanced` (`xorshift_cipher.c`, `-O2`):** `+157.33%` (`full`, `N=15`) → **`+4.61%`** (`balanced`, `skipped_hot_loop_ops=11`).
- **40-Kernel Stripped-ELF & De-obfuscation Findings:**
  - Behaviour preservation: `40 / 40` (`100%`)
  - Stripped ELF (`-s`) machine instructions / bool-arith expansion: `+39.41%` / `+113.75%`
  - Stripped object native basic-block expansion / McCabe delta: **`+86.67%`** / `+0.05`
  - 40-kernel constant exposure (`25` kernels with hex literals): `44/50` (`88.0%`) recovered in stripped objects
  - `opt -O3` expression recovery / CFG simplification / survival ratio: `19.1%` / `0.0%` / `86.3%`
  - Structural SSA MBA pattern-oracle hits (Pre-`O3` → Post-`O3` residual): `410` → `106`
  - Structural IR classifiers: `NearestCentroid` `67.5% → 72.5%` (`67.5%` post-`O3`), `kNN-3` `67.5% → 45.0%` (`42.5%` post-`O3`), `GaussianNB` `60.0% → 67.5%` (`70.0%` post-`O3`).
- **Explicit Limitation:** Despite strong native BB survival (`+86.67%`) and low-overhead selective scheduling (`+4.61%`), `106` residual MBA patterns and `88.0%` literal constant exposure confirm MirageCC should be evaluated strictly as an experimental compiler transformation platform, not an unbreakable anti-reverse-engineering barrier.
