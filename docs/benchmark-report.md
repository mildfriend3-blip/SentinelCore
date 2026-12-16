# SentinelCore v1.1 Reproducible Benchmark Report

Generated automatically by `python3 benchmarks/run_suite.py` with Ed25519 integrity manifest [benchmarks/latest_results.manifest.json](../benchmarks/latest_results.manifest.json) (and Sigstore OIDC CI attestation on GitHub Actions pushes via `actions/attest-build-provenance`).
Verify local manifest integrity anytime with `python3 benchmarks/verify_artifact.py`.

## 1. Execution Environment & Cryptographic Provenance
- **OS / Architecture:** `Android` / `aarch64` (`8` logical CPUs)
- **Compiler / Runtime:** `clang version 21.1.8` | Python `3.14.10`
- **Timestamp (UTC) / Git Commit:** `2026-12-16T17:15:34Z` | `20d51055dc9167d86dd3e2871d3eb714b224169e` (`git_core_dirty=False`)
- **Source Tree SHA-256 (`source_tree_sha256`):** `c75e25004b668b33d1e74e5cdcd046e931f1cab41dba9963e72155310c85d06e`
- **CI Run ID:** `None`

## 2. Measurement Methodology (Zero Mismatched Figures)
- **`subprocess_wall_median`**: 15 measured runs + 2 warmup runs discarded via Python `time.perf_counter()` around child execution (includes process launch overhead).
- **`internal_clock_monotonic`**: Measured via `clock_gettime(CLOCK_MONOTONIC)` inside the binary compute loop (excludes process startup; `wall_execution_time_overhead_pct` is always recorded alongside).
- **Profile Comparison (`full` vs `balanced`)**: `full` applies constant blinding + uniform MBA across functions; `balanced` uses LLVM `DominatorTree` + `LoopInfo` + inter-procedural callsite heat analysis to skip hot-loop MBA (`loopDepth > 0` / loop callees) while retaining entry-hoisted constant blinding and non-loop CFG transforms.
- **`adversarial_evaluation` reconciliation**: Reuses the exact `N=15` `-O2` sample measurements rather than re-running a separate 5-trial timing pass.

## 3. HalfLifeFS Cryptographic Latency & Audit Integrity
- **Audit Chain Valid:** `True` (`12` checked events)

| Plaintext Bytes | Ciphertext Bytes | Encrypt (ms) | Decrypt (ms) | Erase & Verify (ms) | Verified |
| --- | --- | --- | --- | --- | --- |
| 256 | 272 | 30.649 | 13.687 | 27.568 | True |
| 4096 | 4112 | 36.567 | 4.579 | 40.096 | True |
| 65536 | 65552 | 22.808 | 26.303 | 25.285 | True |

## 4. MirageCC -O2 Micro-Samples (`full` N=15 vs `balanced` N=9) & Realistic Workloads (`N=7`)
- **All Measured Trials Consistent & Exact Output Preserved:** `True`

| Sample | Timing Method | Full Overhead % | Balanced Overhead % | Skipped Hot Ops (`balanced`) | Full Wall % | Full IQR / Stdev (ms) | Binary Size Overhead % |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `crc_checksum.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `+6.34%` | `-19.56%` | `14` | `+6.34%` | 3.829 / 2.981 | `+4.17%` |
| `license_verify.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `-5.33%` | `-19.70%` | `1` | `-5.33%` | 3.844 / 3.379 | `+2.80%` |
| `quicksort_bench.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `+0.15%` | `+38.78%` | `14` | `+0.15%` | 3.178 / 2.397 | `+6.13%` |
| `sub_overflow_edge.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `-6.02%` | `+10.02%` | `0` | `-6.02%` | 5.771 / 4.222 | `+7.40%` |
| `xorshift_cipher.c` | `internal_clock_monotonic (N=15 measured, 2 warmup)` | `+159.89%` | `+11.95%` | `12` | `+92.55%` | 3.939 / 2.294 | `+6.17%` |

### Realistic Multi-Function Crypto/Compute Workloads (`internal_clock_monotonic`, `N=7`)

| Workload | Baseline Median (ms) | Full Overhead % | Balanced Overhead % | Skipped Hot Ops (`balanced`) | Constant Blinds |
| --- | --- | --- | --- | --- | --- |
| `matrix_convolve.c` | 22.123 | `+117.38%` | `+10.13%` | `41` | `8` |
| `sha256_merkle_batch.c` | 24.706 | `+114.79%` | `+4.41%` | `48` | `8` |
| `spn_stream_cipher.c` | 14.741 | `+17.73%` | `+2.60%` | `39` | `7` |

## 5. 40-Kernel Reverse-Engineering, Constant Blinding & CFG Validation
- **40-Kernel Behaviour Preserved:** `True`
- **Stripped ELF (`-s`) Machine Instruction / Bool-Arith Expansion:** `+71.99%` / `+248.13%`
- **Stripped Object Native Basic-Block Expansion / McCabe Delta:** `+86.67%` / `+0.05`
- **CFG Ground-Truth Validation vs `LLVM opt -passes=dot-cfg`:** LLVM `.dot` BB expansion `+129.26%` | MAE delta `1.95` BBs | Pearson `r=0.968` across 80 IR/native pairs
- **40-Kernel Constant Exposure Audit (`25` kernels with hex literals):** `0/50` recovered (`0.0` exposure rate after entry-hoisted XOR blinding)
- **LLVM `opt -O3` Recovery (`expression_recovery_rate` / `cfg_simplification_rate` / `survival_ratio`):** `0.224` / `0.0` / `0.85`
- **Structural SSA MBA Pattern Oracle Hits (Pre-O3 -> Post-O3 Residual):** `416` → `136`
- **Z3 SMT IR & MBA Oracle:** `not_installed_on_host`
- **External Headless Decompiler (`radare2/rizin`):** `not_installed_on_host`

| Structural IR Classifier | Baseline Acc | Post-Mirage Acc | Post-`opt -O3` Acc |
| --- | --- | --- | --- |
| `nearest_centroid` | 0.675 | 0.6 | 0.6 |
| `knn_k3` | 0.675 | 0.4 | 0.375 |
| `gaussian_nb` | 0.6 | 0.5 | 0.475 |
