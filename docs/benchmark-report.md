# SentinelCore v0.9 Reproducible Benchmark Report

Generated automatically by `python3 benchmarks/run_suite.py` directly from [benchmarks/latest_results.json](../benchmarks/latest_results.json).

## 1. Execution Environment & Provenance
- **OS / Architecture:** `Android` / `aarch64` (`8` logical CPUs)
- **Compiler / Runtime:** `clang version 21.1.8` | Python `3.14.10`
- **Timestamp (UTC) / Commit:** `2026-12-16T15:40:45Z` | `8376d62`

## 2. Measurement Methodology (Zero Mismatched Figures)
- **`subprocess_wall_median`**: 15 measured runs + 2 warmup runs discarded via Python `time.perf_counter()` around child execution (includes process launch overhead).
- **`internal_clock_monotonic`**: 15 measured runs + 2 warmup runs using `clock_gettime(CLOCK_MONOTONIC)` inside the binary loop (excludes process startup; used when `internal_ms=` is emitted, while `wall_execution_time_overhead_pct` is always recorded alongside).
- **`adversarial_evaluation` reconciliation**: Reuses the exact same `N=15` `-O2` sample measurements rather than re-running a separate 5-trial timing pass.

## 3. HalfLifeFS Cryptographic Latency & Audit Integrity
- **Audit Chain Valid:** `True` (`12` checked events)

| Plaintext Bytes | Ciphertext Bytes | Encrypt (ms) | Decrypt (ms) | Erase & Verify (ms) | Verified |
| --- | --- | --- | --- | --- | --- |
| 256 | 272 | 11.51 | 6.582 | 11.385 | True |
| 4096 | 4112 | 8.567 | 4.105 | 9.381 | True |
| 65536 | 65552 | 11.589 | 5.361 | 10.403 | True |

## 4. MirageCC -O2 Primary Workload & Timing Variance (`N=15`, `warmup=2`)
- **All Measured Trials Consistent & Exact Output Preserved:** `True`

| Sample | Timing Method | Primary Overhead % | Wall Overhead % | Baseline Median (ms) | Mirage Median (ms) | Mirage IQR / Stdev (ms) | Binary Size Overhead % |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `crc_checksum.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `+0.26%` | `+0.26%` | 6.967 | 6.985 | 0.861 / 0.408 | `+1.56%` |
| `license_verify.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `+4.95%` | `+4.95%` | 6.643 | 6.972 | 0.718 / 0.419 | `+0.76%` |
| `quicksort_bench.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `-4.65%` | `-4.65%` | 6.49 | 6.188 | 0.768 / 0.604 | `+1.96%` |
| `sub_overflow_edge.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `+6.92%` | `+6.92%` | 6.305 | 6.741 | 0.634 / 0.411 | `+1.53%` |
| `xorshift_cipher.c` | `internal_clock_monotonic (N=15 measured, 2 warmup)` | `+162.01%` | `+107.20%` | 9.129 | 23.919 | 0.149 / 0.107 | `+1.98%` |

## 5. 40-Kernel Reverse-Engineering & De-obfuscation Findings
- **40-Kernel Behaviour Preserved:** `True`
- **Stripped ELF (`-s`) Machine Instruction / Bool-Arith Expansion:** `+23.47%` / `+95.14%`
- **Stripped Object Native Basic-Block Expansion / McCabe Delta:** `+0.81%` / `+0.05`
- **LLVM `opt -O3` Recovery (`expression_recovery_rate` / `cfg_simplification_rate` / `survival_ratio`):** `0.472` / `0.85` / `0.529`
- **Structural SSA MBA Pattern Oracle Hits (Pre-O3 -> Post-O3 Residual):** `410` → `107`
- **External Headless Decompiler (`radare2/rizin`):** `not_installed_on_host`

| Structural IR Classifier | Baseline Acc | Post-Mirage Acc | Post-`opt -O3` Acc |
| --- | --- | --- | --- |
| `nearest_centroid` | 0.675 | 0.6 | 0.5 |
| `knn_k3` | 0.675 | 0.625 | 0.6 |
| `gaussian_nb` | 0.6 | 0.725 | 0.5 |
