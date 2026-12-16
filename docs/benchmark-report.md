# SentinelCore v1.0 Reproducible Benchmark Report

Generated automatically by `python3 benchmarks/run_suite.py` and cryptographically signed via Ed25519 in [benchmarks/latest_results.manifest.json](../benchmarks/latest_results.manifest.json).
Verify integrity anytime with `python3 benchmarks/verify_artifact.py`.

## 1. Execution Environment & Cryptographic Provenance
- **OS / Architecture:** `Android` / `aarch64` (`8` logical CPUs)
- **Compiler / Runtime:** `clang version 21.1.8` | Python `3.14.10`
- **Timestamp (UTC) / Git Commit:** `2026-12-16T16:39:54Z` | `36eacbe81e1f7ea97c8b03a310440116c72f9425` (`git_core_dirty=True`)
- **Source Tree SHA-256 (`source_tree_sha256`):** `d83361012463db51144c442c83e4aefc56244b96cceedfed089739e10048cede`
- **CI Run ID:** `None`

## 2. Measurement Methodology (Zero Mismatched Figures)
- **`subprocess_wall_median`**: 15 measured runs + 2 warmup runs discarded via Python `time.perf_counter()` around child execution (includes process launch overhead).
- **`internal_clock_monotonic`**: 15 measured runs + 2 warmup runs using `clock_gettime(CLOCK_MONOTONIC)` inside the binary loop (excludes process startup; `wall_execution_time_overhead_pct` is always recorded alongside).
- **Profile Comparison (`full` vs `balanced`)**: `full` applies MBA uniformly across functions; `balanced` uses LLVM `DominatorTree` + `LoopInfo` + inter-procedural callsite heat analysis to skip hot loops (`loopDepth > 0` / loop callees) while retaining non-loop CFG transforms.
- **`adversarial_evaluation` reconciliation**: Reuses the exact `N=15` `-O2` sample measurements rather than re-running a separate 5-trial timing pass.

## 3. HalfLifeFS Cryptographic Latency & Audit Integrity
- **Audit Chain Valid:** `True` (`12` checked events)

| Plaintext Bytes | Ciphertext Bytes | Encrypt (ms) | Decrypt (ms) | Erase & Verify (ms) | Verified |
| --- | --- | --- | --- | --- | --- |
| 256 | 272 | 28.928 | 13.815 | 22.804 | True |
| 4096 | 4112 | 21.712 | 19.393 | 32.975 | True |
| 65536 | 65552 | 20.842 | 20.64 | 30.32 | True |

## 4. MirageCC -O2 Workloads: `full` (`N=15`) vs `balanced` Loop-Aware (`N=9`)
- **All Measured Trials Consistent & Exact Output Preserved:** `True`

| Sample | Timing Method | Full Overhead % | Balanced Overhead % | Skipped Hot Ops (`balanced`) | Full Wall % | Full IQR / Stdev (ms) | Binary Size Overhead % |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `crc_checksum.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `+14.29%` | `-20.34%` | `14` | `+14.29%` | 2.208 / 2.11 | `+2.35%` |
| `license_verify.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `-1.57%` | `+19.25%` | `1` | `-1.57%` | 1.957 / 2.474 | `+1.27%` |
| `quicksort_bench.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `+10.31%` | `-11.31%` | `14` | `+10.31%` | 1.92 / 1.635 | `+3.43%` |
| `sub_overflow_edge.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `+19.96%` | `-15.44%` | `0` | `+19.96%` | 1.326 / 1.021 | `+2.81%` |
| `xorshift_cipher.c` | `internal_clock_monotonic (N=15 measured, 2 warmup)` | `+157.33%` | `+4.61%` | `11` | `+96.43%` | 0.563 / 0.841 | `+3.46%` |

## 5. 40-Kernel Reverse-Engineering & De-obfuscation Findings
- **40-Kernel Behaviour Preserved:** `True`
- **Stripped ELF (`-s`) Machine Instruction / Bool-Arith Expansion:** `+39.41%` / `+113.75%`
- **Stripped Object Native Basic-Block Expansion / McCabe Delta:** `+86.67%` / `+0.05`
- **40-Kernel Constant Exposure Audit (`25` kernels with hex literals):** `44/50` recovered (`0.88` exposure rate)
- **LLVM `opt -O3` Recovery (`expression_recovery_rate` / `cfg_simplification_rate` / `survival_ratio`):** `0.191` / `0.0` / `0.863`
- **Structural SSA MBA Pattern Oracle Hits (Pre-O3 -> Post-O3 Residual):** `410` → `106`
- **Z3 SMT MBA Oracle:** `not_installed_on_host`
- **External Headless Decompiler (`radare2/rizin`):** `not_installed_on_host`

| Structural IR Classifier | Baseline Acc | Post-Mirage Acc | Post-`opt -O3` Acc |
| --- | --- | --- | --- |
| `nearest_centroid` | 0.675 | 0.725 | 0.675 |
| `knn_k3` | 0.675 | 0.45 | 0.425 |
| `gaussian_nb` | 0.6 | 0.675 | 0.7 |
