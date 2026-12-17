# SentinelCore v1.5 Reproducible Benchmark Report

Generated automatically by `python3 benchmarks/run_suite.py` with Ed25519 integrity manifest [benchmarks/latest_results.manifest.json](../benchmarks/latest_results.manifest.json) (and Sigstore OIDC CI attestation on GitHub Actions pushes via `actions/attest-build-provenance`).
Verify local manifest integrity anytime with `./scripts/verify_release.sh` or `python3 benchmarks/verify_artifact.py`.

## 1. Execution Environment & Cryptographic Provenance
- **Provenance Role:** Local Developer/Device Reproduction Snapshot (`ci_run_id=null` — run CI Pages artifact for `Linux/x86_64` + Z3/radare2)
- **OS / Architecture:** `Android` / `aarch64` (`8` logical CPUs)
- **Compiler / Runtime:** `clang version 21.1.8` | Python `3.14.10`
- **Timestamp (UTC) / Git Commit:** `2026-12-17T04:39:46Z` | `224f4798a2b115f7aeeaff499f9783f6fff1f799` (`git_core_dirty=False`)
- **Source Tree SHA-256 (`source_tree_sha256`):** `df2fe8c35396217655ccb52a4d7b76b5396f8f9f10a82ac4d734d4780359069a`
- **CI Run ID:** `None`

## 2. Measurement Methodology & Timing Variance Disclosure
- **`subprocess_wall_median`**: 15 measured runs + 2 warmup runs discarded via Python `time.perf_counter()` around child execution (includes process launch overhead).
- **`internal_clock_monotonic`**: Measured via `clock_gettime(CLOCK_MONOTONIC)` inside the binary compute loop (excludes process startup; `wall_execution_time_overhead_pct` is always recorded alongside).
- **Interpretation of Negative Deltas (No Speedup Claim):** Small negative `balanced` percentages (e.g., `-2.33%`, `-0.94%`, `-3.16%`) reflect run-to-run timing measurement noise/jitter within stdev, not an optimization speedup over un-obfuscated code.
- **Profile Comparison (`full` vs `balanced`)**: `full` applies constant blinding + uniform MBA across functions; `balanced` uses LLVM `DominatorTree` + `LoopInfo` + inter-procedural callsite heat analysis to skip hot-loop MBA (`loopDepth > 0` / loop callees) while retaining entry-hoisted constant blinding and non-loop CFG transforms.
- **`adversarial_evaluation` reconciliation**: Reuses the exact `N=15` `-O2` sample measurements rather than re-running a separate 5-trial timing pass.

## 3. HalfLifeFS Cryptographic Latency & Audit Integrity
- **Audit Chain Valid:** `True` (`12` checked events)

| Plaintext Bytes | Ciphertext Bytes | Encrypt (ms) | Decrypt (ms) | Erase & Verify (ms) | Verified |
| --- | --- | --- | --- | --- | --- |
| 256 | 272 | 24.924 | 21.571 | 26.401 | True |
| 4096 | 4112 | 37.897 | 3.975 | 39.175 | True |
| 65536 | 65552 | 23.848 | 19.052 | 26.24 | True |

## 4. MirageCC -O2 Micro-Samples (`full` N=15 vs `balanced` N=9) & Realistic Workloads (`N=30`)
- **All Measured Trials Consistent & Exact Output Preserved:** `True`

| Sample | Timing Method | Full Overhead % | Balanced Overhead % | Skipped Hot Ops (`balanced`) | Full Wall % | Full IQR / Stdev (ms) | Binary Size Overhead % |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `crc_checksum.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `+8.65%` | `-18.66%` | `14` | `+8.65%` | 0.654 / 0.644 | `+5.48%` |
| `license_verify.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `+4.05%` | `+0.87%` | `1` | `+4.05%` | 0.594 / 0.406 | `+3.56%` |
| `quicksort_bench.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `-1.30%` | `-0.74%` | `14` | `-1.30%` | 2.553 / 1.705 | `+8.09%` |
| `sub_overflow_edge.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `+12.22%` | `+5.24%` | `0` | `+12.22%` | 0.721 / 0.431 | `+10.20%` |
| `xorshift_cipher.c` | `internal_clock_monotonic (N=15 measured, 2 warmup)` | `+192.68%` | `+34.43%` | `13` | `+137.01%` | 1.494 / 0.874 | `+8.64%` |

### Realistic Multi-Function Crypto/Compute Workloads (`internal_clock_monotonic`, `N=30` + 3 warmup)

| Workload | Baseline Median / Mean (ms) | Baseline 95% CI (ms) | Full Overhead % | Balanced Overhead % | Balanced Mean ± Stdev (ms) | Skipped Hot Ops |
| --- | --- | --- | --- | --- | --- | --- |
| `matrix_convolve.c` | 21.268 / 21.425 | `[21.261, 21.588]` | `+128.07%` | `-0.82%` | 21.919 ± 0.926 | `45` |
| `sha256_merkle_batch.c` | 22.462 / 22.634 | `[22.43, 22.837]` | `+129.13%` | `+0.11%` | 22.404 ± 0.287 | `48` |
| `spn_stream_cipher.c` | 13.95 / 14.326 | `[14.048, 14.604]` | `+19.34%` | `+2.33%` | 14.33 ± 0.61 | `40` |

## 5. 40-Kernel Reverse-Engineering, Constant Blinding & CFG Validation
- **40-Kernel Behaviour Preserved:** `True`
- **Stripped ELF (`-s`) Machine Instruction / Bool-Arith Expansion:** `+95.85%` / `+341.11%`
- **Stripped Object Native Basic-Block Expansion / McCabe Delta:** `+86.67%` / `+0.05`
- **CFG Ground-Truth Validation vs `LLVM opt -passes=dot-cfg`:** LLVM `.dot` BB expansion `+129.26%` | MAE delta `1.95` BBs | Pearson `r=0.968` across 80 IR/native pairs
- **40-Kernel Constant Exposure Audit (`25` kernels with hex literals):** `0/50` recovered (`0.0` exposure rate after entry-hoisted XOR blinding)
- **LLVM `opt -O3` Recovery (`expression_recovery_rate` / `cfg_simplification_rate` / `survival_ratio`):** `0.232` / `0.0` / `0.841`
- **Structural SSA MBA Pattern Oracle Hits (Pre-O3 -> Post-O3 Residual):** `422` → `137`
- **Z3 SMT IR & MBA Oracle:** `not_installed_on_host`
- **External Headless Decompiler (`radare2/rizin`):** `not_installed_on_host`

| Structural IR Classifier | Baseline Acc | Post-Mirage Acc | Post-`opt -O3` Acc |
| --- | --- | --- | --- |
| `nearest_centroid` | 0.675 | 0.6 | 0.55 |
| `knn_k3` | 0.675 | 0.35 | 0.4 |
| `gaussian_nb` | 0.6 | 0.475 | 0.475 |
