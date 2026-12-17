# SentinelCore v1.5.1 Reproducible Benchmark Report

Generated automatically by `python3 benchmarks/run_suite.py` with Ed25519 integrity manifest [benchmarks/latest_results.manifest.json](../benchmarks/latest_results.manifest.json) (and Sigstore OIDC CI attestation on GitHub Actions pushes via `actions/attest-build-provenance`).
Verify local manifest integrity anytime with `./scripts/verify_release.sh` or `python3 benchmarks/verify_artifact.py`.

## 1. Execution Environment & Cryptographic Provenance
- **Provenance Role:** Local Developer/Device Reproduction Snapshot (`ci_run_id=null` — run CI Pages artifact for `Linux/x86_64` + Z3/radare2)
- **OS / Architecture:** `Android` / `aarch64` (`8` logical CPUs)
- **Compiler / Runtime:** `clang version 21.1.8` | Python `3.14.10`
- **Timestamp (UTC) / Git Commit:** `2026-12-17T05:22:59Z` | `04b1730a34b5b0b09b5c249d0972d2158e241378` (`git_core_dirty=False`)
- **Source Tree SHA-256 (`source_tree_sha256`):** `ef4711388dcc9d3248015fd6e7550ea65e6d45981c6c547509665390d0051682`
- **CI Run ID:** `None`

## 2. Measurement Methodology & Timing Variance Disclosure
- **`subprocess_wall_median`**: 30 measured runs + 3 warmup runs discarded via Python `time.perf_counter()` around child execution for -O2 samples & realistic workloads (9+2 in opt-level matrix).
- **`internal_clock_monotonic`**: Measured via `clock_gettime(CLOCK_MONOTONIC)` inside the binary compute loop (excludes process startup; `wall_execution_time_overhead_pct` is always recorded alongside).
- **Interpretation of Negative Deltas (No Speedup Claim):** Small negative `balanced` percentages (e.g., `-2.33%`, `-0.94%`, `-3.16%`) reflect run-to-run timing measurement noise/jitter within stdev, not an optimization speedup over un-obfuscated code.
- **Profile Comparison (`full` vs `balanced`)**: `full` applies constant blinding + uniform MBA across functions; `balanced` uses LLVM `DominatorTree` + `LoopInfo` + inter-procedural callsite heat analysis to skip hot-loop MBA (`loopDepth > 0` / loop callees) and skip per-call volatile constant spills inside hot-loop callees while retaining entry-hoisted constant blinding in callers and non-loop CFG transforms.
- **`adversarial_evaluation` reconciliation**: Reuses the exact `N=30` `-O2` sample measurements rather than re-running a separate 5-trial timing pass.

## 3. HalfLifeFS Cryptographic Latency & Audit Integrity
- **Audit Chain Valid:** `True` (`12` checked events)

| Plaintext Bytes | Ciphertext Bytes | Encrypt (ms) | Decrypt (ms) | Erase & Verify (ms) | Verified |
| --- | --- | --- | --- | --- | --- |
| 256 | 272 | 10.844 | 4.409 | 14.041 | True |
| 4096 | 4112 | 10.244 | 5.708 | 17.416 | True |
| 65536 | 65552 | 14.681 | 6.92 | 13.698 | True |

## 4. MirageCC -O2 Micro-Samples (`full` N=30 vs `balanced` N=30) & Realistic Workloads (`N=30`)
- **All Measured Trials Consistent & Exact Output Preserved:** `True`

| Sample | Timing Method | Full Overhead % | Balanced Overhead % | Skipped Hot Ops (`balanced`) | Full Wall % | Full IQR / Stdev (ms) | Binary Size Overhead % |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `crc_checksum.c` | `subprocess_wall_median (N=30 measured, 3 warmup)` | `+16.44%` | `-0.18%` | `14` | `+16.44%` | 1.557 / 8.507 | `+5.48%` |
| `license_verify.c` | `subprocess_wall_median (N=30 measured, 3 warmup)` | `-0.63%` | `+9.04%` | `1` | `-0.63%` | 2.196 / 1.953 | `+3.56%` |
| `quicksort_bench.c` | `subprocess_wall_median (N=30 measured, 3 warmup)` | `+9.69%` | `+0.98%` | `14` | `+9.69%` | 2.008 / 1.644 | `+8.09%` |
| `sub_overflow_edge.c` | `subprocess_wall_median (N=30 measured, 3 warmup)` | `+30.07%` | `+5.19%` | `0` | `+30.07%` | 1.442 / 0.935 | `+10.20%` |
| `xorshift_cipher.c` | `internal_clock_monotonic (N=30 measured, 3 warmup)` | `+194.05%` | `+0.61%` | `11` | `+119.91%` | 0.34 / 0.451 | `+8.64%` |

### Realistic Multi-Function Crypto/Compute Workloads (`internal_clock_monotonic`, `N=30` + 3 warmup)

| Workload | Baseline Median / Mean (ms) | Baseline 95% CI (ms) | Full Overhead % | Balanced Overhead % | Balanced Mean ± Stdev (ms) | Skipped Hot Ops |
| --- | --- | --- | --- | --- | --- | --- |
| `matrix_convolve.c` | 21.126 / 21.474 | `[21.219, 21.728]` | `+125.19%` | `-2.03%` | 21.137 ± 0.04 | `37` |
| `sha256_merkle_batch.c` | 22.206 / 22.831 | `[22.49, 23.172]` | `+130.48%` | `+0.33%` | 22.518 ± 0.594 | `48` |
| `spn_stream_cipher.c` | 13.675 / 13.7 | `[13.672, 13.728]` | `+20.83%` | `-0.73%` | 13.668 ± 0.034 | `38` |

## 5. 40-Kernel Reverse-Engineering, Constant Blinding & CFG Validation
- **40-Kernel Behaviour Preserved:** `True`
- **Stripped ELF (`-s`) Machine Instruction / Bool-Arith Expansion:** `+95.87%` / `+341.07%`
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
