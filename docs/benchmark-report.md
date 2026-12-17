# SentinelCore v1.4 Reproducible Benchmark Report

Generated automatically by `python3 benchmarks/run_suite.py` with Ed25519 integrity manifest [benchmarks/latest_results.manifest.json](../benchmarks/latest_results.manifest.json) (and Sigstore OIDC CI attestation on GitHub Actions pushes via `actions/attest-build-provenance`).
Verify local manifest integrity anytime with `./scripts/verify_release.sh` or `python3 benchmarks/verify_artifact.py`.

## 1. Execution Environment & Cryptographic Provenance
- **Provenance Role:** Local Developer/Device Reproduction Snapshot (`ci_run_id=null` — run CI Pages artifact for `Linux/x86_64` + Z3/radare2)
- **OS / Architecture:** `Android` / `aarch64` (`8` logical CPUs)
- **Compiler / Runtime:** `clang version 21.1.8` | Python `3.14.10`
- **Timestamp (UTC) / Git Commit:** `2026-12-17T03:37:30Z` | `59b969c5ca0ec2f0c2dca0987cea232f133fb8e8` (`git_core_dirty=False`)
- **Source Tree SHA-256 (`source_tree_sha256`):** `c3a4687e3cd0499c42419dbb2b3bfa18b8f6998deba83432729149fdf085ac1d`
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
| 256 | 272 | 7.596 | 3.509 | 6.634 | True |
| 4096 | 4112 | 5.211 | 3.176 | 6.402 | True |
| 65536 | 65552 | 5.801 | 3.319 | 6.27 | True |

## 4. MirageCC -O2 Micro-Samples (`full` N=15 vs `balanced` N=9) & Realistic Workloads (`N=7`)
- **All Measured Trials Consistent & Exact Output Preserved:** `True`

| Sample | Timing Method | Full Overhead % | Balanced Overhead % | Skipped Hot Ops (`balanced`) | Full Wall % | Full IQR / Stdev (ms) | Binary Size Overhead % |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `crc_checksum.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `+8.41%` | `+9.98%` | `14` | `+8.41%` | 0.463 / 0.306 | `+5.48%` |
| `license_verify.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `+1.27%` | `-29.57%` | `1` | `+1.27%` | 0.464 / 0.315 | `+3.56%` |
| `quicksort_bench.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `+5.23%` | `+14.82%` | `14` | `+5.23%` | 1.37 / 0.876 | `+8.09%` |
| `sub_overflow_edge.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `-6.29%` | `+19.49%` | `0` | `-6.29%` | 5.572 / 3.401 | `+10.20%` |
| `xorshift_cipher.c` | `internal_clock_monotonic (N=15 measured, 2 warmup)` | `+180.75%` | `+113.35%` | `13` | `+135.59%` | 25.191 / 17.082 | `+8.64%` |

### Realistic Multi-Function Crypto/Compute Workloads (`internal_clock_monotonic`, `N=7`)

| Workload | Baseline Median (ms) | Full Overhead % | Balanced Overhead % | Skipped Hot Ops (`balanced`) | Constant Blinds |
| --- | --- | --- | --- | --- | --- |
| `matrix_convolve.c` | 21.15 | `+127.96%` | `+0.11%` | `45` | `8` |
| `sha256_merkle_batch.c` | 52.005 | `+49.29%` | `-0.88%` | `48` | `8` |
| `spn_stream_cipher.c` | 13.876 | `+22.54%` | `-0.94%` | `40` | `7` |

## 5. 40-Kernel Reverse-Engineering, Constant Blinding & CFG Validation
- **40-Kernel Behaviour Preserved:** `True`
- **Stripped ELF (`-s`) Machine Instruction / Bool-Arith Expansion:** `+95.87%` / `+341.14%`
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
