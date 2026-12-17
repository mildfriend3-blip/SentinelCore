# SentinelCore v1.5.2 Reproducible Benchmark Report

Generated automatically by `python3 benchmarks/run_suite.py` with Ed25519 integrity manifest [benchmarks/latest_results.manifest.json](../benchmarks/latest_results.manifest.json) (and Sigstore OIDC CI attestation on GitHub Actions pushes via `actions/attest-build-provenance`).
Verify local manifest integrity anytime with `./scripts/verify_release.sh` or `python3 benchmarks/verify_artifact.py`.

## 1. Execution Environment & Cryptographic Provenance
- **Provenance Role:** Local Developer/Device Reproduction Snapshot (`ci_run_id=null` — run CI Pages artifact for `Linux/x86_64` + Z3/radare2)
- **OS / Architecture:** `Android` / `aarch64` (`Cortex-A55`, `8` logical CPUs, load `None`)
- **Compiler / Runtime:** `clang version 21.1.8` (`LLVM: 21.1.8`) | Python `3.14.10`
- **Timestamp (UTC) / Git Commit:** `2026-12-17T06:53:03Z` | `f4c8d63b7c32cf9546ea08005da2e1ed01c87f2d` (`git_core_dirty=False`)
- **Source Tree SHA-256 (`source_tree_sha256`):** `6367970a3515471e00ee2f3658ec86eea240554c5894dac1456d920a02bd6b55`
- **CI Run ID:** `None`

## 2. Measurement Methodology & Timing Variance Disclosure
- **`subprocess_wall_median`**: 30 measured runs + 3 warmup runs discarded via Python `time.perf_counter()` across all -O2 samples, realistic workloads, and the `-O0/-O2/-O3` optimization matrix (with raw trial timings preserved in `latest_results.json` and automatic confirmation repeat-run on borderline balanced spikes).
- **`internal_clock_monotonic`**: Measured via `clock_gettime(CLOCK_MONOTONIC)` inside the binary compute loop (excludes process startup; `wall_execution_time_overhead_pct` is always recorded alongside).
- **Interpretation of Negative Deltas (No Speedup Claim):** Small negative `balanced` percentages (e.g., `-2.33%`, `-0.94%`, `-3.16%`) reflect run-to-run timing measurement noise/jitter within stdev, not an optimization speedup over un-obfuscated code.
- **Profile Comparison (`full` vs `balanced`)**: `full` applies constant blinding + uniform MBA across functions; `balanced` uses LLVM `DominatorTree` + `LoopInfo` + inter-procedural callsite heat analysis to skip hot-loop MBA (`loopDepth > 0` / loop callees) and skip per-call volatile constant spills inside hot-loop callees while retaining entry-hoisted constant blinding in callers and non-loop CFG transforms.
- **`adversarial_evaluation` reconciliation**: Reuses the exact `N=30` `-O2` sample measurements rather than re-running a separate 5-trial timing pass.

## 3. HalfLifeFS Cryptographic Latency & Audit Integrity
- **Audit Chain Valid:** `True` (`12` checked events)

| Plaintext Bytes | Ciphertext Bytes | Encrypt (ms) | Decrypt (ms) | Erase & Verify (ms) | Verified |
| --- | --- | --- | --- | --- | --- |
| 256 | 272 | 11.567 | 4.131 | 10.166 | True |
| 4096 | 4112 | 9.897 | 6.413 | 8.585 | True |
| 65536 | 65552 | 10.953 | 5.601 | 11.732 | True |

## 4. MirageCC -O2 Micro-Samples (`full` N=30 vs `balanced` N=30) & Realistic Workloads (`N=30`)
- **All Measured Trials Consistent & Exact Output Preserved:** `True`

| Sample | Timing Method | Full Overhead % | Balanced Overhead % | Skipped Hot Ops (`balanced`) | Full Wall % | Full IQR / Stdev (ms) | Binary Size Overhead % |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `crc_checksum.c` | `subprocess_wall_median (N=30 measured, 3 warmup)` | `-3.18%` | `-4.99%` | `14` | `-3.18%` | 0.483 / 0.352 | `+5.48%` |
| `license_verify.c` | `subprocess_wall_median (N=30 measured, 3 warmup)` | `-14.09%` | `-3.62%` | `1` | `-14.09%` | 0.757 / 1.114 | `+3.56%` |
| `quicksort_bench.c` | `subprocess_wall_median (N=30 measured, 3 warmup)` | `-8.65%` | `+11.21%` | `16` | `-8.65%` | 0.615 / 0.578 | `+8.09%` |
| `sub_overflow_edge.c` | `subprocess_wall_median (N=30 measured, 3 warmup)` | `-11.51%` | `+5.60%` | `0` | `-11.51%` | 0.79 / 0.524 | `+10.20%` |
| `xorshift_cipher.c` | `internal_clock_monotonic (N=30 measured, 3 warmup)` | `+193.57%` | `+0.28%` | `13` | `+117.69%` | 0.29 / 0.191 | `+8.64%` |

### Realistic Multi-Function Crypto/Compute Workloads (`internal_clock_monotonic`, `N=30` + 3 warmup)

| Workload | Baseline Median / Mean (ms) | Baseline 95% CI (ms) | Full Overhead % | Balanced Overhead % | Balanced Mean ± Stdev (ms) | Skipped Hot Ops |
| --- | --- | --- | --- | --- | --- | --- |
| `matrix_convolve.c` | 21.205 / 21.556 | `[21.295, 21.817]` | `+126.76%` | `+0.99%` | 27.788 ± 33.749 | `39` |
| `sha256_merkle_batch.c` | 22.351 / 22.443 | `[22.324, 22.562]` | `+129.73%` | `+0.73%` | 22.496 ± 0.262 | `50` |
| `spn_stream_cipher.c` | 13.804 / 13.871 | `[13.724, 14.018]` | `+20.89%` | `-0.97%` | 14.007 ± 0.605 | `40` |

## 5. 40-Kernel Reverse-Engineering, Constant Blinding & CFG Validation
- **40-Kernel Behaviour Preserved:** `True`
- **Stripped ELF (`-s`) Machine Instruction / Bool-Arith Expansion:** `+95.81%` / `+341.21%`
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
