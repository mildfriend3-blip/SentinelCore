# SentinelCore v1.5.3 Reproducible Benchmark Report

Generated automatically by `python3 benchmarks/run_suite.py` with Ed25519 integrity manifest [benchmarks/latest_results.manifest.json](../benchmarks/latest_results.manifest.json) (and Sigstore OIDC CI attestation on GitHub Actions pushes via `actions/attest-build-provenance`).
Verify local manifest integrity anytime with `./scripts/verify_release.sh` or `python3 benchmarks/verify_artifact.py`.

## 1. Execution Environment & Cryptographic Provenance
- **Provenance Role:** Local Developer/Device Reproduction Snapshot (`ci_run_id=null` — run CI Pages artifact for `Linux/x86_64` + Z3/radare2)
- **OS / Architecture:** `Android` / `aarch64` (`Cortex-A55`, `8` logical CPUs, load `None`)
- **Compiler / Runtime:** `clang version 21.1.8` (`LLVM: 21.1.8`) | Python `3.14.10`
- **Timestamp (UTC) / Git Commit:** `2026-12-17T09:09:13Z` | `2696524d5b8b5057cf104f011562b18ac484d195` (`git_core_dirty=False`)
- **Source Tree SHA-256 (`source_tree_sha256`):** `a31c9d5759f90dccf9e188a654ec5580d56511e8c9570fd9f9b64305dabdf44a`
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
| 256 | 272 | 34.812 | 17.23 | 35.25 | True |
| 4096 | 4112 | 21.619 | 25.779 | 35.486 | True |
| 65536 | 65552 | 34.607 | 18.895 | 29.596 | True |

## 4. MirageCC -O2 Micro-Samples (`full` N=30 vs `balanced` N=30) & Realistic Workloads (`N=30`)
- **All Measured Trials Consistent & Exact Output Preserved:** `True`

| Sample | Timing Method | Full Overhead % | Balanced Overhead % | Skipped Hot Ops (`balanced`) | Full Wall % | Full IQR / Stdev (ms) | Binary Size Overhead % |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `crc_checksum.c` | `subprocess_wall_median (N=30 measured, 3 warmup)` | `+7.58%` | `+0.40%` | `14` | `+7.58%` | 1.2 / 0.85 | `+5.48%` |
| `license_verify.c` | `subprocess_wall_median (N=30 measured, 3 warmup)` | `-2.26%` | `-5.86%` | `1` | `-2.26%` | 0.291 / 2.922 | `+3.56%` |
| `quicksort_bench.c` | `subprocess_wall_median (N=30 measured, 3 warmup)` | `-12.93%` | `+2.52%` | `16` | `-12.93%` | 1.978 / 1.671 | `+8.09%` |
| `sub_overflow_edge.c` | `subprocess_wall_median (N=30 measured, 3 warmup)` | `+2.29%` | `-5.99%` | `0` | `+2.29%` | 0.547 / 0.419 | `+10.20%` |
| `xorshift_cipher.c` | `internal_clock_monotonic (N=30 measured, 3 warmup)` | `+193.71%` | `+0.37%` | `13` | `+128.35%` | 0.587 / 0.535 | `+8.64%` |

### Realistic Multi-Function Crypto/Compute Workloads (`internal_clock_monotonic`, `N=30` + 3 warmup)

| Workload | Baseline Median / Mean (ms) | Baseline 95% CI (ms) | Full Overhead % | Balanced Overhead % | Balanced Mean ± Stdev (ms) | Skipped Hot Ops |
| --- | --- | --- | --- | --- | --- | --- |
| `matrix_convolve.c` | 22.745 / 23.345 | `[22.692, 23.998]` | `+125.49%` | `-31.26%` | 28.553 ± 6.743 | `39` |
| `sha256_merkle_batch.c` | 23.794 / 23.933 | `[23.776, 24.089]` | `+131.07%` | `+1.54%` | 24.932 ± 1.034 | `50` |
| `spn_stream_cipher.c` | 14.742 / 15.087 | `[14.867, 15.307]` | `+20.60%` | `-8.74%` | 14.871 ± 0.356 | `40` |

## 5. 40-Kernel Reverse-Engineering, Constant Blinding & CFG Validation
- **40-Kernel Behaviour Preserved:** `True`
- **Stripped ELF (`-s`) Machine Instruction / Bool-Arith Expansion:** `+95.83%` / `+341.21%`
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
