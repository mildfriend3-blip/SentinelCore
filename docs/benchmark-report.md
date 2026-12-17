# SentinelCore v1.5.3 Reproducible Benchmark Report

Generated automatically by `python3 benchmarks/run_suite.py` with Ed25519 integrity manifest [benchmarks/latest_results.manifest.json](../benchmarks/latest_results.manifest.json) (and Sigstore OIDC CI attestation on GitHub Actions pushes via `actions/attest-build-provenance`).
Verify local manifest integrity anytime with `./scripts/verify_release.sh` or `python3 benchmarks/verify_artifact.py`.

## 1. Execution Environment & Cryptographic Provenance
- **Provenance Role:** Local Developer/Device Reproduction Snapshot (`ci_run_id=null` — run CI Pages artifact for `Linux/x86_64` + Z3/radare2)
- **OS / Architecture:** `Android` / `aarch64` (`Cortex-A55`, `8` logical CPUs, load `None`)
- **Compiler / Runtime:** `clang version 21.1.8` (`LLVM: 21.1.8`) | Python `3.14.10`
- **Timestamp (UTC) / Git Commit:** `2026-12-17T09:25:10Z` | `4c6612a3d3997910c601475892f3b770fc61c4a9` (`git_core_dirty=False`)
- **Source Tree SHA-256 (`source_tree_sha256`):** `07fc426134e382e4d50e52f86900ec5975a8829aa226e746cee11fe4f9f10b5b`
- **CI Run ID:** `None`

## 2. Measurement Methodology & Timing Variance Disclosure
- **`subprocess_wall_median`**: 30 measured runs + 3 warmup runs discarded via Python `time.perf_counter()` across all -O2 samples, realistic workloads, and the `-O0/-O2/-O3` optimization matrix (with raw trial timings preserved in `latest_results.json` and automatic confirmation repeat-run on borderline balanced spikes).
- **`internal_clock_monotonic`**: Measured via `clock_gettime(CLOCK_MONOTONIC)` inside the binary compute loop (excludes process startup; `wall_execution_time_overhead_pct` is always recorded alongside).
- **Interpretation of Negative Deltas (No Speedup Claim):** Negative `balanced` percentages (including large negative or bimodal swings on unpinned heterogeneous mobile big.LITTLE SoCs) reflect OS core-scheduling, DVFS frequency changes, or run-to-run measurement variance — never an optimization speedup over un-obfuscated code.
- **Profile Comparison (`full` vs `balanced`)**: `full` applies constant blinding + uniform MBA across functions; `balanced` uses LLVM `DominatorTree` + `LoopInfo` + inter-procedural callsite heat analysis to skip hot-loop MBA (`loopDepth > 0` / loop callees) and skip per-call volatile constant spills inside hot-loop callees while retaining entry-hoisted constant blinding in callers and non-loop CFG transforms.
- **`adversarial_evaluation` reconciliation**: Reuses the exact `N=30` `-O2` sample measurements rather than re-running a separate 5-trial timing pass.

## 3. HalfLifeFS Cryptographic Latency & Audit Integrity
- **Audit Chain Valid:** `True` (`12` checked events)

| Plaintext Bytes | Ciphertext Bytes | Encrypt (ms) | Decrypt (ms) | Erase & Verify (ms) | Verified |
| --- | --- | --- | --- | --- | --- |
| 256 | 272 | 26.046 | 14.595 | 22.907 | True |
| 4096 | 4112 | 20.301 | 14.729 | 25.463 | True |
| 65536 | 65552 | 24.198 | 17.29 | 14.543 | True |

## 4. MirageCC -O2 Micro-Samples (`full` N=30 vs `balanced` N=30) & Realistic Workloads (`N=30`)
- **All Measured Trials Consistent & Exact Output Preserved:** `True`

| Sample | Timing Method | Full Overhead % | Balanced Overhead % | Skipped Hot Ops (`balanced`) | Full Wall % | Full IQR / Stdev (ms) | Binary Size Overhead % |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `crc_checksum.c` | `subprocess_wall_median (N=30 measured, 3 warmup)` | `-15.15%` | `-2.70%` | `14` | `-15.15%` | 0.694 / 0.361 | `+5.48%` |
| `license_verify.c` | `subprocess_wall_median (N=30 measured, 3 warmup)` | `+1.80%` | `+24.52%` | `1` | `+1.80%` | 1.004 / 0.764 | `+3.56%` |
| `quicksort_bench.c` | `subprocess_wall_median (N=30 measured, 3 warmup)` | `+13.31%` | `-11.65%` | `16` | `+13.31%` | 5.188 / 3.963 | `+8.09%` |
| `sub_overflow_edge.c` | `subprocess_wall_median (N=30 measured, 3 warmup)` | `+16.33%` | `-3.03%` | `0` | `+16.33%` | 12.258 / 14.285 | `+10.20%` |
| `xorshift_cipher.c` | `internal_clock_monotonic (N=30 measured, 3 warmup)` | `+91.70%` | `+6.92%` | `13` | `+46.49%` | 33.582 / 23.194 | `+8.64%` |

### Realistic Multi-Function Crypto/Compute Workloads (`internal_clock_monotonic`, `N=30` + 3 warmup)

| Workload | Baseline Median / Mean (ms) | Baseline 95% CI (ms) | Full Overhead % | Balanced Overhead % | Balanced Mean ± Stdev (ms) | Skipped Hot Ops |
| --- | --- | --- | --- | --- | --- | --- |
| `matrix_convolve.c` | 25.25 / 27.337 | `[25.325, 29.349]` | `+129.84%` | `+4.37%` | 26.423 ± 4.741 | `39` |
| `sha256_merkle_batch.c` | 24.355 / 30.461 | `[26.645, 34.277]` | `+126.45%` | `-1.32%` | 24.479 ± 0.963 | `50` |
| `spn_stream_cipher.c` | 14.873 / 16.275 | `[14.818, 17.732]` | `+21.97%` | `-0.81%` | 15.426 ± 1.312 | `40` |

## 5. 40-Kernel Reverse-Engineering, Constant Blinding & CFG Validation
- **40-Kernel Behaviour Preserved:** `True`
- **Stripped ELF (`-s`) Machine Instruction / Bool-Arith Expansion:** `+95.85%` / `+341.14%`
- **Stripped Object Native Basic-Block Expansion / McCabe Delta:** `+86.67%` / `+0.05`
- **CFG Ground-Truth Validation vs `LLVM opt -passes=dot-cfg`:** LLVM `.dot` BB expansion `+129.26%` | MAE delta `1.95` BBs | Pearson `r=0.968` across 80 IR/native pairs
- **40-Kernel Constant Exposure Audit (`25` kernels with hex literals):** `0/50` recovered (`0.0` exposure rate after entry-hoisted XOR blinding)
- **LLVM `opt -O3` Recovery (`expression_recovery_rate` / `cfg_simplification_rate` / `survival_ratio`):** `0.234` / `0.0` / `0.84`
- **Structural SSA MBA Pattern Oracle Hits (Pre-O3 -> Post-O3 Residual):** `422` → `137`
- **Z3 SMT IR & MBA Oracle:** `not_installed_on_host`
- **External Headless Decompiler (`radare2/rizin`):** `not_installed_on_host`

| Structural IR Classifier | Baseline Acc | Post-Mirage Acc | Post-`opt -O3` Acc |
| --- | --- | --- | --- |
| `nearest_centroid` | 0.675 | 0.6 | 0.55 |
| `knn_k3` | 0.675 | 0.35 | 0.4 |
| `gaussian_nb` | 0.6 | 0.475 | 0.475 |
