# SentinelCore v1.4 Reproducible Benchmark Report

Generated automatically by `python3 benchmarks/run_suite.py` with Ed25519 integrity manifest [benchmarks/latest_results.manifest.json](../benchmarks/latest_results.manifest.json) (and Sigstore OIDC CI attestation on GitHub Actions pushes via `actions/attest-build-provenance`).
Verify local manifest integrity anytime with `./scripts/verify_release.sh` or `python3 benchmarks/verify_artifact.py`.

## 1. Execution Environment & Cryptographic Provenance
- **Provenance Role:** Local Developer/Device Reproduction Snapshot (`ci_run_id=null` — run CI Pages artifact for `Linux/x86_64` + Z3/radare2)
- **OS / Architecture:** `Android` / `aarch64` (`8` logical CPUs)
- **Compiler / Runtime:** `clang version 21.1.8` | Python `3.14.10`
- **Timestamp (UTC) / Git Commit:** `2026-12-17T03:57:56Z` | `af04dc862e9d8f1137b821d9892edf6825f3daf8` (`git_core_dirty=False`)
- **Source Tree SHA-256 (`source_tree_sha256`):** `a40ec0a7057a8e87d36d58b53e9f221d9a3a592a10d9c9a391260260f5976bad`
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
| 256 | 272 | 7.724 | 3.233 | 6.817 | True |
| 4096 | 4112 | 5.723 | 3.01 | 6.295 | True |
| 65536 | 65552 | 6.12 | 3.34 | 6.936 | True |

## 4. MirageCC -O2 Micro-Samples (`full` N=15 vs `balanced` N=9) & Realistic Workloads (`N=7`)
- **All Measured Trials Consistent & Exact Output Preserved:** `True`

| Sample | Timing Method | Full Overhead % | Balanced Overhead % | Skipped Hot Ops (`balanced`) | Full Wall % | Full IQR / Stdev (ms) | Binary Size Overhead % |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `crc_checksum.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `-15.95%` | `-2.16%` | `14` | `-15.95%` | 1.941 / 1.924 | `+5.48%` |
| `license_verify.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `-8.62%` | `+9.60%` | `1` | `-8.62%` | 2.246 / 1.514 | `+3.56%` |
| `quicksort_bench.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `+0.24%` | `-17.99%` | `14` | `+0.24%` | 1.228 / 0.786 | `+8.09%` |
| `sub_overflow_edge.c` | `subprocess_wall_median (N=15 measured, 2 warmup)` | `-4.69%` | `+37.20%` | `0` | `-4.69%` | 1.337 / 1.711 | `+10.20%` |
| `xorshift_cipher.c` | `internal_clock_monotonic (N=15 measured, 2 warmup)` | `+188.38%` | `+33.68%` | `13` | `+119.58%` | 0.576 / 0.513 | `+8.64%` |

### Realistic Multi-Function Crypto/Compute Workloads (`internal_clock_monotonic`, `N=7`)

| Workload | Baseline Median (ms) | Full Overhead % | Balanced Overhead % | Skipped Hot Ops (`balanced`) | Constant Blinds |
| --- | --- | --- | --- | --- | --- |
| `matrix_convolve.c` | 21.125 | `+127.38%` | `-2.80%` | `45` | `8` |
| `sha256_merkle_batch.c` | 22.162 | `+158.56%` | `+1.31%` | `48` | `8` |
| `spn_stream_cipher.c` | 17.231 | `+18.64%` | `+0.67%` | `40` | `7` |

## 5. 40-Kernel Reverse-Engineering, Constant Blinding & CFG Validation
- **40-Kernel Behaviour Preserved:** `True`
- **Stripped ELF (`-s`) Machine Instruction / Bool-Arith Expansion:** `+95.83%` / `+341.21%`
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
