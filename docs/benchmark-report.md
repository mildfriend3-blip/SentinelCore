# SentinelCore v2.0.0-rc.1 Reproducible Benchmark Report

Generated automatically by `python3 benchmarks/run_suite.py` with Ed25519 integrity manifest [benchmarks/latest_results.manifest.json](../benchmarks/latest_results.manifest.json) (and Sigstore OIDC CI attestation on GitHub Actions pushes via `actions/attest-build-provenance`).
Verify local manifest integrity anytime with `./scripts/verify_release.sh` or `python3 benchmarks/verify_artifact.py`.

## 1. Execution Environment & Cryptographic Provenance
- **Provenance Role:** Local Developer/Device Reproduction Snapshot (`ci_run_id=null` — run CI Pages artifact for `Linux/x86_64` + Z3/radare2)
- **OS / Architecture:** `Android` / `aarch64` (`Cortex-A55`, `8` logical CPUs, load `None`)
- **Compiler / Runtime:** `clang version 21.1.8` (`LLVM: 21.1.8`) | Python `3.14.10`
- **Timestamp (UTC) / Git Commit:** `2026-12-18T02:44:39Z` | `c803c92e8925099e477f6d11805e3aa26dfcdc37` (`git_core_dirty=False`)
- **Source Tree SHA-256 (`source_tree_sha256`):** `8d929a6b667ef94ce8c3ac7ea161d8e6144e72e41acf31a2d11dcc298d9b3377`
- **CI Run ID:** `None`

## 2. Measurement Methodology & Experimental Controls
- **Randomized Interleaved Paired Ordering (`AB`/`BA`):** Every `N=30` (+3 warmup) trial runs the baseline and transformed binaries back-to-back in deterministic `crc32`-seeded random `AB` / `BA` order (`execution_order_mode=randomized_interleaved_paired`, `pairing_seed` recorded per sample) to cancel slow thermal drift and background load trends.
- **CPU Core Pinning (`cpu_affinity_core`):** Child benchmark processes call `os.sched_setaffinity(0, {core})` via `preexec_fn` (when exposed by the host OS) to eliminate big.LITTLE core migration between paired runs. Note: host DVFS frequency scaling within a single core cannot be locked without privileged kernel governor control, so residual variance is quantified via paired confidence intervals.
- **Paired Student-t 95% Confidence Intervals & Explicit `inconclusive` Classification:** Each sample computes `paired_timing_stats` (`mirage_i - baseline_i` mean/median diff, stdev, `paired_ci95_ms`, `paired_ci95_pct`, and `paired_ci95_width_pct`) alongside unpaired stats, and emits `measurement_status` (`pass`, `inconclusive`, or `fail`) whenever uncertainty spans acceptable bounds or exceeds the 25% paired CI width budget.
- **`internal_clock_monotonic` vs `subprocess_wall`:** Compute-loop internal monotonic timing excludes `execve`/loader startup; `paired_wall_timing_stats` and `wall_execution_time_overhead_pct` are always recorded alongside. Negative `balanced` deltas reflect host timing variance within paired confidence intervals — never an optimization speedup.
- **Profile Comparison (`full` vs `balanced`):** `full` applies constant blinding + uniform MBA across functions; `balanced` uses LLVM `DominatorTree` + `LoopInfo` + ABI-aware inter-procedural callsite heat analysis to skip hot-loop MBA (`loopDepth > 0` / loop callees) and per-call volatile constant spills inside hot-loop callees while retaining entry-hoisted constant blinding in callers and non-loop CFG transforms.
- **`adversarial_evaluation` reconciliation:** Reuses the exact `N=30` `-O2` sample measurements rather than re-running a separate timing pass.

## 3. HalfLifeFS Cryptographic Latency & Audit Integrity
- **Audit Chain Valid:** `True` (`12` checked events)

| Plaintext Bytes | Ciphertext Bytes | Encrypt (ms) | Decrypt (ms) | Erase & Verify (ms) | Verified |
| --- | --- | --- | --- | --- | --- |
| 256 | 272 | 10.652 | 3.485 | 8.99 | True |
| 4096 | 4112 | 7.799 | 6.779 | 6.854 | True |
| 65536 | 65552 | 6.068 | 4.019 | 7.213 | True |

## 4. MirageCC -O2 Micro-Samples (`full` N=30 paired vs `balanced` N=30 paired) & Realistic Workloads
- **All Measured Trials Consistent & Exact Output Preserved:** `True`

| Sample | Timing Method | Full Overhead % | Balanced Overhead % | Balanced Paired 95% CI % | Status (`balanced`) | Skipped Hot Ops (`balanced`) | Binary Size Overhead % |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `crc_checksum.c` | `subprocess_wall_paired_median (N=30 paired, 3 warmup, core=7)` | `+5.23%` | `-2.86%` | `[-10.67%, +3.50%]` | `pass` | `14` | `+5.48%` |
| `license_verify.c` | `subprocess_wall_paired_median (N=30 paired, 3 warmup, core=7)` | `-3.98%` | `-2.58%` | `[-7.68%, +5.96%]` | `pass` | `1` | `+3.56%` |
| `quicksort_bench.c` | `subprocess_wall_paired_median (N=30 paired, 3 warmup, core=7)` | `+1.10%` | `+0.33%` | `[-7.56%, +8.84%]` | `pass` | `16` | `+8.09%` |
| `sub_overflow_edge.c` | `subprocess_wall_paired_median (N=30 paired, 3 warmup, core=7)` | `+0.21%` | `-5.93%` | `[-20.74%, +12.12%]` | `pass` | `0` | `+10.20%` |
| `xorshift_cipher.c` | `internal_clock_monotonic_paired (N=30 paired, 3 warmup, core=7)` | `+208.14%` | `+1.85%` | `[-4.77%, +8.38%]` | `pass` | `13` | `+8.64%` |

### Realistic Multi-Function Crypto/Compute Workloads (`internal_clock_monotonic_paired`, `N=30` paired + 3 warmup)

| Workload | Baseline Median / Mean (ms) | Full Overhead % | Balanced Overhead % | Balanced Paired 95% CI % | Status (`balanced`) | Skipped Hot Ops |
| --- | --- | --- | --- | --- | --- | --- |
| `matrix_convolve.c` | 21.38 / 21.543 | `+124.78%` | `+0.73%` | `[-1.49%, +4.21%]` | `pass` | `39` |
| `sha256_merkle_batch.c` | 23.972 / 23.834 | `+117.60%` | `+0.52%` | `[-3.45%, +0.74%]` | `pass` | `50` |
| `spn_stream_cipher.c` | 14.404 / 14.699 | `+18.24%` | `-0.10%` | `[-0.89%, +0.46%]` | `pass` | `40` |

### Paired Measurement Uncertainty Audit (`inconclusive_count=0`)
- **All `-O2` samples and realistic workloads completed within statistical precision bounds (`0` inconclusive measurements).**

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
