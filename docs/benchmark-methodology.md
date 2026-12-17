# Benchmark Methodology & Statistical Controls

## 1. Paired Experimental Design

Implemented across [`mirage-engine/benchmarks/run_benchmarks.py`](../mirage-engine/benchmarks/run_benchmarks.py) and [`benchmarks/run_suite.py`](../benchmarks/run_suite.py):

- **Sample Size & Warmup:** Every micro-benchmark and realistic workload executes **`N = 30` paired trials** preceded by **`3` warmup runs**.
- **Randomized Interleaved Ordering (`AB` / `BA`):** Within each trial, baseline and MirageCC binaries execute back-to-back in deterministic `crc32`-seeded random `AB` or `BA` order (`pairing_seed` recorded) to neutralize slow thermal throttling and background scheduler drift.
- **CPU Affinity Pinning (`cpu_affinity_core`):** Child worker processes pin execution to a single logical core via `os.sched_setaffinity(0, {core})` (when supported by the host kernel) to prevent big.LITTLE or multi-socket core migration. Host DVFS frequency scaling within a core cannot be locked without privileged kernel governor control, so residual host jitter is reported explicitly rather than hidden.
- **Dual Clocks:** Records both compute-loop `internal_clock_monotonic` (excluding loader/`execve` startup) and full subprocess wall-clock timing (`wall_execution_time_overhead_pct`, `paired_wall_timing_stats`).

## 2. Paired Statistics & Inconclusive Classification

For every paired sample:

- Computes per-trial differences (`mirage_i - baseline_i`), retaining raw `raw_timings_ms` arrays.
- Computes paired Student-t **95% confidence intervals** (`paired_ci95_ms`, `paired_ci95_pct`, `paired_ci95_width_pct`).
- Assigns explicit `measurement_status` (`pass`, `inconclusive`, or `fail`) and flags wide variance (`> 25%` paired CI width budget or uncertainty spanning acceptance bounds).
- Negative sub-percent deltas under `MIRAGE_PROFILE=balanced` are documented explicitly as host timing variance within paired confidence intervals, **not** an optimization speedup.

## 3. Regression Gate & Cross-Environment Guard (`benchmarks/check_regressions.py`)

- Validates `>= 30` paired trials and intact raw timing arrays before evaluating thresholds across all `5` balanced micro-samples and `3` balanced workloads.
- Fails closed on unresolved `inconclusive` items (`find_inconclusive_measurements()`) or failed tests/behaviors.
- **`--compare` Provenance Guard:** Rejects cross-environment comparisons if OS, architecture, `cpu_model`, `cpu_count`, or Clang/LLVM versions diverge — keeping `local-android-aarch64` (`ci_run_id=null`) strictly separate from `ci-linux-x86_64` Sigstore-attested runs.

## 4. Cryptographic Integrity & Provenance

- Local runs sign [`benchmarks/latest_results.json`](../benchmarks/latest_results.json) with an Ed25519 manifest ([`benchmarks/latest_results.manifest.json`](../benchmarks/latest_results.manifest.json)) including `source_tree_sha256` and `git_core_dirty`.
- Push builds on `main` additionally mint GitHub OIDC Sigstore provenance attestations for `benchmarks/latest_results.json`, `benchmarks/latest_results.manifest.json`, `docs/benchmark-report.md`, `dashboard/benchmarks.json`, and `sbom.cdx.json`.
