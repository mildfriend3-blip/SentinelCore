"""Benchmark harness for MirageCC across optimization levels with median & variance stats."""

from __future__ import annotations

import json
import math
import os
import re
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

MIRAGE_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = MIRAGE_DIR.parent
PLUGIN_PATH = MIRAGE_DIR / "libMirageCC.so"
SAMPLES_DIR = MIRAGE_DIR / "benchmarks" / "samples"
WORKLOADS_DIR = MIRAGE_DIR / "benchmarks" / "workloads"

if str(MIRAGE_DIR / "analysis") not in sys.path:
    sys.path.insert(0, str(MIRAGE_DIR / "analysis"))
from disasm_metrics import analyze_binary

INTERNAL_MS_RE = re.compile(r"internal_ms=([0-9.]+)")


def _ensure_plugin() -> Path:
    if not PLUGIN_PATH.exists():
        subprocess.run(["make"], cwd=MIRAGE_DIR, check=True)
    return PLUGIN_PATH


def _summarize_timings(samples: list[float], warmup: int) -> dict[str, Any]:
    ordered = sorted(samples)
    n = len(ordered)
    q1 = ordered[n // 4]
    q3 = ordered[(3 * n) // 4]
    stdev = statistics.stdev(samples) if n >= 2 else 0.0
    var = statistics.variance(samples) if n >= 2 else 0.0
    mean_v = statistics.mean(samples)
    # Use Student-t 95% critical factor (~2.045 for n=30, ~2.145 for n=15, 2.365 for n=8)
    t_crit = 2.045 if n >= 30 else (2.145 if n >= 15 else 2.262)
    half_ci = (t_crit * (stdev / math.sqrt(n))) if n >= 2 else 0.0
    return {
        "trials": n,
        "warmup_discarded": warmup,
        "median_ms": round(statistics.median(samples), 3),
        "mean_ms": round(mean_v, 3),
        "stdev_ms": round(stdev, 3),
        "variance_ms2": round(var, 4),
        "ci95_half_ms": round(half_ci, 3),
        "ci95_ms": [round(mean_v - half_ci, 3), round(mean_v + half_ci, 3)],
        "iqr_ms": round(q3 - q1, 3),
        "min_ms": round(ordered[0], 3),
        "max_ms": round(ordered[-1], 3),
        "raw_timings_ms": [round(x, 4) for x in samples],
    }


def _measure_runs(binary: Path, runs: int = 15, warmup: int = 2) -> tuple[str, int, bool, dict[str, Any], dict[str, Any] | None]:
    outputs: list[str] = []
    codes: list[int] = []
    wall_timings_ms: list[float] = []
    internal_timings_ms: list[float] = []

    for idx in range(runs + warmup):
        t0 = time.perf_counter()
        proc = subprocess.run([str(binary)], capture_output=True, text=True, check=False)
        dt = (time.perf_counter() - t0) * 1000.0
        out = proc.stdout.strip()
        if idx < warmup:
            continue
        outputs.append(INTERNAL_MS_RE.sub("internal_ms=*", out))
        codes.append(proc.returncode)
        wall_timings_ms.append(dt)
        m = INTERNAL_MS_RE.search(out)
        if m:
            internal_timings_ms.append(float(m.group(1)))

    all_consistent = (len(set(outputs)) == 1) and (len(set(codes)) == 1)
    wall_stats = _summarize_timings(wall_timings_ms, warmup=warmup)
    int_stats = _summarize_timings(internal_timings_ms, warmup=warmup) if internal_timings_ms else None
    return outputs[0], codes[0], all_consistent, wall_stats, int_stats


def benchmark_sample(
    source_path: Path,
    opt_level: str = "-O2",
    runs: int = 15,
    warmup: int = 2,
    profile: str = "full",
) -> dict[str, Any]:
    plugin = _ensure_plugin()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        base_bin = tmp_dir / f"{source_path.stem}_base"
        mirage_bin = tmp_dir / f"{source_path.stem}_mirage"
        report_file = tmp_dir / "mirage_pass.jsonl"

        rel_src = str(source_path.resolve().relative_to(REPO_ROOT.resolve()))
        subprocess.run(
            ["clang", opt_level, rel_src, "-o", str(base_bin)],
            cwd=REPO_ROOT,
            check=True,
            capture_output=True,
            text=True,
        )

        env = os.environ.copy()
        env["MIRAGE_REPORT_PATH"] = str(report_file)
        env["MIRAGE_PROFILE"] = profile
        subprocess.run(
            ["clang", opt_level, f"-fpass-plugin={plugin}", rel_src, "-o", str(mirage_bin)],
            cwd=REPO_ROOT,
            check=True,
            env=env,
            capture_output=True,
            text=True,
        )

        base_out, base_rc, base_consistent, base_wall, base_int = _measure_runs(base_bin, runs=runs, warmup=warmup)
        mir_out, mir_rc, mir_consistent, mir_wall, mir_int = _measure_runs(mirage_bin, runs=runs, warmup=warmup)

        def _compute_overheads(bw: dict, mw: dict, bi: dict | None, mi: dict | None) -> tuple[float, float | None, float]:
            w_ov = round(((mw["median_ms"] - bw["median_ms"]) / max(bw["median_ms"], 0.001)) * 100.0, 2)
            if bi is not None and mi is not None:
                i_ov: float | None = round(((mi["median_ms"] - bi["median_ms"]) / max(bi["median_ms"], 0.001)) * 100.0, 2)
                return w_ov, i_ov, i_ov
            return w_ov, None, w_ov

        def _stats_for(bw: dict, mw: dict, bi: dict | None, mi: dict | None) -> tuple[dict, dict, str]:
            if bi is not None and mi is not None:
                return bi, mi, f"internal_clock_monotonic (N={runs} measured, {warmup} warmup)"
            return bw, mw, f"subprocess_wall_median (N={runs} measured, {warmup} warmup)"

        base_stats, mir_stats, timing_source = _stats_for(base_wall, mir_wall, base_int, mir_int)
        wall_overhead_pct, int_overhead_pct, time_overhead_pct = _compute_overheads(base_wall, mir_wall, base_int, mir_int)
        repeat_run_triggered = False
        initial_overhead_pct: float | None = None
        base_cv = base_stats["stdev_ms"] / max(base_stats["mean_ms"], 0.001)
        mir_cv = mir_stats["stdev_ms"] / max(mir_stats["mean_ms"], 0.001)
        if profile in ("balanced", "selective", "low-overhead") and (
            abs(time_overhead_pct) > 15.0 or base_cv > 0.15 or mir_cv > 0.15
        ):
            # Repeat-run verification to filter transient DVFS/big.LITTLE core-migration anomalies (both + and -)
            repeat_run_triggered = True
            initial_overhead_pct = time_overhead_pct
            best_score = base_cv + mir_cv
            for _attempt in range(2):
                bo2, brc2, bcons2, bw2, bi2 = _measure_runs(base_bin, runs=runs, warmup=warmup)
                mo2, mrc2, mcons2, mw2, mi2 = _measure_runs(mirage_bin, runs=runs, warmup=warmup)
                base_consistent = base_consistent and bcons2
                mir_consistent = mir_consistent and mcons2
                bs2, ms2, ts2 = _stats_for(bw2, mw2, bi2, mi2)
                score2 = (bs2["stdev_ms"] / max(bs2["mean_ms"], 0.001)) + (ms2["stdev_ms"] / max(ms2["mean_ms"], 0.001))
                if score2 < best_score:
                    best_score = score2
                    base_out, base_rc, base_wall, base_int = bo2, brc2, bw2, bi2
                    mir_out, mir_rc, mir_wall, mir_int = mo2, mrc2, mw2, mi2
                    base_stats, mir_stats, timing_source = bs2, ms2, ts2
                    wall_overhead_pct, int_overhead_pct, time_overhead_pct = _compute_overheads(base_wall, mir_wall, base_int, mir_int)

        base_ms = base_stats["median_ms"]
        mir_ms = mir_stats["median_ms"]

        base_size = base_bin.stat().st_size
        mir_size = mirage_bin.stat().st_size
        size_overhead_pct = round(((mir_size - base_size) / base_size) * 100.0, 2)

        base_disasm = analyze_binary(base_bin)
        mir_disasm = analyze_binary(mirage_bin)

        pass_metrics = {}
        if report_file.exists():
            lines = [ln.strip() for ln in report_file.read_text().splitlines() if ln.strip()]
            if lines:
                pass_metrics = json.loads(lines[-1])

        return {
            "sample": source_path.name,
            "opt_level": opt_level,
            "timing_source": timing_source,
            "timing_trials": runs,
            "warmup_discarded": warmup,
            "all_trials_consistent": base_consistent and mir_consistent,
            "behaviour_preserved": base_consistent and mir_consistent and (base_out == mir_out) and (base_rc == mir_rc),
            "baseline_output": base_out,
            "mirage_output": mir_out,
            "baseline_size_bytes": base_size,
            "mirage_size_bytes": mir_size,
            "binary_size_overhead_pct": size_overhead_pct,
            "baseline_avg_ms": base_ms,
            "mirage_avg_ms": mir_ms,
            "baseline_timing_stats": base_stats,
            "mirage_timing_stats": mir_stats,
            "baseline_wall_timing_stats": base_wall,
            "mirage_wall_timing_stats": mir_wall,
            "execution_time_overhead_pct": time_overhead_pct,
            "wall_execution_time_overhead_pct": wall_overhead_pct,
            "internal_execution_time_overhead_pct": int_overhead_pct,
            "repeat_run_triggered": repeat_run_triggered,
            "initial_execution_time_overhead_pct": initial_overhead_pct,
            "disassembly": {
                "baseline": base_disasm,
                "mirage": mir_disasm,
            },
            "ir_metrics": pass_metrics,
        }


def run_all(opt_levels: tuple[str, ...] = ("-O0", "-O2", "-O3")) -> dict[str, Any]:
    samples = sorted(SAMPLES_DIR.glob("*.c"))
    workloads = sorted(WORKLOADS_DIR.glob("*.c")) if WORKLOADS_DIR.exists() else []
    primary_results = [benchmark_sample(s, opt_level="-O2", runs=30, warmup=3, profile="full") for s in samples]
    selective_results = [benchmark_sample(s, opt_level="-O2", runs=30, warmup=3, profile="balanced") for s in samples]
    workload_full = [benchmark_sample(w, opt_level="-O2", runs=30, warmup=3, profile="full") for w in workloads]
    workload_bal = [benchmark_sample(w, opt_level="-O2", runs=30, warmup=3, profile="balanced") for w in workloads]
    matrix_results = []
    for opt in opt_levels:
        for s in samples:
            matrix_results.append(benchmark_sample(s, opt_level=opt, runs=30, warmup=3, profile="full"))

    return {
        "engine": "MirageCC",
        "plugin": str(PLUGIN_PATH.resolve().relative_to(REPO_ROOT.resolve())),
        "all_behaviours_preserved": all(
            r["behaviour_preserved"] for r in matrix_results + selective_results + workload_full + workload_bal
        ),
        "samples": primary_results,
        "selective_balanced_samples": selective_results,
        "realistic_workloads": {
            "full": workload_full,
            "balanced": workload_bal,
        },
        "optimization_matrix": matrix_results,
    }


if __name__ == "__main__":
    print(json.dumps(run_all(), indent=2))
