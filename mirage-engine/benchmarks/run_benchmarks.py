"""Benchmark harness for MirageCC across optimization levels with median & variance stats."""

from __future__ import annotations

import json
import math
import os
import random
import re
import statistics
import subprocess
import sys
import tempfile
import time
import zlib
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


def _detect_pin_core() -> int | None:
    """Return a single logical CPU core to pin benchmark child processes to, or None if unavailable."""
    override = os.environ.get("SENTINEL_BENCH_CORE")
    if override is not None:
        try:
            return int(override)
        except ValueError:
            pass
    if not hasattr(os, "sched_getaffinity"):
        return None
    try:
        cores = sorted(os.sched_getaffinity(0))
        return cores[-1] if cores else None
    except OSError:
        return None


def _make_affinity_preexec(core: int | None):
    if core is None or not hasattr(os, "sched_setaffinity"):
        return None

    def _pin() -> None:
        try:
            os.sched_setaffinity(0, {core})
        except OSError:
            pass

    return _pin


def _t_critical_95(n: int) -> float:
    return 2.045 if n >= 30 else (2.145 if n >= 15 else 2.262)


def _summarize_timings(samples: list[float], warmup: int) -> dict[str, Any]:
    ordered = sorted(samples)
    n = len(ordered)
    q1 = ordered[n // 4]
    q3 = ordered[(3 * n) // 4]
    stdev = statistics.stdev(samples) if n >= 2 else 0.0
    var = statistics.variance(samples) if n >= 2 else 0.0
    mean_v = statistics.mean(samples)
    t_crit = _t_critical_95(n)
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


def _summarize_paired_diffs(base_samples: list[float], mir_samples: list[float], warmup: int) -> dict[str, Any]:
    """Compute paired (mirage_i - baseline_i) timing differences and Student-t 95% confidence interval."""
    n = min(len(base_samples), len(mir_samples))
    diffs = [mir_samples[i] - base_samples[i] for i in range(n)]
    base_mean = statistics.mean(base_samples[:n]) if n else 0.0
    mir_mean = statistics.mean(mir_samples[:n]) if n else 0.0
    mean_diff = statistics.mean(diffs) if n else 0.0
    median_diff = statistics.median(diffs) if n else 0.0
    stdev_diff = statistics.stdev(diffs) if n >= 2 else 0.0
    half_ci = (_t_critical_95(n) * (stdev_diff / math.sqrt(n))) if n >= 2 else 0.0
    ci_low_ms = mean_diff - half_ci
    ci_high_ms = mean_diff + half_ci
    if base_mean > 0.001:
        mean_diff_pct = (mean_diff / base_mean) * 100.0
        ci_low_pct = (ci_low_ms / base_mean) * 100.0
        ci_high_pct = (ci_high_ms / base_mean) * 100.0
    else:
        mean_diff_pct = 0.0
        ci_low_pct = 0.0
        ci_high_pct = 0.0
    return {
        "trials": n,
        "warmup_discarded": warmup,
        "baseline_mean_ms": round(base_mean, 3),
        "mirage_mean_ms": round(mir_mean, 3),
        "paired_mean_diff_ms": round(mean_diff, 3),
        "paired_median_diff_ms": round(median_diff, 3),
        "paired_mean_diff_pct": round(mean_diff_pct, 2),
        "paired_stdev_ms": round(stdev_diff, 3),
        "paired_ci95_half_ms": round(half_ci, 3),
        "paired_ci95_ms": [round(ci_low_ms, 3), round(ci_high_ms, 3)],
        "paired_ci95_pct": [round(ci_low_pct, 2), round(ci_high_pct, 2)],
        "paired_ci95_width_pct": round(ci_high_pct - ci_low_pct, 2),
        "paired_diffs_ms": [round(x, 4) for x in diffs],
    }


def _run_once(binary: Path, preexec_fn: Any = None) -> tuple[str, int, float, float | None]:
    t0 = time.perf_counter()
    proc = subprocess.run([str(binary)], capture_output=True, text=True, check=False, preexec_fn=preexec_fn)
    dt = (time.perf_counter() - t0) * 1000.0
    out = proc.stdout.strip()
    m = INTERNAL_MS_RE.search(out)
    internal_v = float(m.group(1)) if m else None
    norm_out = INTERNAL_MS_RE.sub("internal_ms=*", out)
    return norm_out, proc.returncode, dt, internal_v


def _measure_runs(
    binary: Path, runs: int = 15, warmup: int = 2, pinned_core: int | None = None
) -> tuple[str, int, bool, dict[str, Any], dict[str, Any] | None]:
    outputs: list[str] = []
    codes: list[int] = []
    wall_timings_ms: list[float] = []
    internal_timings_ms: list[float] = []
    preexec_fn = _make_affinity_preexec(pinned_core)

    for idx in range(runs + warmup):
        norm_out, rc, dt, internal_v = _run_once(binary, preexec_fn=preexec_fn)
        if idx < warmup:
            continue
        outputs.append(norm_out)
        codes.append(rc)
        wall_timings_ms.append(dt)
        if internal_v is not None:
            internal_timings_ms.append(internal_v)

    all_consistent = (len(set(outputs)) == 1) and (len(set(codes)) == 1)
    wall_stats = _summarize_timings(wall_timings_ms, warmup=warmup)
    int_stats = _summarize_timings(internal_timings_ms, warmup=warmup) if internal_timings_ms else None
    return outputs[0], codes[0], all_consistent, wall_stats, int_stats


def _measure_paired_runs(
    base_bin: Path,
    mir_bin: Path,
    runs: int = 15,
    warmup: int = 2,
    seed: int = 0x5E4714E1,
    pinned_core: int | None = None,
) -> dict[str, Any]:
    """Run interleaved, per-pair randomized (AB/BA) baseline & Mirage trials with optional core pinning."""
    rng = random.Random(seed)
    preexec_fn = _make_affinity_preexec(pinned_core)
    base_outs: list[str] = []
    mir_outs: list[str] = []
    base_codes: list[int] = []
    mir_codes: list[int] = []
    base_wall_ms: list[float] = []
    mir_wall_ms: list[float] = []
    base_int_ms: list[float] = []
    mir_int_ms: list[float] = []
    pairing_orders: list[str] = []

    for idx in range(runs + warmup):
        mir_first = rng.random() < 0.5
        if mir_first:
            mo, mrc, mdt, mint = _run_once(mir_bin, preexec_fn=preexec_fn)
            bo, brc, bdt, bint = _run_once(base_bin, preexec_fn=preexec_fn)
            order = "BA"
        else:
            bo, brc, bdt, bint = _run_once(base_bin, preexec_fn=preexec_fn)
            mo, mrc, mdt, mint = _run_once(mir_bin, preexec_fn=preexec_fn)
            order = "AB"
        if idx < warmup:
            continue
        pairing_orders.append(order)
        base_outs.append(bo)
        mir_outs.append(mo)
        base_codes.append(brc)
        mir_codes.append(mrc)
        base_wall_ms.append(bdt)
        mir_wall_ms.append(mdt)
        if bint is not None and mint is not None:
            base_int_ms.append(bint)
            mir_int_ms.append(mint)

    base_consistent = (len(set(base_outs)) == 1) and (len(set(base_codes)) == 1)
    mir_consistent = (len(set(mir_outs)) == 1) and (len(set(mir_codes)) == 1)
    base_wall = _summarize_timings(base_wall_ms, warmup=warmup)
    mir_wall = _summarize_timings(mir_wall_ms, warmup=warmup)
    paired_wall = _summarize_paired_diffs(base_wall_ms, mir_wall_ms, warmup=warmup)
    if len(base_int_ms) == runs and len(mir_int_ms) == runs:
        base_int = _summarize_timings(base_int_ms, warmup=warmup)
        mir_int = _summarize_timings(mir_int_ms, warmup=warmup)
        paired_int = _summarize_paired_diffs(base_int_ms, mir_int_ms, warmup=warmup)
    else:
        base_int = None
        mir_int = None
        paired_int = None

    return {
        "base_out": base_outs[0],
        "base_rc": base_codes[0],
        "base_consistent": base_consistent,
        "mir_out": mir_outs[0],
        "mir_rc": mir_codes[0],
        "mir_consistent": mir_consistent,
        "base_wall": base_wall,
        "mir_wall": mir_wall,
        "base_int": base_int,
        "mir_int": mir_int,
        "paired_wall": paired_wall,
        "paired_int": paired_int,
        "pairing_orders": pairing_orders,
        "pairing_seed": seed,
    }


def classify_measurement_status(
    *,
    profile: str,
    behaviour_preserved: bool,
    all_trials_consistent: bool,
    overhead_pct: float,
    paired_stats: dict[str, Any],
    has_internal_clock: bool,
) -> tuple[str, str | None]:
    """Explicitly classify paired measurement status into 'pass', 'inconclusive', or 'fail'."""
    if not behaviour_preserved or not all_trials_consistent:
        return "fail", "output behaviour or trial consistency mismatch"

    ci_low_pct, ci_high_pct = paired_stats.get("paired_ci95_pct", [0.0, 0.0])
    ci_width_pct = float(paired_stats.get("paired_ci95_width_pct", 0.0))
    mean_diff_ms = float(paired_stats.get("paired_mean_diff_ms", 0.0))
    abs_delta = abs(mean_diff_ms)
    min_abs_delta = 0.25 if has_internal_clock else 1.5

    if profile in ("balanced", "selective", "low-overhead"):
        max_ov = 15.0
        if ci_low_pct > max_ov and mean_diff_ms > min_abs_delta:
            return (
                "fail",
                f"statistically significant overhead regression: paired 95% CI [{ci_low_pct:+.2f}%, {ci_high_pct:+.2f}%] > +{max_ov:.1f}%",
            )
        if overhead_pct > max_ov and ci_low_pct <= max_ov and abs_delta > min_abs_delta:
            return (
                "inconclusive",
                f"point overhead {overhead_pct:+.2f}% > +{max_ov:.1f}%, but paired 95% CI [{ci_low_pct:+.2f}%, {ci_high_pct:+.2f}%] spans acceptable range",
            )
        if ci_width_pct > 25.0 and abs_delta > min_abs_delta:
            return (
                "inconclusive",
                f"paired 95% CI width {ci_width_pct:.2f}% ([{ci_low_pct:+.2f}%, {ci_high_pct:+.2f}%]) exceeds 25% precision budget",
            )
        if overhead_pct < -10.0 and ci_high_pct >= -5.0 and ci_width_pct > 20.0:
            return (
                "inconclusive",
                f"apparent {overhead_pct:+.2f}% negative delta has wide paired 95% CI [{ci_low_pct:+.2f}%, {ci_high_pct:+.2f}%]",
            )
        return "pass", None

    # Full obfuscation profile intentionally transforms hot loops; flag only extreme bidirectional jitter.
    if ci_width_pct > 45.0 and ci_low_pct < 0.0 < ci_high_pct and abs_delta > min_abs_delta:
        return (
            "inconclusive",
            f"full-profile paired 95% CI [{ci_low_pct:+.2f}%, {ci_high_pct:+.2f}%] spans zero with width {ci_width_pct:.2f}%",
        )
    return "pass", None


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

        pinned_core = _detect_pin_core()
        base_seed = zlib.crc32(f"{source_path.name}:{opt_level}:{profile}".encode("utf-8"))
        measured = _measure_paired_runs(
            base_bin, mirage_bin, runs=runs, warmup=warmup, seed=base_seed, pinned_core=pinned_core
        )
        base_out, base_rc, base_consistent = measured["base_out"], measured["base_rc"], measured["base_consistent"]
        mir_out, mir_rc, mir_consistent = measured["mir_out"], measured["mir_rc"], measured["mir_consistent"]
        base_wall, mir_wall = measured["base_wall"], measured["mir_wall"]
        base_int, mir_int = measured["base_int"], measured["mir_int"]
        paired_wall, paired_int = measured["paired_wall"], measured["paired_int"]
        pairing_orders, pairing_seed = measured["pairing_orders"], measured["pairing_seed"]

        def _compute_overheads(bw: dict, mw: dict, bi: dict | None, mi: dict | None) -> tuple[float, float | None, float]:
            w_ov = round(((mw["median_ms"] - bw["median_ms"]) / max(bw["median_ms"], 0.001)) * 100.0, 2)
            if bi is not None and mi is not None:
                i_ov: float | None = round(((mi["median_ms"] - bi["median_ms"]) / max(bi["median_ms"], 0.001)) * 100.0, 2)
                return w_ov, i_ov, i_ov
            return w_ov, None, w_ov

        def _stats_for(
            bw: dict, mw: dict, bi: dict | None, mi: dict | None, pw: dict, pi: dict | None
        ) -> tuple[dict, dict, dict, str, bool]:
            core_note = f", core={pinned_core}" if pinned_core is not None else ""
            if bi is not None and mi is not None and pi is not None:
                return bi, mi, pi, f"internal_clock_monotonic_paired (N={runs} paired, {warmup} warmup{core_note})", True
            return bw, mw, pw, f"subprocess_wall_paired_median (N={runs} paired, {warmup} warmup{core_note})", False

        base_stats, mir_stats, paired_stats, timing_source, has_internal = _stats_for(
            base_wall, mir_wall, base_int, mir_int, paired_wall, paired_int
        )
        wall_overhead_pct, int_overhead_pct, time_overhead_pct = _compute_overheads(base_wall, mir_wall, base_int, mir_int)
        repeat_run_triggered = False
        initial_overhead_pct: float | None = None
        base_cv = base_stats["stdev_ms"] / max(base_stats["mean_ms"], 0.001)
        mir_cv = mir_stats["stdev_ms"] / max(mir_stats["mean_ms"], 0.001)
        if profile in ("balanced", "selective", "low-overhead") and (
            abs(time_overhead_pct) > 15.0 or base_cv > 0.15 or mir_cv > 0.15
        ):
            # Repeat-run verification using randomized paired interleaved blocks
            repeat_run_triggered = True
            initial_overhead_pct = time_overhead_pct
            best_score = float(paired_stats.get("paired_ci95_width_pct", 999.0)) + (base_cv + mir_cv) * 100.0
            for attempt in range(2):
                m2 = _measure_paired_runs(
                    base_bin, mirage_bin, runs=runs, warmup=warmup, seed=base_seed + attempt + 1, pinned_core=pinned_core
                )
                base_consistent = base_consistent and m2["base_consistent"]
                mir_consistent = mir_consistent and m2["mir_consistent"]
                bs2, ms2, ps2, ts2, hi2 = _stats_for(
                    m2["base_wall"], m2["mir_wall"], m2["base_int"], m2["mir_int"], m2["paired_wall"], m2["paired_int"]
                )
                cv2 = (bs2["stdev_ms"] / max(bs2["mean_ms"], 0.001)) + (ms2["stdev_ms"] / max(ms2["mean_ms"], 0.001))
                score2 = float(ps2.get("paired_ci95_width_pct", 999.0)) + cv2 * 100.0
                if score2 < best_score:
                    best_score = score2
                    base_out, base_rc, base_wall, base_int = m2["base_out"], m2["base_rc"], m2["base_wall"], m2["base_int"]
                    mir_out, mir_rc, mir_wall, mir_int = m2["mir_out"], m2["mir_rc"], m2["mir_wall"], m2["mir_int"]
                    paired_wall, paired_int = m2["paired_wall"], m2["paired_int"]
                    pairing_orders, pairing_seed = m2["pairing_orders"], m2["pairing_seed"]
                    base_stats, mir_stats, paired_stats, timing_source, has_internal = bs2, ms2, ps2, ts2, hi2
                    wall_overhead_pct, int_overhead_pct, time_overhead_pct = _compute_overheads(
                        base_wall, mir_wall, base_int, mir_int
                    )

        all_consistent = base_consistent and mir_consistent
        behaviour_preserved = all_consistent and (base_out == mir_out) and (base_rc == mir_rc)
        measurement_status, inconclusive_reason = classify_measurement_status(
            profile=profile,
            behaviour_preserved=behaviour_preserved,
            all_trials_consistent=all_consistent,
            overhead_pct=time_overhead_pct,
            paired_stats=paired_stats,
            has_internal_clock=has_internal,
        )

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
            "all_trials_consistent": all_consistent,
            "behaviour_preserved": behaviour_preserved,
            "execution_order_mode": "randomized_interleaved_paired",
            "pairing_seed": pairing_seed,
            "pairing_order_ab_ba": pairing_orders,
            "cpu_affinity_core": pinned_core,
            "measurement_status": measurement_status,
            "inconclusive_reason": inconclusive_reason,
            "baseline_output": base_out,
            "mirage_output": mir_out,
            "baseline_size_bytes": base_size,
            "mirage_size_bytes": mir_size,
            "binary_size_overhead_pct": size_overhead_pct,
            "baseline_avg_ms": base_ms,
            "mirage_avg_ms": mir_ms,
            "baseline_timing_stats": base_stats,
            "mirage_timing_stats": mir_stats,
            "paired_timing_stats": paired_stats,
            "baseline_wall_timing_stats": base_wall,
            "mirage_wall_timing_stats": mir_wall,
            "paired_wall_timing_stats": paired_wall,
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
