"""Automated statistical regression-threshold gate for SentinelCore benchmarks and formal checks."""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def _statistical_overhead_gate(
    entry: dict[str, Any],
    *,
    label: str,
    max_overhead_pct: float = 15.0,
) -> str | None:
    """Enforce execution-time bound using 95% CI lower bound so sub-ms CLI launch jitter is not misflagged."""
    base_stats = entry.get("baseline_timing_stats") or {}
    mir_stats = entry.get("mirage_timing_stats") or {}
    overhead_pct = float(entry.get("execution_time_overhead_pct", 999.0))
    base_mean = float(base_stats.get("mean_ms") or entry.get("baseline_avg_ms") or 0.0)
    mir_mean = float(mir_stats.get("mean_ms") or entry.get("mirage_avg_ms") or 0.0)
    base_sd = float(base_stats.get("stdev_ms") or 0.0)
    mir_sd = float(mir_stats.get("stdev_ms") or 0.0)
    base_n = max(1, int(base_stats.get("trials") or entry.get("timing_trials") or 1))
    mir_n = max(1, int(mir_stats.get("trials") or entry.get("timing_trials") or 1))
    delta_ms = mir_mean - base_mean

    if overhead_pct > 50.0 and delta_ms > 1.0:
        return f"{label} overhead {overhead_pct:+.2f}% (+{delta_ms:.2f}ms) exceeds +50.0% hard cap"

    if overhead_pct <= max_overhead_pct:
        return None

    se_diff = math.sqrt((base_sd * base_sd) / base_n + (mir_sd * mir_sd) / mir_n)
    t_crit = 2.045 if min(base_n, mir_n) >= 30 else 2.145
    ci95_low_delta = delta_ms - t_crit * se_diff
    ci95_low_pct = ((ci95_low_delta / base_mean) * 100.0) if base_mean > 0 else overhead_pct

    timing_source = str(entry.get("timing_source", ""))
    if timing_source.startswith("subprocess_wall_median") and base_mean < 5.0 and delta_ms <= 0.5:
        return None

    if ci95_low_pct > max_overhead_pct and delta_ms > 0.25:
        return (
            f"{label} statistically significant regression: median {overhead_pct:+.2f}%, "
            f"95% CI lower bound {ci95_low_pct:+.2f}% (> +{max_overhead_pct:.1f}%)"
        )
    return None


def check_thresholds(data: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    mir = data.get("mirage", {})
    deobf = data.get("deobfuscation_baseline", {})
    re_wf = data.get("re_workflow_evaluation", {})
    hl = data.get("halflife", {})

    if not hl.get("audit_chain_valid"):
        failures.append("HalfLifeFS benchmark audit chain is invalid")
    if not mir.get("all_behaviours_preserved"):
        failures.append("MirageCC sample/workload behaviour check failed")
    if not deobf.get("all_behaviours_preserved"):
        failures.append("40-kernel corpus behaviour check failed")

    samples_bal = mir.get("selective_balanced_samples", [])
    if len(samples_bal) < 5:
        failures.append(f"Expected >=5 balanced individual samples, found {len(samples_bal)}")
    for s in samples_bal:
        trials = int(s.get("timing_trials", 0))
        if trials < 30:
            failures.append(f"{s['sample']} balanced timing_trials={trials} < 30")
        if not s.get("behaviour_preserved") or not s.get("all_trials_consistent"):
            failures.append(f"{s['sample']} balanced behaviour/consistency failed")
        err = _statistical_overhead_gate(s, label=f"sample:{s['sample']} (balanced)", max_overhead_pct=15.0)
        if err:
            failures.append(err)
        size_ov = float(s.get("binary_size_overhead_pct", 999.0))
        if size_ov > 25.0:
            failures.append(f"{s['sample']} balanced binary size overhead {size_ov:+.2f}% exceeds +25.0% gate")

    wl_bal = mir.get("realistic_workloads", {}).get("balanced", [])
    if len(wl_bal) < 3:
        failures.append(f"Expected >=3 realistic balanced workloads, found {len(wl_bal)}")
    for w in wl_bal:
        trials = int(w.get("timing_trials", 0))
        if trials < 30:
            failures.append(f"{w['sample']} balanced timing_trials={trials} < 30")
        err = _statistical_overhead_gate(w, label=f"workload:{w['sample']} (balanced)", max_overhead_pct=15.0)
        if err:
            failures.append(err)
        size_ov = float(w.get("binary_size_overhead_pct", 999.0))
        if size_ov > 25.0:
            failures.append(f"{w['sample']} balanced binary size overhead {size_ov:+.2f}% exceeds +25.0% gate")

    for wf in mir.get("realistic_workloads", {}).get("full", []):
        size_ov = float(wf.get("binary_size_overhead_pct", 999.0))
        if size_ov > 35.0:
            failures.append(f"{wf['sample']} full binary size overhead {size_ov:+.2f}% exceeds +35.0% gate")

    z3_o = re_wf.get("z3_smt_oracle", {})
    if z3_o.get("available"):
        if int(z3_o.get("translation_counterexamples_found", 0)) != 0:
            failures.append("Z3 formal translation validation found counterexamples")
        if int(z3_o.get("corpus_kernels_formally_proven_equiv", 0)) < 24:
            failures.append("Expected >=24 loop-free corpus kernels proven equivalent in Z3")

    return failures


if __name__ == "__main__":
    results_path = ROOT / "benchmarks" / "latest_results.json"
    loaded = json.loads(results_path.read_text(encoding="utf-8"))
    errs = check_thresholds(loaded)
    summary = {
        "regression_gate_passed": not errs,
        "failures": errs,
        "workloads_checked": len(loaded.get("mirage", {}).get("realistic_workloads", {}).get("balanced", [])),
        "samples_checked": len(loaded.get("mirage", {}).get("selective_balanced_samples", [])),
    }
    print(json.dumps(summary, indent=2))
    if errs:
        sys.exit(1)
