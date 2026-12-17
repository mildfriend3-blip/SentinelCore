"""Automated statistical regression-threshold gate & environment guard for SentinelCore benchmarks."""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def _is_finite_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def _check_sample_quality(entry: dict[str, Any], *, label: str) -> list[str]:
    errs: list[str] = []
    trials = int(entry.get("timing_trials", 0))
    if trials < 30:
        errs.append(f"{label} timing_trials={trials} < 30 minimum sample-quality requirement")
    if entry.get("all_runs_succeeded") is not True:
        errs.append(f"{label} did not succeed cleanly across all benchmark subprocess runs")
    if entry.get("statistics_valid") is not True:
        errs.append(f"{label} flagged statistics_valid!=True")
    if not entry.get("behaviour_preserved") or not entry.get("all_trials_consistent"):
        errs.append(f"{label} failed behaviour preservation or trial consistency")
    if entry.get("measurement_status") == "fail":
        errs.append(f"{label} measurement_status=fail: {entry.get('inconclusive_reason') or 'statistical gate failed'}")
    if entry.get("execution_order_mode") != "randomized_interleaved_paired":
        errs.append(f"{label} missing randomized_interleaved_paired execution_order_mode")
    orders = entry.get("pairing_order_ab_ba")
    if not isinstance(orders, list) or len(orders) != trials or any(o not in ("AB", "BA") for o in orders):
        errs.append(f"{label} incomplete or invalid pairing_order_ab_ba")
    for ov_field in ("execution_time_overhead_pct", "wall_execution_time_overhead_pct"):
        if not _is_finite_number(entry.get(ov_field)):
            errs.append(f"{label} missing finite {ov_field}")

    for stat_key in (
        "baseline_timing_stats",
        "mirage_timing_stats",
        "baseline_wall_timing_stats",
        "mirage_wall_timing_stats",
    ):
        stats = entry.get(stat_key)
        if not isinstance(stats, dict):
            errs.append(f"{label} missing {stat_key}")
            continue
        if stats.get("valid") is False:
            errs.append(f"{label} {stat_key} marked valid=False")
        raw = stats.get("raw_timings_ms")
        if (
            not isinstance(raw, list)
            or len(raw) != trials
            or any((not _is_finite_number(v) or float(v) <= 0.0) for v in raw)
        ):
            errs.append(f"{label} missing/invalid raw_timings_ms ({len(raw) if isinstance(raw, list) else 'none'} != {trials}) in {stat_key}")
        if not _is_finite_number(stats.get("median_ms")) or float(stats.get("median_ms") or 0.0) <= 0.0:
            errs.append(f"{label} invalid non-positive median_ms in {stat_key}")
        if not _is_finite_number(stats.get("mean_ms")) or float(stats.get("mean_ms") or 0.0) <= 0.0:
            errs.append(f"{label} invalid non-positive mean_ms in {stat_key}")

    for paired_key, base_key, mir_key in (
        ("paired_timing_stats", "baseline_timing_stats", "mirage_timing_stats"),
        ("paired_wall_timing_stats", "baseline_wall_timing_stats", "mirage_wall_timing_stats"),
    ):
        paired = entry.get(paired_key)
        if not isinstance(paired, dict):
            errs.append(f"{label} missing {paired_key}")
            continue
        if paired.get("valid") is False:
            errs.append(f"{label} {paired_key} marked valid=False")
        diffs = paired.get("paired_diffs_ms")
        if not isinstance(diffs, list) or len(diffs) != trials or any(not _is_finite_number(d) for d in diffs):
            errs.append(f"{label} incomplete paired_diffs_ms in {paired_key}")
        ci = paired.get("paired_ci95_pct")
        if not isinstance(ci, list) or len(ci) != 2 or any(not _is_finite_number(x) for x in ci):
            errs.append(f"{label} missing or malformed paired_ci95_pct in {paired_key}")
        base_stats = entry.get(base_key) or {}
        mir_stats = entry.get(mir_key) or {}
        if _is_finite_number(base_stats.get("mean_ms")) and _is_finite_number(paired.get("baseline_mean_ms")):
            if abs(float(paired["baseline_mean_ms"]) - float(base_stats["mean_ms"])) > 0.05:
                errs.append(f"{label} inconsistent baseline_mean_ms between {paired_key} and {base_key}")
        if _is_finite_number(mir_stats.get("mean_ms")) and _is_finite_number(paired.get("mirage_mean_ms")):
            if abs(float(paired["mirage_mean_ms"]) - float(mir_stats["mean_ms"])) > 0.05:
                errs.append(f"{label} inconsistent mirage_mean_ms between {paired_key} and {mir_key}")
    return errs


def _statistical_overhead_gate(
    entry: dict[str, Any],
    *,
    label: str,
    stats_pair: tuple[str, str],
    paired_field: str | None = None,
    overhead_field: str,
    max_overhead_pct: float,
    hard_cap_pct: float,
    min_abs_delta_ms: float,
) -> str | None:
    """Enforce overhead bound using verified paired Student-t 95% CI (failing closed on missing paired data)."""
    base_stats = entry.get(stats_pair[0]) or {}
    mir_stats = entry.get(stats_pair[1]) or {}
    if not _is_finite_number(entry.get(overhead_field)):
        return f"{label} ({overhead_field}) missing finite overhead value"
    overhead_pct = float(entry[overhead_field])
    base_mean = float(base_stats.get("mean_ms") or entry.get("baseline_avg_ms") or 0.0)
    mir_mean = float(mir_stats.get("mean_ms") or entry.get("mirage_avg_ms") or 0.0)
    trials = int(entry.get("timing_trials") or 0)

    paired = entry.get(paired_field) if paired_field else None
    if not isinstance(paired, dict):
        return f"{label} ({overhead_field}) missing required paired statistics '{paired_field}'"
    diffs = paired.get("paired_diffs_ms")
    ci = paired.get("paired_ci95_pct")
    if (
        not isinstance(diffs, list)
        or len(diffs) != trials
        or trials <= 0
        or not isinstance(ci, list)
        or len(ci) != 2
        or not all(_is_finite_number(x) for x in ci)
    ):
        return f"{label} ({overhead_field}) incomplete paired confidence data in '{paired_field}'"
    if abs(float(paired.get("baseline_mean_ms", -1.0)) - base_mean) > 0.05 or abs(
        float(paired.get("mirage_mean_ms", -1.0)) - mir_mean
    ) > 0.05:
        return f"{label} ({overhead_field}) inconsistent paired vs unpaired means in '{paired_field}'"

    delta_ms = float(paired.get("paired_mean_diff_ms", mir_mean - base_mean))

    if overhead_pct > hard_cap_pct and delta_ms > 1.0:
        return f"{label} ({overhead_field}) {overhead_pct:+.2f}% (+{delta_ms:.2f}ms) exceeds +{hard_cap_pct:.1f}% hard cap"

    if overhead_pct <= max_overhead_pct:
        return None

    ci95_low_pct = float(ci[0])

    timing_source = str(entry.get("timing_source", ""))
    if (timing_source.startswith("subprocess_wall_") or overhead_field == "wall_execution_time_overhead_pct") and base_mean < 5.0 and delta_ms <= 0.5:
        return None

    if ci95_low_pct > max_overhead_pct and delta_ms > min_abs_delta_ms:
        return (
            f"{label} ({overhead_field}) statistically significant regression: "
            f"median {overhead_pct:+.2f}%, 95% CI lower bound {ci95_low_pct:+.2f}% (> +{max_overhead_pct:.1f}%)"
        )
    return None


def find_inconclusive_measurements(data: dict[str, Any]) -> list[str]:
    """Return explicit diagnostic strings for any measurement classified as inconclusive."""
    mir = data.get("mirage", {})
    groups = [
        ("sample", "full", mir.get("samples", [])),
        ("sample", "balanced", mir.get("selective_balanced_samples", [])),
        ("workload", "full", mir.get("realistic_workloads", {}).get("full", [])),
        ("workload", "balanced", mir.get("realistic_workloads", {}).get("balanced", [])),
    ]
    inconclusive: list[str] = []
    for kind, profile, entries in groups:
        for entry in entries:
            status = entry.get("measurement_status")
            if status == "inconclusive":
                reason = entry.get("inconclusive_reason") or "excessive timing uncertainty"
                inconclusive.append(f"{kind}:{entry.get('sample')} ({profile}): {reason}")
                continue
            # Also detect synthetic/high-uncertainty balanced entries via paired stats when present
            if status is None and profile == "balanced":
                paired = entry.get("paired_timing_stats") or {}
                ci = paired.get("paired_ci95_pct")
                ov = float(entry.get("execution_time_overhead_pct") or 0.0)
                if isinstance(ci, list) and len(ci) == 2 and ov > 15.0 and float(ci[0]) <= 15.0:
                    inconclusive.append(
                        f"{kind}:{entry.get('sample')} ({profile}): point overhead {ov:+.2f}% > +15.0% while paired 95% CI [{ci[0]:+.2f}%, {ci[1]:+.2f}%] spans <= +15.0%"
                    )
    return inconclusive


def check_environment_compatibility(baseline_doc: dict[str, Any], current_doc: dict[str, Any]) -> list[str]:
    """Reject benchmark comparisons across incompatible hardware/OS/compiler environments."""
    bp = baseline_doc.get("provenance") or {}
    cp = current_doc.get("provenance") or {}
    mismatches: list[str] = []
    for field in ("os", "machine", "cpu_model", "clang_version", "llvm_version", "cpu_count"):
        if bp.get(field) != cp.get(field):
            mismatches.append(f"Incompatible benchmark provenance '{field}': baseline={bp.get(field)!r} vs current={cp.get(field)!r}")
    return mismatches


def compare_benchmarks(baseline_doc: dict[str, Any], current_doc: dict[str, Any]) -> list[str]:
    """Compare two compatible benchmark snapshots and fail fast on environment mismatch or regressions."""
    env_errs = check_environment_compatibility(baseline_doc, current_doc)
    if env_errs:
        return env_errs
    errs = check_thresholds(current_doc)
    base_bal = {
        s["sample"]: s
        for s in (baseline_doc.get("mirage", {}).get("selective_balanced_samples", []) + baseline_doc.get("mirage", {}).get("realistic_workloads", {}).get("balanced", []))
    }
    cur_bal = {
        s["sample"]: s
        for s in (current_doc.get("mirage", {}).get("selective_balanced_samples", []) + current_doc.get("mirage", {}).get("realistic_workloads", {}).get("balanced", []))
    }
    for name, cs in cur_bal.items():
        if name not in base_bal:
            continue
        bs = base_bal[name]
        b_mir = (bs.get("mirage_timing_stats") or {})
        c_mir = (cs.get("mirage_timing_stats") or {})
        b_mean = float(b_mir.get("mean_ms") or bs.get("mirage_avg_ms") or 0.0)
        c_mean = float(c_mir.get("mean_ms") or cs.get("mirage_avg_ms") or 0.0)
        if b_mean > 0 and c_mean > b_mean * 1.20 and (c_mean - b_mean) > 1.0:
            errs.append(f"Baseline comparison regression on {name}: {b_mean:.3f}ms -> {c_mean:.3f}ms (> +20%)")
    return errs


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

    samples_full = mir.get("samples", [])
    if len(samples_full) < 5:
        failures.append(f"Expected >=5 full individual samples, found {len(samples_full)}")
    for s_full in samples_full:
        failures.extend(_check_sample_quality(s_full, label=f"sample:{s_full['sample']} (full)"))
    opt_matrix = mir.get("optimization_matrix", [])
    if len(opt_matrix) < 15:
        failures.append(f"Expected >=15 optimization_matrix entries, found {len(opt_matrix)}")
    for s_mat in opt_matrix:
        failures.extend(_check_sample_quality(s_mat, label=f"matrix:{s_mat['sample']} ({s_mat.get('opt_level')})"))

    samples_bal = mir.get("selective_balanced_samples", [])
    if len(samples_bal) < 5:
        failures.append(f"Expected >=5 balanced individual samples, found {len(samples_bal)}")
    for s in samples_bal:
        lbl = f"sample:{s['sample']} (balanced)"
        failures.extend(_check_sample_quality(s, label=lbl))
        exec_err = _statistical_overhead_gate(
            s,
            label=lbl,
            stats_pair=("baseline_timing_stats", "mirage_timing_stats"),
            paired_field="paired_timing_stats",
            overhead_field="execution_time_overhead_pct",
            max_overhead_pct=15.0,
            hard_cap_pct=50.0,
            min_abs_delta_ms=0.25,
        )
        if exec_err:
            failures.append(exec_err)
        wall_err = _statistical_overhead_gate(
            s,
            label=lbl,
            stats_pair=("baseline_wall_timing_stats", "mirage_wall_timing_stats"),
            paired_field="paired_wall_timing_stats",
            overhead_field="wall_execution_time_overhead_pct",
            max_overhead_pct=25.0,
            hard_cap_pct=60.0,
            min_abs_delta_ms=1.5,
        )
        if wall_err:
            failures.append(wall_err)
        size_ov = float(s.get("binary_size_overhead_pct", 999.0))
        if size_ov > 25.0:
            failures.append(f"{lbl} binary size overhead {size_ov:+.2f}% exceeds +25.0% gate")

    wl_bal = mir.get("realistic_workloads", {}).get("balanced", [])
    if len(wl_bal) < 3:
        failures.append(f"Expected >=3 realistic balanced workloads, found {len(wl_bal)}")
    for w in wl_bal:
        lbl = f"workload:{w['sample']} (balanced)"
        failures.extend(_check_sample_quality(w, label=lbl))
        exec_err = _statistical_overhead_gate(
            w,
            label=lbl,
            stats_pair=("baseline_timing_stats", "mirage_timing_stats"),
            paired_field="paired_timing_stats",
            overhead_field="execution_time_overhead_pct",
            max_overhead_pct=15.0,
            hard_cap_pct=50.0,
            min_abs_delta_ms=0.25,
        )
        if exec_err:
            failures.append(exec_err)
        wall_err = _statistical_overhead_gate(
            w,
            label=lbl,
            stats_pair=("baseline_wall_timing_stats", "mirage_wall_timing_stats"),
            paired_field="paired_wall_timing_stats",
            overhead_field="wall_execution_time_overhead_pct",
            max_overhead_pct=25.0,
            hard_cap_pct=60.0,
            min_abs_delta_ms=1.5,
        )
        if wall_err:
            failures.append(wall_err)
        size_ov = float(w.get("binary_size_overhead_pct", 999.0))
        if size_ov > 25.0:
            failures.append(f"{lbl} binary size overhead {size_ov:+.2f}% exceeds +25.0% gate")

    wl_full = mir.get("realistic_workloads", {}).get("full", [])
    if len(wl_full) < 3:
        failures.append(f"Expected >=3 realistic full workloads, found {len(wl_full)}")
    for wf in wl_full:
        failures.extend(_check_sample_quality(wf, label=f"workload:{wf['sample']} (full)"))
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
    parser = argparse.ArgumentParser(description="SentinelCore benchmark regression & environment gate")
    parser.add_argument("--results", type=Path, default=ROOT / "benchmarks" / "latest_results.json")
    parser.add_argument("--compare", type=Path, default=None, help="Optional baseline benchmark JSON for cross-run comparison")
    args = parser.parse_args()

    loaded = json.loads(args.results.read_text(encoding="utf-8"))
    errs = check_thresholds(loaded)
    if args.compare is not None:
        base_doc = json.loads(args.compare.read_text(encoding="utf-8"))
        errs.extend(compare_benchmarks(base_doc, loaded))
        errs = list(dict.fromkeys(errs))

    inconclusive = find_inconclusive_measurements(loaded)
    summary = {
        "regression_gate_passed": not errs,
        "failures": errs,
        "inconclusive_count": len(inconclusive),
        "inconclusive_items": inconclusive,
        "workloads_checked": len(loaded.get("mirage", {}).get("realistic_workloads", {}).get("balanced", [])),
        "samples_checked": len(loaded.get("mirage", {}).get("selective_balanced_samples", [])),
        "matrix_checked": len(loaded.get("mirage", {}).get("optimization_matrix", [])),
    }
    print(json.dumps(summary, indent=2))
    if errs:
        sys.exit(1)
