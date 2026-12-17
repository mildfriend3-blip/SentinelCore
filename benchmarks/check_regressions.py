"""Automated regression-threshold gate for SentinelCore benchmarks and formal checks."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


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

    wl_bal = mir.get("realistic_workloads", {}).get("balanced", [])
    if len(wl_bal) < 3:
        failures.append(f"Expected >=3 realistic balanced workloads, found {len(wl_bal)}")
    for w in wl_bal:
        trials = int(w.get("timing_trials", 0))
        if trials < 30:
            failures.append(f"{w['sample']} balanced timing_trials={trials} < 30")
        overhead = float(w.get("execution_time_overhead_pct", 999.0))
        if overhead > 15.0:
            failures.append(f"{w['sample']} balanced overhead {overhead:+.2f}% exceeds +15.0% gate")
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
    }
    print(json.dumps(summary, indent=2))
    if errs:
        sys.exit(1)
