"""CI & local consistency guard ensuring docs, report, and dashboard match latest_results.json."""

from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "benchmarks") not in sys.path:
    sys.path.insert(0, str(ROOT / "benchmarks"))

from check_regressions import check_environment_compatibility, check_thresholds
from run_suite import _render_markdown_report
from sync_docs import TARGETS, _replace_block


class TestBenchmarkDocConsistency(unittest.TestCase):
    def test_canonical_results_match_report_dashboard_and_docs(self) -> None:
        latest_path = ROOT / "benchmarks" / "latest_results.json"
        dash_path = ROOT / "dashboard" / "benchmarks.json"
        report_path = ROOT / "docs" / "benchmark-report.md"

        latest_raw = latest_path.read_text(encoding="utf-8")
        self.assertEqual(latest_raw, dash_path.read_text(encoding="utf-8"), "dashboard/benchmarks.json drifted from latest_results.json")

        data = json.loads(latest_raw)
        expected_report = _render_markdown_report(data)
        self.assertEqual(report_path.read_text(encoding="utf-8"), expected_report, "docs/benchmark-report.md drifted from latest_results.json")

        for rel, tag, fn in TARGETS:
            doc_path = ROOT / rel
            current = doc_path.read_text(encoding="utf-8")
            expected = _replace_block(current, tag, fn(data))
            self.assertEqual(current, expected, msg=f"{rel} canonical metric block drifted from latest_results.json")

    def test_statistical_regression_gate_catches_real_regression_and_tolerates_subms_noise(self) -> None:
        base = json.loads((ROOT / "benchmarks" / "latest_results.json").read_text(encoding="utf-8"))
        clean = copy.deepcopy(base)
        for bucket in (
            clean["mirage"]["samples"],
            clean["mirage"]["selective_balanced_samples"],
            clean["mirage"]["optimization_matrix"],
            clean["mirage"]["realistic_workloads"]["full"],
            clean["mirage"]["realistic_workloads"]["balanced"],
        ):
            for s in bucket:
                s["timing_trials"] = 30
                for sk in ("baseline_timing_stats", "mirage_timing_stats", "baseline_wall_timing_stats", "mirage_wall_timing_stats"):
                    st = s.get(sk)
                    if st:
                        st["trials"] = 30
                        st["raw_timings_ms"] = [float(st.get("mean_ms") or 1.0)] * 30
        self.assertEqual(check_thresholds(clean), [])

        other_env = copy.deepcopy(clean)
        other_env["provenance"]["os"] = "Darwin" if clean["provenance"].get("os") == "Linux" else "Linux"
        other_env["provenance"]["machine"] = "arm64" if clean["provenance"].get("machine") == "x86_64" else "x86_64"
        self.assertGreaterEqual(len(check_environment_compatibility(clean, other_env)), 2)

        # Even when OS, arch, compiler, LLVM version, and CPU count match, differing cpu_model must be rejected
        other_cpu = copy.deepcopy(clean)
        other_cpu["provenance"]["cpu_model"] = f"{clean['provenance'].get('cpu_model', 'cpu')}-DIFFERENT"
        cpu_errs = check_environment_compatibility(clean, other_cpu)
        self.assertTrue(any("cpu_model" in e for e in cpu_errs), msg=f"Got: {cpu_errs}")

        regressed = copy.deepcopy(clean)
        xs = next(s for s in regressed["mirage"]["selective_balanced_samples"] if s["sample"] == "xorshift_cipher.c")
        xs["execution_time_overhead_pct"] = 34.43
        xs["baseline_avg_ms"] = 9.147
        xs["mirage_avg_ms"] = 12.296
        xs["baseline_timing_stats"].update({"mean_ms": 9.167, "stdev_ms": 0.068})
        xs["mirage_timing_stats"].update({"mean_ms": 12.321, "stdev_ms": 0.065})
        errs = check_thresholds(regressed)
        self.assertTrue(any("xorshift_cipher.c" in e and "execution_time_overhead_pct" in e for e in errs), msg=f"Got: {errs}")

        wall_reg = copy.deepcopy(clean)
        xs_w = next(s for s in wall_reg["mirage"]["selective_balanced_samples"] if s["sample"] == "xorshift_cipher.c")
        xs_w["wall_execution_time_overhead_pct"] = 35.0
        xs_w["baseline_wall_timing_stats"].update({"mean_ms": 15.0, "stdev_ms": 0.2})
        xs_w["mirage_wall_timing_stats"].update({"mean_ms": 20.5, "stdev_ms": 0.2})
        w_errs = check_thresholds(wall_reg)
        self.assertTrue(any("wall_execution_time_overhead_pct" in e for e in w_errs), msg=f"Got: {w_errs}")

        noisy = copy.deepcopy(clean)
        crc = next(s for s in noisy["mirage"]["selective_balanced_samples"] if s["sample"] == "crc_checksum.c")
        crc["timing_source"] = "subprocess_wall_median (N=30 measured, 3 warmup)"
        crc["execution_time_overhead_pct"] = 18.0
        crc["wall_execution_time_overhead_pct"] = 18.0
        crc["baseline_avg_ms"] = 1.10
        crc["mirage_avg_ms"] = 1.30
        crc["baseline_timing_stats"].update({"mean_ms": 1.12, "stdev_ms": 0.35})
        crc["mirage_timing_stats"].update({"mean_ms": 1.32, "stdev_ms": 0.40})
        crc["baseline_wall_timing_stats"].update({"mean_ms": 1.12, "stdev_ms": 0.35})
        crc["mirage_wall_timing_stats"].update({"mean_ms": 1.32, "stdev_ms": 0.40})
        self.assertEqual(check_thresholds(noisy), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
