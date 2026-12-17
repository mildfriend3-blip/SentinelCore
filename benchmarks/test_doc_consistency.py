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

from check_regressions import check_thresholds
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
        # Construct a clean baseline dict with N=30 across both samples & workloads
        clean = copy.deepcopy(base)
        for s in clean["mirage"]["selective_balanced_samples"]:
            s["timing_trials"] = 30
            s["baseline_timing_stats"]["trials"] = 30
            s["mirage_timing_stats"]["trials"] = 30
            if s["sample"] == "xorshift_cipher.c":
                s["execution_time_overhead_pct"] = -0.87
                s["baseline_avg_ms"] = 9.275
                s["mirage_avg_ms"] = 9.194
                s["baseline_timing_stats"].update({"mean_ms": 9.266, "stdev_ms": 0.112})
                s["mirage_timing_stats"].update({"mean_ms": 9.215, "stdev_ms": 0.069})
        self.assertEqual(check_thresholds(clean), [])

        # Real statistically significant +34.43% regression on xorshift_cipher.c must fail
        regressed = copy.deepcopy(clean)
        xs = next(s for s in regressed["mirage"]["selective_balanced_samples"] if s["sample"] == "xorshift_cipher.c")
        xs["execution_time_overhead_pct"] = 34.43
        xs["baseline_avg_ms"] = 9.147
        xs["mirage_avg_ms"] = 12.296
        xs["baseline_timing_stats"].update({"mean_ms": 9.167, "stdev_ms": 0.068})
        xs["mirage_timing_stats"].update({"mean_ms": 12.321, "stdev_ms": 0.065})
        errs = check_thresholds(regressed)
        self.assertTrue(any("xorshift_cipher.c" in e for e in errs), msg=f"Expected failure, got: {errs}")

        # Sub-millisecond subprocess launch jitter (+18% on a 1.1 ms CLI sample, delta <= 0.5 ms) must not false-fail
        noisy = copy.deepcopy(clean)
        crc = next(s for s in noisy["mirage"]["selective_balanced_samples"] if s["sample"] == "crc_checksum.c")
        crc["timing_source"] = "subprocess_wall_median (N=30 measured, 3 warmup)"
        crc["execution_time_overhead_pct"] = 18.0
        crc["baseline_avg_ms"] = 1.10
        crc["mirage_avg_ms"] = 1.30
        crc["baseline_timing_stats"].update({"mean_ms": 1.12, "stdev_ms": 0.35})
        crc["mirage_timing_stats"].update({"mean_ms": 1.32, "stdev_ms": 0.40})
        self.assertEqual(check_thresholds(noisy), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
