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
if str(ROOT / "mirage-engine" / "benchmarks") not in sys.path:
    sys.path.insert(0, str(ROOT / "mirage-engine" / "benchmarks"))

from check_regressions import check_environment_compatibility, check_thresholds, find_inconclusive_measurements
from run_benchmarks import _detect_pin_core, _summarize_paired_diffs, _summarize_timings, classify_measurement_status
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
                s["all_runs_succeeded"] = True
                s["statistics_valid"] = True
                s["execution_order_mode"] = "randomized_interleaved_paired"
                s["pairing_order_ab_ba"] = ["AB", "BA"] * 15
                for sk in ("baseline_timing_stats", "mirage_timing_stats", "baseline_wall_timing_stats", "mirage_wall_timing_stats"):
                    st = s.get(sk)
                    if st:
                        st["trials"] = 30
                        st["valid"] = True
                        st["raw_timings_ms"] = [float(st.get("mean_ms") or 1.0)] * 30
                for pk, bk, mk in (
                    ("paired_timing_stats", "baseline_timing_stats", "mirage_timing_stats"),
                    ("paired_wall_timing_stats", "baseline_wall_timing_stats", "mirage_wall_timing_stats"),
                ):
                    bm = float(s[bk]["mean_ms"])
                    mm = float(s[mk]["mean_ms"])
                    diff = round(mm - bm, 3)
                    s[pk] = _summarize_paired_diffs([bm] * 30, [mm] * 30, warmup=3)
                    s[pk]["valid"] = True
                    s[pk]["paired_mean_diff_ms"] = diff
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
        xs["baseline_timing_stats"].update({"mean_ms": 9.167, "stdev_ms": 0.068, "raw_timings_ms": [9.167] * 30})
        xs["mirage_timing_stats"].update({"mean_ms": 12.321, "stdev_ms": 0.065, "raw_timings_ms": [12.321] * 30})
        xs["paired_timing_stats"] = _summarize_paired_diffs([9.167] * 30, [12.321] * 30, warmup=3)
        errs = check_thresholds(regressed)
        self.assertTrue(any("xorshift_cipher.c" in e and "execution_time_overhead_pct" in e for e in errs), msg=f"Got: {errs}")

        wall_reg = copy.deepcopy(clean)
        xs_w = next(s for s in wall_reg["mirage"]["selective_balanced_samples"] if s["sample"] == "xorshift_cipher.c")
        xs_w["wall_execution_time_overhead_pct"] = 35.0
        xs_w["baseline_wall_timing_stats"].update({"mean_ms": 15.0, "stdev_ms": 0.2, "raw_timings_ms": [15.0] * 30})
        xs_w["mirage_wall_timing_stats"].update({"mean_ms": 20.5, "stdev_ms": 0.2, "raw_timings_ms": [20.5] * 30})
        xs_w["paired_wall_timing_stats"] = _summarize_paired_diffs([15.0] * 30, [20.5] * 30, warmup=3)
        w_errs = check_thresholds(wall_reg)
        self.assertTrue(any("wall_execution_time_overhead_pct" in e for e in w_errs), msg=f"Got: {w_errs}")

        noisy = copy.deepcopy(clean)
        crc = next(s for s in noisy["mirage"]["selective_balanced_samples"] if s["sample"] == "crc_checksum.c")
        crc["timing_source"] = "subprocess_wall_paired_median (N=30 paired, 3 warmup)"
        crc["execution_time_overhead_pct"] = 18.0
        crc["wall_execution_time_overhead_pct"] = 18.0
        crc["baseline_avg_ms"] = 1.10
        crc["mirage_avg_ms"] = 1.30
        crc["baseline_timing_stats"].update({"mean_ms": 1.12, "stdev_ms": 0.35, "raw_timings_ms": [1.12] * 30})
        crc["mirage_timing_stats"].update({"mean_ms": 1.32, "stdev_ms": 0.40, "raw_timings_ms": [1.32] * 30})
        crc["baseline_wall_timing_stats"].update({"mean_ms": 1.12, "stdev_ms": 0.35, "raw_timings_ms": [1.12] * 30})
        crc["mirage_wall_timing_stats"].update({"mean_ms": 1.32, "stdev_ms": 0.40, "raw_timings_ms": [1.32] * 30})
        crc["paired_timing_stats"] = _summarize_paired_diffs([1.12] * 30, [1.32] * 30, warmup=3)
        crc["paired_wall_timing_stats"] = _summarize_paired_diffs([1.12] * 30, [1.32] * 30, warmup=3)
        self.assertEqual(check_thresholds(noisy), [])

    def test_gate_rejects_incomplete_missing_paired_and_tests_borderline_cis(self) -> None:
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
                s["all_runs_succeeded"] = True
                s["statistics_valid"] = True

        # 1) Missing paired_timing_stats must fail validation
        missing_paired = copy.deepcopy(clean)
        target = missing_paired["mirage"]["selective_balanced_samples"][0]
        target.pop("paired_timing_stats", None)
        errs_mp = check_thresholds(missing_paired)
        self.assertTrue(any("paired_timing_stats" in e for e in errs_mp), msg=f"Expected failure on missing paired stats: {errs_mp}")

        # 2) Incomplete paired_diffs_ms or failed process cannot pass silently
        incomplete_diffs = copy.deepcopy(clean)
        t2 = incomplete_diffs["mirage"]["selective_balanced_samples"][0]
        t2["paired_timing_stats"]["paired_diffs_ms"] = t2["paired_timing_stats"]["paired_diffs_ms"][:5]
        self.assertTrue(any("incomplete paired_diffs_ms" in e for e in check_thresholds(incomplete_diffs)))

        failed_proc = copy.deepcopy(clean)
        t3 = failed_proc["mirage"]["selective_balanced_samples"][0]
        t3["all_runs_succeeded"] = False
        t3["statistics_valid"] = False
        errs_fp = check_thresholds(failed_proc)
        self.assertTrue(any("did not succeed" in e or "statistics_valid" in e for e in errs_fp), msg=f"Got: {errs_fp}")

        # 3) Missing execution_order_mode fails validation
        bad_order = copy.deepcopy(clean)
        bad_order["mirage"]["selective_balanced_samples"][0]["execution_order_mode"] = "sequential"
        self.assertTrue(any("execution_order_mode" in e for e in check_thresholds(bad_order)))

        # 4) Borderline CIs around +15%: overlapping CI is inconclusive (not regression fail), while strictly >15% fails
        border = copy.deepcopy(clean)
        xs = next(s for s in border["mirage"]["selective_balanced_samples"] if s["sample"] == "xorshift_cipher.c")
        xs["timing_source"] = "internal_clock_monotonic_paired (N=30 paired, 3 warmup)"
        b_vals = [10.0] * 30
        m_border = [11.7 + (1.2 if i % 2 == 0 else -1.2) for i in range(30)]
        xs["baseline_timing_stats"] = _summarize_timings(b_vals, warmup=3)
        xs["mirage_timing_stats"] = _summarize_timings(m_border, warmup=3)
        xs["paired_timing_stats"] = _summarize_paired_diffs(b_vals, m_border, warmup=3)
        xs["execution_time_overhead_pct"] = 17.0
        xs["measurement_status"] = "inconclusive"
        xs["inconclusive_reason"] = "borderline CI spans <= +15.0%"
        self.assertLessEqual(xs["paired_timing_stats"]["paired_ci95_pct"][0], 15.0)
        self.assertEqual(check_thresholds(border), [])
        self.assertTrue(any("xorshift_cipher.c" in item for item in find_inconclusive_measurements(border)))

        # Tightly above +15.0% CI lower bound (+16.5% lower bound) must fail threshold gate
        m_strict_fail = [11.9 + (0.05 if i % 2 == 0 else -0.05) for i in range(30)]
        xs["mirage_timing_stats"] = _summarize_timings(m_strict_fail, warmup=3)
        xs["paired_timing_stats"] = _summarize_paired_diffs(b_vals, m_strict_fail, warmup=3)
        xs["execution_time_overhead_pct"] = 19.0
        xs["measurement_status"] = "pass"
        self.assertGreater(xs["paired_timing_stats"]["paired_ci95_pct"][0], 15.0)
        self.assertTrue(any("statistically significant regression" in e for e in check_thresholds(border)))

    def test_paired_stats_tighten_ci_under_drift_and_classify_inconclusive(self) -> None:
        # Shared positive background drift of +0..+10ms affects both base & mirage equally per pair
        base_runs = [10.0 + (i % 10) for i in range(30)]
        mir_runs = [b + 0.5 for b in base_runs]  # consistent +0.5ms overhead (+3.4%)
        b_sum = _summarize_timings(base_runs, warmup=3)
        m_sum = _summarize_timings(mir_runs, warmup=3)
        p_sum = _summarize_paired_diffs(base_runs, mir_runs, warmup=3)

        self.assertEqual(p_sum["trials"], 30)
        self.assertAlmostEqual(p_sum["paired_mean_diff_ms"], 0.5, places=3)
        # Paired half-CI (~0ms here) must be strictly narrower than unpaired base/mirage half-CI
        self.assertLess(p_sum["paired_ci95_half_ms"], b_sum["ci95_half_ms"])
        self.assertLess(p_sum["paired_ci95_half_ms"], m_sum["ci95_half_ms"])

        # High-uncertainty balanced measurement (+24.52% overhead, wide paired CI overlapping <= 15%) -> explicit inconclusive
        base_noisy = [10.0] * 30
        mir_noisy = [10.0 + (6.0 if i % 2 == 0 else -1.1) for i in range(30)]
        p_noisy = _summarize_paired_diffs(base_noisy, mir_noisy, warmup=3)
        status, reason = classify_measurement_status(
            profile="balanced",
            behaviour_preserved=True,
            all_trials_consistent=True,
            overhead_pct=24.52,
            paired_stats=p_noisy,
            has_internal_clock=True,
        )
        self.assertEqual(status, "inconclusive")
        self.assertIsNotNone(reason)
        self.assertIn("24.52", reason)

        # Genuine tight regression (+22% with tight paired CI entirely above +15%) -> explicit fail
        mir_bad = [12.2 + (0.05 if i % 2 == 0 else -0.05) for i in range(30)]
        p_bad = _summarize_paired_diffs(base_noisy, mir_bad, warmup=3)
        bad_status, bad_reason = classify_measurement_status(
            profile="balanced",
            behaviour_preserved=True,
            all_trials_consistent=True,
            overhead_pct=22.0,
            paired_stats=p_bad,
            has_internal_clock=True,
        )
        self.assertEqual(bad_status, "fail")
        self.assertIsNotNone(bad_reason)

        # find_inconclusive_measurements surfaces inconclusive items cleanly
        base_doc = json.loads((ROOT / "benchmarks" / "latest_results.json").read_text(encoding="utf-8"))
        inc_doc = copy.deepcopy(base_doc)
        lic = inc_doc["mirage"]["selective_balanced_samples"][0]
        lic_name = lic["sample"]
        lic["measurement_status"] = "inconclusive"
        lic["inconclusive_reason"] = reason
        lic["execution_time_overhead_pct"] = 24.52
        lic["paired_timing_stats"] = p_noisy
        found = find_inconclusive_measurements(inc_doc)
        self.assertTrue(any(lic_name in item and "24.52" in item for item in found), msg=f"Got: {found}")
        # Core pinning detector returns None or valid int core index
        core = _detect_pin_core()
        self.assertTrue(core is None or isinstance(core, int))


if __name__ == "__main__":
    unittest.main(verbosity=2)
