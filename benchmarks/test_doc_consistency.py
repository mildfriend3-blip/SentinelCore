"""CI & local consistency guard ensuring docs, report, and dashboard match latest_results.json."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "benchmarks") not in sys.path:
    sys.path.insert(0, str(ROOT / "benchmarks"))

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
