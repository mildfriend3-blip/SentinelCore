"""Automated tests for MirageCC LLVM pass plugin."""

import sys
import unittest
from pathlib import Path

MIRAGE_DIR = Path(__file__).resolve().parents[1]
if str(MIRAGE_DIR / "benchmarks") not in sys.path:
    sys.path.insert(0, str(MIRAGE_DIR / "benchmarks"))

from run_benchmarks import run_all


class TestMirageCC(unittest.TestCase):
    def test_mirage_preserves_behaviour_and_transforms_ir(self) -> None:
        report = run_all()
        self.assertTrue(report["all_behaviours_preserved"])
        self.assertGreaterEqual(len(report["samples"]), 3)
        for sample in report["samples"]:
            self.assertTrue(sample["behaviour_preserved"], msg=f"Mismatch in {sample['sample']}")
            ir = sample["ir_metrics"]
            self.assertTrue(ir, msg="Expected IR metrics JSON from MirageCC pass")
            self.assertGreater(ir["after"]["instructions"], ir["before"]["instructions"])
            self.assertGreater(ir["after"]["branches"], ir["before"]["branches"])
            self.assertGreater(ir["transforms"]["opaque_predicates"], 0)
            self.assertGreater(ir["transforms"]["mba_rewrites"], 0)
            disasm = sample.get("disassembly", {})
            self.assertGreater(disasm["mirage"]["disasm_instructions"], disasm["baseline"]["disasm_instructions"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
