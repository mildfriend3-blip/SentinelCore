"""Automated tests for MirageCC LLVM pass plugin."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

MIRAGE_DIR = Path(__file__).resolve().parents[1]
if str(MIRAGE_DIR / "benchmarks") not in sys.path:
    sys.path.insert(0, str(MIRAGE_DIR / "benchmarks"))

from run_benchmarks import _measure_runs, run_all


class TestMirageCC(unittest.TestCase):
    def test_mirage_preserves_behaviour_and_transforms_ir(self) -> None:
        report = run_all()
        self.assertTrue(report["all_behaviours_preserved"])
        self.assertGreaterEqual(len(report["samples"]), 3)
        for sample in report["samples"]:
            self.assertTrue(sample["all_trials_consistent"])
            self.assertTrue(sample["behaviour_preserved"], msg=f"Mismatch in {sample['sample']}")
            ir = sample["ir_metrics"]
            self.assertTrue(ir, msg="Expected IR metrics JSON from MirageCC pass")
            self.assertGreater(ir["after"]["instructions"], ir["before"]["instructions"])
            self.assertGreater(ir["after"]["branches"], ir["before"]["branches"])
            self.assertGreater(ir["transforms"]["opaque_predicates"], 0)
            self.assertGreater(ir["transforms"]["mba_rewrites"], 0)
            disasm = sample.get("disassembly", {})
            self.assertGreater(disasm["mirage"]["disasm_instructions"], disasm["baseline"]["disasm_instructions"])

    def test_measure_runs_detects_flaky_trial(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            state_file = td_path / "count.txt"
            src = td_path / "flaky.c"
            bin_path = td_path / "flaky"
            path_lit = json.dumps(str(state_file))
            src.write_text(
                f"""
#include <stdio.h>
int main(void) {{
    int c = 0;
    FILE *f = fopen({path_lit}, "r");
    if (f) {{ fscanf(f, "%d", &c); fclose(f); }}
    f = fopen({path_lit}, "w");
    fprintf(f, "%d", c + 1);
    fclose(f);
    printf("val=%d\\n", (c == 4) ? 999 : 1);
    return (c == 4) ? 2 : 0;
}}
""",
                encoding="utf-8",
            )
            subprocess.run(["clang", str(src), "-o", str(bin_path)], check=True)
            _, _, consistent, _, _ = _measure_runs(bin_path, runs=5, warmup=1)
            self.assertFalse(consistent)


if __name__ == "__main__":
    unittest.main(verbosity=2)
