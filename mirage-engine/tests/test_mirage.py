"""Automated tests for MirageCC LLVM pass plugin."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

MIRAGE_DIR = Path(__file__).resolve().parents[1]
if str(MIRAGE_DIR / "benchmarks") not in sys.path:
    sys.path.insert(0, str(MIRAGE_DIR / "benchmarks"))
if str(MIRAGE_DIR / "analysis") not in sys.path:
    sys.path.insert(0, str(MIRAGE_DIR / "analysis"))

from re_workflow_eval import _measure_llvm_dot_cfg, _z3_lift_single_bb_expr, analyze_stripped_native_cfg, run_pattern_deobfuscation_oracle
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
        bal = report.get("selective_balanced_samples", [])
        self.assertEqual(len(bal), len(report["samples"]))
        xorshift_bal = next(r for r in bal if r["sample"] == "xorshift_cipher.c")
        self.assertEqual(xorshift_bal["ir_metrics"].get("profile"), "balanced")
        self.assertGreater(xorshift_bal["ir_metrics"].get("skipped_hot_loop_ops", 0), 0)
        self.assertTrue(xorshift_bal["behaviour_preserved"])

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

    def test_re_workflow_oracle_and_stripped_cfg(self) -> None:
        synthetic_ir = """
define i32 @kernel(i32 %a, i32 %b) {
entry:
  %0 = xor i32 %a, %b
  %1 = and i32 %a, %b
  %2 = shl i32 %1, 1
  %3 = add i32 %0, %2
  %4 = add i32 %a, 1
  %5 = mul i32 %a, %4
  %6 = and i32 %5, 1
  %7 = icmp eq i32 %6, 0
  ret i32 %3
}
"""
        oracle = run_pattern_deobfuscation_oracle(synthetic_ir)
        self.assertEqual(oracle["cracked_mba_add"], 1)
        self.assertEqual(oracle["cracked_opaque_predicates"], 1)

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            src = td_path / "cfg_probe.c"
            obj = td_path / "cfg_probe.o"
            src.write_text("int f(int x) { return (x & 1) ? (x + 3) : (x ^ 7); }\n", encoding="utf-8")
            ll = td_path / "cfg_probe.ll"
            subprocess.run(["clang", "-O0", "-S", "-emit-llvm", str(src), "-o", str(ll)], check=True)
            dot_cfg = _measure_llvm_dot_cfg(ll, td_path)
            subprocess.run(["clang", "-O0", "-c", str(src), "-o", str(obj)], check=True)
            cfg = analyze_stripped_native_cfg(obj)
            self.assertGreater(cfg["instructions"], 0)
            self.assertGreaterEqual(cfg["basic_blocks"], 1)
            self.assertGreaterEqual(cfg["cyclomatic_complexity"], 1)
            self.assertLessEqual(abs(dot_cfg["dot_basic_blocks"] - cfg["basic_blocks"]), 2)

        # Ensure _z3_lift_single_bb_expr handles unsupported symbols cleanly without crashing
        class _DummyZ3:
            @staticmethod
            def BitVec(name, bw):
                return 1

            @staticmethod
            def BitVecVal(val, bw):
                return val

            @staticmethod
            def LShR(a, b):
                return a >> b

        self.assertIsNone(_z3_lift_single_bb_expr("define i32 @kernel(i32 %0) {\n  %1 = add i32 %75, 1\n  ret i32 %1\n}\n", _DummyZ3))
        self.assertIsNotNone(_z3_lift_single_bb_expr("define i32 @kernel(i32 %0) {\n  %1 = add i32 %0, 5\n  ret i32 %1\n}\n", _DummyZ3))

    def test_default_profile_is_balanced(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            src = td_path / "loop_probe.c"
            out_bin = td_path / "loop_probe"
            metrics_path = td_path / "mirage_metrics.json"
            src.write_text(
                "int main(void){ volatile unsigned x=1; for(unsigned i=0;i<10;i++) x+=i; return (int)(x&1); }\n",
                encoding="utf-8",
            )
            env = {k: v for k, v in os.environ.items() if k != "MIRAGE_PROFILE"}
            env["MIRAGE_METRICS_OUT"] = str(metrics_path)
            plugin = MIRAGE_DIR / "libMirageCC.so"
            subprocess.run(["clang", "-O2", f"-fpass-plugin={plugin}", str(src), "-o", str(out_bin)], env=env, check=True)
            data = json.loads(metrics_path.read_text(encoding="utf-8"))
            self.assertEqual(data["profile"], "balanced")
            self.assertGreater(data["skipped_hot_loop_ops"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
