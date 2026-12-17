"""Automated tests for MirageCC LLVM pass plugin."""

import json
import os
import re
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
            src = MIRAGE_DIR / "benchmarks" / "samples" / "xorshift_cipher.c"
            out_bin = td_path / "loop_probe"
            metrics_path = td_path / "mirage_metrics.json"
            env = {k: v for k, v in os.environ.items() if k != "MIRAGE_PROFILE"}
            env["MIRAGE_REPORT_PATH"] = str(metrics_path)
            plugin = MIRAGE_DIR / "libMirageCC.so"
            subprocess.run(["clang", "-O2", f"-fpass-plugin={plugin}", str(src), "-o", str(out_bin)], env=env, check=True)
            data = json.loads(metrics_path.read_text(encoding="utf-8"))
            self.assertEqual(data["profile"], "balanced")
            self.assertGreater(data["skipped_hot_loop_ops"], 0)

    def test_balanced_call_graph_edge_cases_and_llvm_verifier(self) -> None:
        c_src = r"""
#include <stdint.h>
#include <stdio.h>
#include <time.h>

typedef uint32_t (*cb_t)(uint32_t, uint32_t);

__attribute__((noinline))
static uint32_t indirect_hot_op(uint32_t a, uint32_t b) {
    return (a ^ b) + ((a + 0x13579BDFu) & 0xFFFFu);
}

__attribute__((noinline))
static uint32_t transitive_leaf(uint32_t x) {
    return (x + 0x2468ACE1u) ^ (x >> 3);
}

__attribute__((noinline))
static uint32_t transitive_mid(uint32_t x, uint32_t y) {
    return transitive_leaf(x + y) ^ 0x5A5A5A5Au;
}

__attribute__((noinline))
static uint32_t shared_callee(uint32_t x) {
    return (x ^ 0xCAFEBABEu) + 17u;
}

__attribute__((noinline))
static uint32_t rec_accum(uint32_t n, uint32_t acc) {
    if (n <= 1u) return acc ^ 0x10203040u;
    return rec_accum(n - 1u, acc + n) ^ rec_accum(n - 2u, acc ^ n);
}

__attribute__((noinline))
static uint32_t mutual_b(uint32_t n, uint32_t acc);

__attribute__((noinline))
static uint32_t mutual_a(uint32_t n, uint32_t acc) {
    if (n <= 1u) return acc ^ 0x11223344u;
    return (mutual_b(n - 1u, acc ^ n) ^ mutual_b(n - 2u, acc + n)) + 3u;
}

__attribute__((noinline))
static uint32_t mutual_b(uint32_t n, uint32_t acc) {
    if (n <= 1u) return acc ^ 0x05060708u;
    return mutual_a(n - 1u, acc + (n << 1)) ^ mutual_a(n - 2u, acc - n);
}

__attribute__((noinline))
static uint32_t dispatch_indirect(cb_t fn, uint32_t count) {
    uint32_t acc = 0x12345678u;
    for (uint32_t i = 0; i < count; i++) {
        acc = fn(acc, i);
    }
    return acc;
}

__attribute__((noinline))
static uint32_t nested_caller(uint32_t outer, uint32_t inner) {
    uint32_t acc = 0u;
    for (uint32_t i = 0; i < outer; i++) {
        for (uint32_t j = 0; j < inner; j++) {
            acc ^= transitive_mid(i, j) + shared_callee(acc + j);
        }
    }
    return acc;
}

__attribute__((noinline))
static uint32_t cold_caller(uint32_t seed) {
    return (shared_callee(seed) + 0x778899AAu) ^ (seed - 0x01020304u);
}

int main(void) {
    volatile cb_t fp = indirect_hot_op;
    uint32_t r1 = dispatch_indirect(fp, 200000u);
    uint32_t r2 = nested_caller(200u, 200u);
    uint32_t r3 = rec_accum(12u, 7u);
    uint32_t r4 = mutual_a(10u, 11u);
    uint32_t r5 = cold_caller(r1 ^ r2);
    printf("cg=%08x:%08x:%08x:%08x:%08x\n", r1, r2, r3, r4, r5);
    return 0;
}
"""
        plugin = MIRAGE_DIR / "libMirageCC.so"
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            src = td_path / "cg_edges.c"
            src.write_text(c_src, encoding="utf-8")
            base_bin = td_path / "cg_base"
            bal_bin = td_path / "cg_bal"
            bal_ll = td_path / "cg_bal.ll"
            full_ll = td_path / "cg_full.ll"
            bal_metrics = td_path / "bal_metrics.json"

            subprocess.run(["clang", "-O2", str(src), "-o", str(base_bin)], check=True)

            env_bal = dict(os.environ)
            env_bal["MIRAGE_PROFILE"] = "balanced"
            env_bal["MIRAGE_REPORT_PATH"] = str(bal_metrics)
            subprocess.run(
                ["clang", "-O2", f"-fpass-plugin={plugin}", str(src), "-S", "-emit-llvm", "-o", str(bal_ll)],
                env=env_bal,
                check=True,
            )
            subprocess.run(["opt", "-passes=verify", str(bal_ll), "-disable-output"], check=True)
            subprocess.run(
                ["clang", "-O2", f"-fpass-plugin={plugin}", str(src), "-o", str(bal_bin)],
                env=env_bal,
                check=True,
            )

            env_full = dict(os.environ)
            env_full["MIRAGE_PROFILE"] = "full"
            subprocess.run(
                ["clang", "-O2", f"-fpass-plugin={plugin}", str(src), "-S", "-emit-llvm", "-o", str(full_ll)],
                env=env_full,
                check=True,
            )
            subprocess.run(["opt", "-passes=verify", str(full_ll), "-disable-output"], check=True)

            out_base = subprocess.run([str(base_bin)], capture_output=True, text=True, check=True).stdout.strip()
            out_bal = subprocess.run([str(bal_bin)], capture_output=True, text=True, check=True).stdout.strip()
            self.assertEqual(out_base, out_bal)

            report_lines = [json.loads(line) for line in bal_metrics.read_text("utf-8").strip().splitlines() if line.strip()]
            metrics = report_lines[-1]
            self.assertEqual(metrics["profile"], "balanced")
            self.assertGreaterEqual(metrics["skipped_hot_loop_ops"], 12)
            # Confirm transformed LL contains zero volatile spills inside indirect/transitive/shared/recursive definitions
            ll_txt = bal_ll.read_text(encoding="utf-8")
            for hot_fn in ("@indirect_hot_op", "@transitive_leaf", "@transitive_mid", "@shared_callee", "@rec_accum", "@mutual_a", "@mutual_b"):
                m = re.search(rf"^define [^{{\n]*{re.escape(hot_fn)}\(.*?^\}}", ll_txt, flags=re.MULTILINE | re.DOTALL)
                self.assertIsNotNone(m, msg=f"Missing definition for {hot_fn}")
                assert m is not None
                self.assertNotIn("store volatile", m.group(0), msg=f"{hot_fn} leaked volatile op in balanced mode")
            # Meanwhile non-hot cold_caller SHOULD still receive entry-hoisted protection in balanced mode
            m_cold = re.search(r"^define [^{\n]*@cold_caller\(.*?^\}", ll_txt, flags=re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(m_cold)
            assert m_cold is not None
            self.assertIn("store volatile", m_cold.group(0))

    def test_indirect_call_precision_keeps_unrelated_cold_handlers_protected(self) -> None:
        # Mixed application: hot loop dispatches cb_hot(u32, u32) 2M times, while unrelated cold dispatch table
        # holds address-taken cold_audit(u64, u64, u64) and cold_verify(i32) handlers that should remain obfuscated.
        c_src = r"""
#include <stdint.h>
#include <stdio.h>
#include <time.h>

typedef uint32_t (*hot_cb_t)(uint32_t, uint32_t);
typedef uint64_t (*cold_audit_t)(uint64_t, uint64_t, uint64_t);

__attribute__((noinline))
static uint32_t hot_stream_step(uint32_t s, uint32_t k) {
    return ((s ^ (s << 7)) + k) ^ 0x45D9F3Bu;
}

__attribute__((noinline))
static uint64_t cold_audit_handler(uint64_t a, uint64_t b, uint64_t c) {
    return ((a ^ b) + (c ^ 0x89ABCDEF01234567ULL)) - 0x1122334455667788ULL;
}

__attribute__((noinline))
static uint64_t cold_policy_handler(uint64_t a, uint64_t b, uint64_t c) {
    return (a + b + c) ^ 0x0F0E0D0C0B0A0908ULL;
}

int main(void) {
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    volatile hot_cb_t hot_fp = hot_stream_step;
    uint32_t acc = 0x13579BDFu;
    for (uint32_t i = 0; i < 10000000u; i++) {
        acc = hot_fp(acc, i);
    }

    static const cold_audit_t cold_table[2] = {cold_audit_handler, cold_policy_handler};
    volatile int idx = (int)(acc & 1u);
    uint64_t tag = cold_table[idx]((uint64_t)acc, 0xCAFEBABE12345678ULL, 42ULL);

    clock_gettime(CLOCK_MONOTONIC, &t1);
    double ms = ((t1.tv_sec - t0.tv_sec) * 1000.0) + ((t1.tv_nsec - t0.tv_nsec) / 1e6);
    printf("mixed=%08x:%016llx internal_ms=%.3f\n", acc, (unsigned long long)tag, ms);
    return 0;
}
"""
        plugin = MIRAGE_DIR / "libMirageCC.so"
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            src = td_path / "mixed_indirect.c"
            src.write_text(c_src, encoding="utf-8")
            base_bin = td_path / "mixed_base"
            bal_bin = td_path / "mixed_bal"
            bal_ll = td_path / "mixed_bal.ll"

            subprocess.run(["clang", "-O2", str(src), "-o", str(base_bin)], check=True)
            env_bal = dict(os.environ)
            env_bal["MIRAGE_PROFILE"] = "balanced"
            subprocess.run(
                ["clang", "-O2", f"-fpass-plugin={plugin}", str(src), "-S", "-emit-llvm", "-o", str(bal_ll)],
                env=env_bal,
                check=True,
            )
            subprocess.run(["opt", "-passes=verify", str(bal_ll), "-disable-output"], check=True)
            subprocess.run(
                ["clang", "-O2", f"-fpass-plugin={plugin}", str(src), "-o", str(bal_bin)],
                env=env_bal,
                check=True,
            )

            ll_txt = bal_ll.read_text(encoding="utf-8")
            m_hot = re.search(r"^define [^{\n]*@hot_stream_step\(.*?^\}", ll_txt, flags=re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(m_hot)
            assert m_hot is not None
            self.assertNotIn("store volatile", m_hot.group(0))

            for cold_fn in ("@cold_audit_handler", "@cold_policy_handler"):
                m_c = re.search(rf"^define [^{{\n]*{re.escape(cold_fn)}\(.*?^\}}", ll_txt, flags=re.MULTILINE | re.DOTALL)
                self.assertIsNotNone(m_c, msg=f"Missing {cold_fn}")
                assert m_c is not None
                self.assertIn("store volatile", m_c.group(0), msg=f"Unrelated address-taken {cold_fn} lost protection")

            out_b, rc_b, cons_b, _, int_b = _measure_runs(base_bin, runs=30, warmup=3)
            out_m, rc_m, cons_m, _, int_m = _measure_runs(bal_bin, runs=30, warmup=3)
            self.assertTrue(cons_b and cons_m)
            self.assertEqual((out_b, rc_b), (out_m, rc_m))
            assert int_b is not None and int_m is not None
            # Check statistical significance (95% CI lower bound) rather than single-run core-scheduling jitter
            import math
            se = math.sqrt((int_b["stdev_ms"] ** 2) / 30 + (int_m["stdev_ms"] ** 2) / 30)
            ci95_low_ms = (int_m["mean_ms"] - int_b["mean_ms"]) - 2.045 * se
            ci95_low_pct = (ci95_low_ms / max(int_b["mean_ms"], 0.001)) * 100.0
            self.assertLessEqual(ci95_low_pct, 15.0, msg=f"Hot indirect workload regression exceeds +15% CI bound: {ci95_low_pct:.2f}%")

    def test_variadic_indirect_call_signature_precision_and_abi_checks(self) -> None:
        # Compatible variadic hot_var_op(uint32_t, ...) called via variadic pointer in loop must be skipped,
        # while mismatched variadic fixed-param types and non-variadic same-return cold functions stay protected.
        c_src = r"""
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>

typedef uint32_t (*hot_var_t)(uint32_t, ...);
typedef uint32_t (*cold_var_ptr_t)(const char *, ...);
typedef uint32_t (*cold_var_extra_t)(uint32_t, uint64_t, ...);
typedef uint32_t (*cold_fixed_t)(uint32_t, uint32_t);

__attribute__((noinline))
static uint32_t hot_var_op(uint32_t a, ...) {
    va_list ap;
    va_start(ap, a);
    uint32_t b = va_arg(ap, uint32_t);
    va_end(ap);
    return (a ^ b) + 0x45D9F3Bu;
}

__attribute__((noinline))
static uint32_t cold_var_ptr(const char *tag, ...) {
    va_list ap;
    va_start(ap, tag);
    uint32_t k = va_arg(ap, uint32_t);
    va_end(ap);
    return ((uint32_t)tag[0] + k) ^ 0x13579BDFu;
}

__attribute__((noinline))
static uint32_t cold_var_extra(uint32_t a, uint64_t extra, ...) {
    va_list ap;
    va_start(ap, extra);
    uint32_t c = va_arg(ap, uint32_t);
    va_end(ap);
    return ((a ^ (uint32_t)extra) + c) - 0x2468ACE1u;
}

__attribute__((noinline))
static uint32_t cold_fixed_op(uint32_t a, uint32_t b) {
    return (a + b) ^ 0xCAFEBABEu;
}

int main(void) {
    volatile hot_var_t hot_fp = hot_var_op;
    uint32_t acc = 0x11223344u;
    for (uint32_t i = 0; i < 500000u; i++) {
        acc = hot_fp(acc, i);
    }

    volatile cold_var_ptr_t c1 = cold_var_ptr;
    volatile cold_var_extra_t c2 = cold_var_extra;
    volatile cold_fixed_t c3 = cold_fixed_op;
    uint32_t out = c1("S", acc) ^ c2(acc, 0x9988776655443322ULL, 7u) ^ c3(acc, 13u);
    printf("var_prec=%08x:%08x\n", acc, out);
    return 0;
}
"""
        plugin = MIRAGE_DIR / "libMirageCC.so"
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            src = td_path / "var_prec.c"
            src.write_text(c_src, encoding="utf-8")
            base_bin = td_path / "var_base"
            bal_bin = td_path / "var_bal"
            bal_ll = td_path / "var_bal.ll"

            subprocess.run(["clang", "-O2", str(src), "-o", str(base_bin)], check=True)
            env_bal = dict(os.environ)
            env_bal["MIRAGE_PROFILE"] = "balanced"
            subprocess.run(
                ["clang", "-O2", f"-fpass-plugin={plugin}", str(src), "-S", "-emit-llvm", "-o", str(bal_ll)],
                env=env_bal,
                check=True,
            )
            subprocess.run(["opt", "-passes=verify", str(bal_ll), "-disable-output"], check=True)
            subprocess.run(
                ["clang", "-O2", f"-fpass-plugin={plugin}", str(src), "-o", str(bal_bin)],
                env=env_bal,
                check=True,
            )

            out_base = subprocess.run([str(base_bin)], capture_output=True, text=True, check=True).stdout.strip()
            out_bal = subprocess.run([str(bal_bin)], capture_output=True, text=True, check=True).stdout.strip()
            self.assertEqual(out_base, out_bal)

            ll_txt = bal_ll.read_text(encoding="utf-8")
            m_hot = re.search(r"^define [^{\n]*@hot_var_op\(.*?^\}", ll_txt, flags=re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(m_hot)
            assert m_hot is not None
            self.assertNotIn("store volatile", m_hot.group(0), msg="Compatible variadic hot callee was not skipped")

            for cold_fn in ("@cold_var_ptr", "@cold_var_extra", "@cold_fixed_op"):
                m_c = re.search(rf"^define [^{{\n]*{re.escape(cold_fn)}\(.*?^\}}", ll_txt, flags=re.MULTILINE | re.DOTALL)
                self.assertIsNotNone(m_c, msg=f"Missing {cold_fn}")
                assert m_c is not None
                self.assertIn("store volatile", m_c.group(0), msg=f"Mismatched variadic/fixed {cold_fn} lost protection")


if __name__ == "__main__":
    unittest.main(verbosity=2)
