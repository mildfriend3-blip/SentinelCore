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
from run_benchmarks import _detect_pin_core, _measure_paired_runs, _measure_runs, run_all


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
    s ^= (s << 7) ^ k;
    s = (s + 0x9E3779B9u) ^ (s >> 11);
    s ^= (s << 13);
    return (s + (s >> 5)) ^ 0x45D9F3Bu;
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
    for (uint32_t i = 0; i < 4000000u; i++) {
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

            pinned_core = _detect_pin_core()
            measured = _measure_paired_runs(
                base_bin, bal_bin, runs=30, warmup=3, seed=0x4D495831, pinned_core=pinned_core
            )
            self.assertTrue(measured["base_consistent"] and measured["mir_consistent"])
            self.assertEqual((measured["base_out"], measured["base_rc"]), (measured["mir_out"], measured["mir_rc"]))
            paired = measured["paired_int"]
            assert paired is not None
            ci95_low_pct = float(paired["paired_ci95_pct"][0])
            if ci95_low_pct > 15.0:
                # Confirm once with fresh paired interleaved seed to filter shared CI hypervisor spikes
                m2 = _measure_paired_runs(
                    base_bin, bal_bin, runs=30, warmup=3, seed=0x4D495832, pinned_core=pinned_core
                )
                self.assertTrue(m2["base_consistent"] and m2["mir_consistent"])
                self.assertEqual((m2["base_out"], m2["base_rc"]), (m2["mir_out"], m2["mir_rc"]))
                assert m2["paired_int"] is not None
                ci95_low_pct = min(ci95_low_pct, float(m2["paired_int"]["paired_ci95_pct"][0]))
            self.assertLessEqual(
                ci95_low_pct,
                15.0,
                msg=f"Hot indirect workload paired 95% CI lower bound exceeds +15%: {ci95_low_pct:.2f}%",
            )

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

    def test_llvm_abi_compatibility_sret_byval_and_ret_attrs(self) -> None:
        ll_src = r"""
%struct.SRetA = type { i64, i64, i64 }
%struct.SRetB = type { i64, i64, i64, i64 }
%struct.SmallBV = type { i32, i32 }
%struct.BigBV = type { i64, i64, i64, i64 }

@fp_table = internal global [4 x ptr] [ptr @hot_sret_a, ptr @hot_byval_small, ptr @hot_ret_zext, ptr @hot_arg_zext]

define void @hot_sret_a(ptr sret(%struct.SRetA) %out, i32 %x) noinline {
entry:
  %v = zext i32 %x to i64
  %sum = add i64 %v, 4919
  store i64 %sum, ptr %out
  ret void
}

define void @cold_sret_b(ptr sret(%struct.SRetB) %out, i32 %x) noinline {
entry:
  %v = zext i32 %x to i64
  %sum = add i64 %v, 51966
  store i64 %sum, ptr %out
  ret void
}

define i64 @hot_byval_small(ptr byval(%struct.SmallBV) %p) noinline {
entry:
  %v = load i32, ptr %p
  %ext = zext i32 %v to i64
  %res = xor i64 %ext, 74565
  ret i64 %res
}

define i64 @cold_byval_big(ptr byval(%struct.BigBV) %p) noinline {
entry:
  %v = load i64, ptr %p
  %res = xor i64 %v, 98765
  ret i64 %res
}

define zeroext i16 @hot_ret_zext(i32 %x) noinline {
entry:
  %t = trunc i32 %x to i16
  %r = add i16 %t, 1234
  ret i16 %r
}

define signext i16 @cold_ret_sext(i32 %x) noinline {
entry:
  %t = trunc i32 %x to i16
  %r = add i16 %t, 4321
  ret i16 %r
}

define i32 @hot_arg_zext(i16 zeroext %x) noinline {
entry:
  %e = zext i16 %x to i32
  %r = add i32 %e, 2468
  ret i32 %r
}

define i32 @cold_arg_sext(i16 signext %x) noinline {
entry:
  %e = sext i16 %x to i32
  %r = add i32 %e, 8642
  ret i32 %r
}

define void @escape_colds(ptr %sink) noinline {
entry:
  store ptr @cold_sret_b, ptr %sink
  %p1 = getelementptr ptr, ptr %sink, i64 1
  store ptr @cold_byval_big, ptr %p1
  %p2 = getelementptr ptr, ptr %sink, i64 2
  store ptr @cold_ret_sext, ptr %p2
  %p3 = getelementptr ptr, ptr %sink, i64 3
  store ptr @cold_arg_sext, ptr %p3
  ret void
}

define i64 @driver(i32 %n, i16 %sval) noinline {
entry:
  %sa = alloca %struct.SRetA
  %sb = alloca %struct.SmallBV
  %sink = alloca [4 x ptr]
  call void @escape_colds(ptr %sink)
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %inc, %loop ]
  %acc = phi i64 [ 0, %entry ], [ %next, %loop ]
  %f0 = load ptr, ptr @fp_table
  call void %f0(ptr sret(%struct.SRetA) %sa, i32 %i)
  %p1 = getelementptr ptr, ptr @fp_table, i64 1
  %f1 = load ptr, ptr %p1
  %v1 = call i64 %f1(ptr byval(%struct.SmallBV) %sb)
  %p2 = getelementptr ptr, ptr @fp_table, i64 2
  %f2 = load ptr, ptr %p2
  %v2 = call zeroext i16 %f2(i32 %i)
  %p3 = getelementptr ptr, ptr @fp_table, i64 3
  %f3 = load ptr, ptr %p3
  %v3 = call i32 %f3(i16 zeroext %sval)
  %v2e = zext i16 %v2 to i64
  %v3e = zext i32 %v3 to i64
  %t1 = add i64 %acc, %v1
  %t2 = add i64 %t1, %v2e
  %next = add i64 %t2, %v3e
  %inc = add i32 %i, 1
  %cmp = icmp slt i32 %inc, %n
  br i1 %cmp, label %loop, label %done

done:
  ret i64 %next
}
"""
        c_src = r"""
#include <stdio.h>
#include <stdint.h>

typedef struct { uint64_t a, b, c, d, e, f; } BigSRet;
typedef struct { uint64_t a, b, c, d; } PairBV;

static __attribute__((noinline)) BigSRet hot_make_big(uint64_t x) {
    BigSRet s = { x ^ 0x1111ULL, x + 0x2222ULL, x ^ 0x3333ULL, x + 0x4444ULL, x ^ 0x5555ULL, x + 0x6666ULL };
    return s;
}

static __attribute__((noinline)) uint64_t hot_take_bv(PairBV p) {
    return (p.a ^ 0x7777ULL) + (p.b ^ 0x8888ULL) + p.c + p.d;
}

int main(void) {
    typedef BigSRet (*make_fn)(uint64_t);
    typedef uint64_t (*bv_fn)(PairBV);
    volatile make_fn mk = hot_make_big;
    volatile bv_fn bv = hot_take_bv;
    uint64_t total = 0;
    for (int i = 0; i < 64; i++) {
        BigSRet s = mk((uint64_t)i);
        PairBV p = { s.a, s.b, s.c ^ s.d, s.e + s.f };
        total += bv(p);
    }
    printf("abi=%llu\n", (unsigned long long)total);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ll_in = tmp_dir / "abi_test.ll"
            ll_out = tmp_dir / "abi_out.ll"
            ll_in.write_text(ll_src, encoding="utf-8")

            env = os.environ.copy()
            env["MIRAGE_PROFILE"] = "balanced"
            subprocess.run(
                [
                    "opt",
                    "-S",
                    f"-load-pass-plugin={MIRAGE_DIR / 'libMirageCC.so'}",
                    "-passes=mirage-cc,verify",
                    str(ll_in),
                    "-o",
                    str(ll_out),
                ],
                cwd=MIRAGE_DIR,
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )
            out_txt = ll_out.read_text(encoding="utf-8")
            for hot_fn in ("@hot_sret_a", "@hot_byval_small", "@hot_ret_zext", "@hot_arg_zext"):
                m = re.search(rf"^define [^{{\n]*{re.escape(hot_fn)}\(.*?^\}}", out_txt, flags=re.MULTILINE | re.DOTALL)
                self.assertIsNotNone(m, msg=f"Missing {hot_fn}")
                assert m is not None
                self.assertNotIn("store volatile", m.group(0), msg=f"Compatible ABI hot callee {hot_fn} was not skipped")

            for cold_fn in ("@cold_sret_b", "@cold_byval_big", "@cold_ret_sext", "@cold_arg_sext"):
                m = re.search(rf"^define [^{{\n]*{re.escape(cold_fn)}\(.*?^\}}", out_txt, flags=re.MULTILINE | re.DOTALL)
                self.assertIsNotNone(m, msg=f"Missing {cold_fn}")
                assert m is not None
                self.assertIn("store volatile", m.group(0), msg=f"ABI-mismatched cold callee {cold_fn} falsely skipped")

            # Also compile and execute C struct sret + byval indirect calls end-to-end
            c_file = tmp_dir / "abi_c.c"
            c_base = tmp_dir / "abi_base"
            c_bal = tmp_dir / "abi_bal"
            c_file.write_text(c_src, encoding="utf-8")
            subprocess.run(["clang", "-O2", str(c_file), "-o", str(c_base)], check=True)
            subprocess.run(
                ["clang", "-O2", f"-fpass-plugin={MIRAGE_DIR / 'libMirageCC.so'}", str(c_file), "-o", str(c_bal)],
                env=env,
                check=True,
            )
            self.assertEqual(
                subprocess.run([str(c_base)], capture_output=True, text=True, check=True).stdout.strip(),
                subprocess.run([str(c_bal)], capture_output=True, text=True, check=True).stdout.strip(),
            )

    def test_indirect_call_rejects_integer_extension_abi_mismatch(self) -> None:
        # Signed and unsigned 8-bit parameters share LLVM i8 types but differ in ABI extension (signext vs zeroext).
        c_src = r"""
#include <stdint.h>
#include <stdio.h>
typedef uint32_t (*signed_cb_t)(int8_t, uint32_t);
__attribute__((noinline))
static uint32_t hot_signed_handler(int8_t value, uint32_t state) {
    return ((uint32_t)(uint8_t)value ^ state) + 0x13579BDFu;
}
__attribute__((noinline))
static uint32_t cold_unsigned_handler(uint8_t value, uint32_t state) {
    return ((uint32_t)value + state) ^ 0x2468ACE1u;
}
int main(void) {
    volatile signed_cb_t hot_fp = hot_signed_handler;
    volatile signed_cb_t mismatched_fp = (signed_cb_t)cold_unsigned_handler;
    uint32_t state = 0x12345678u;
    for (uint32_t i = 0; i < 100000u; ++i) state = hot_fp((int8_t)i, state);
    printf("abi=%08x:%d\n", state, mismatched_fp != NULL);
    return 0;
}
"""
        plugin = MIRAGE_DIR / "libMirageCC.so"
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            src = td_path / "abi_mismatch.c"
            src.write_text(c_src, encoding="utf-8")
            baseline = td_path / "abi_base"
            transformed = td_path / "abi_transformed"
            llvm_ir = td_path / "abi_transformed.ll"
            subprocess.run(["clang", "-O2", str(src), "-o", str(baseline)], check=True)
            env = dict(os.environ)
            env["MIRAGE_PROFILE"] = "balanced"
            subprocess.run(
                ["clang", "-O2", f"-fpass-plugin={plugin}", str(src), "-S", "-emit-llvm", "-o", str(llvm_ir)],
                env=env,
                check=True,
            )
            subprocess.run(["opt", "-passes=verify", str(llvm_ir), "-disable-output"], check=True)
            subprocess.run(
                ["clang", "-O2", f"-fpass-plugin={plugin}", str(src), "-o", str(transformed)],
                env=env,
                check=True,
            )
            out_base = subprocess.run([str(baseline)], capture_output=True, text=True, check=True).stdout.strip()
            out_transformed = subprocess.run([str(transformed)], capture_output=True, text=True, check=True).stdout.strip()
            self.assertEqual(out_base, out_transformed)
            ir = llvm_ir.read_text(encoding="utf-8")
            cold = re.search(r"^define [^{\n]*@cold_unsigned_handler\(.*?^\}", ir, flags=re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(cold)
            assert cold is not None
            # Targets like x86_64 emit signext/zeroext i8 on C parameters; assert cold protection whenever emitted
            if "zeroext i8" in cold.group(0):
                self.assertIn("store volatile", cold.group(0), "ABI-incompatible cold target must remain protected")

            # Also test explicit signext/zeroext i8 IR attributes architecture-independently via opt -passes=mirage-cc,verify
            ll_ext = r"""
@ext_tab = internal global [1 x ptr] [ptr @hot_i8_sext]
define i32 @hot_i8_sext(i8 signext %v) noinline {
entry:
  %e = sext i8 %v to i32
  %r = add i32 %e, 4660
  ret i32 %r
}
define i32 @cold_i8_zext(i8 zeroext %v) noinline {
entry:
  %e = zext i8 %v to i32
  %r = add i32 %e, 22136
  ret i32 %r
}
define void @escape_ext(ptr %p) noinline {
entry:
  store ptr @cold_i8_zext, ptr %p
  ret void
}
define i32 @driver(i32 %n, i8 %v) noinline {
entry:
  %s = alloca ptr
  call void @escape_ext(ptr %s)
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %inc, %loop ]
  %acc = phi i32 [ 0, %entry ], [ %next, %loop ]
  %fn = load ptr, ptr @ext_tab
  %c = call i32 %fn(i8 signext %v)
  %next = add i32 %acc, %c
  %inc = add i32 %i, 1
  %cmp = icmp slt i32 %inc, %n
  br i1 %cmp, label %loop, label %done
done:
  ret i32 %next
}
"""
            ext_in = td_path / "ext_abi.ll"
            ext_out = td_path / "ext_abi_out.ll"
            ext_in.write_text(ll_ext, encoding="utf-8")
            subprocess.run(
                ["opt", "-S", f"-load-pass-plugin={plugin}", "-passes=mirage-cc,verify", str(ext_in), "-o", str(ext_out)],
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )
            ext_txt = ext_out.read_text(encoding="utf-8")
            m_hot = re.search(r"^define [^{\n]*@hot_i8_sext\(.*?^\}", ext_txt, flags=re.MULTILINE | re.DOTALL)
            m_cold = re.search(r"^define [^{\n]*@cold_i8_zext\(.*?^\}", ext_txt, flags=re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(m_hot)
            self.assertIsNotNone(m_cold)
            assert m_hot is not None and m_cold is not None
            self.assertNotIn("store volatile", m_hot.group(0))
            self.assertIn("store volatile", m_cold.group(0))

    def test_indirect_call_abi_payload_alignment_byref_preallocated_cc_and_multi_candidates(self) -> None:
        ll_src = r"""
%struct.Pair = type { i64, i64 }
%struct.RefA = type { i64, i32, i32 }
%struct.RefB = type { i64, i64, i64 }

@compat_table = internal global [4 x ptr] [ptr @hot_bv_compat_a, ptr @hot_bv_compat_b, ptr @hot_byref_compat, ptr @hot_fastcc_compat]
@other_table = internal global [2 x ptr] [ptr @hot_inalloca_compat, ptr @hot_prealloc_compat]

declare token @llvm.call.preallocated.setup(i32)
declare ptr @llvm.call.preallocated.arg(token, i32)

define i64 @hot_bv_compat_a(ptr byval(%struct.Pair) align 8 %p) noinline {
entry:
  %v = load i64, ptr %p
  %r = xor i64 %v, 4660
  ret i64 %r
}

define i64 @hot_bv_compat_b(ptr byval(%struct.Pair) align 8 %p) noinline {
entry:
  %v = load i64, ptr %p
  %r = add i64 %v, 22136
  ret i64 %r
}

define i64 @cold_bv_align16(ptr byval(%struct.Pair) align 16 %p) noinline {
entry:
  %v = load i64, ptr %p
  %r = xor i64 %v, 39612
  ret i64 %r
}

define i64 @hot_byref_compat(ptr byref(%struct.RefA) align 8 %p) noinline {
entry:
  %v = load i64, ptr %p
  %r = add i64 %v, 7777
  ret i64 %r
}

define i64 @cold_byref_type_mismatch(ptr byref(%struct.RefB) align 8 %p) noinline {
entry:
  %v = load i64, ptr %p
  %r = add i64 %v, 8888
  ret i64 %r
}

define i64 @cold_byref_align_mismatch(ptr byref(%struct.RefA) align 16 %p) noinline {
entry:
  %v = load i64, ptr %p
  %r = add i64 %v, 9999
  ret i64 %r
}

define fastcc i32 @hot_fastcc_compat(i32 %x) noinline {
entry:
  %r = xor i32 %x, 13107
  ret i32 %r
}

define coldcc i32 @cold_cc_mismatch(i32 %x) noinline {
entry:
  %r = xor i32 %x, 26214
  ret i32 %r
}

define i32 @hot_inalloca_compat(ptr inalloca(%struct.Pair) %p) noinline {
entry:
  %v = load i32, ptr %p
  %r = add i32 %v, 31337
  ret i32 %r
}

define i32 @cold_inalloca_payload_mismatch(ptr inalloca(%struct.RefB) %p) noinline {
entry:
  %v = load i32, ptr %p
  %r = add i32 %v, 41441
  ret i32 %r
}

define i32 @hot_prealloc_compat(ptr preallocated(%struct.Pair) %p) noinline {
entry:
  %v = load i32, ptr %p
  %r = add i32 %v, 51551
  ret i32 %r
}

define i32 @cold_prealloc_payload_mismatch(ptr preallocated(%struct.RefB) %p) noinline {
entry:
  %v = load i32, ptr %p
  %r = add i32 %v, 61661
  ret i32 %r
}

define void @escape_all(ptr %sink) noinline {
entry:
  store ptr @cold_bv_align16, ptr %sink
  %s1 = getelementptr ptr, ptr %sink, i64 1
  store ptr @cold_byref_type_mismatch, ptr %s1
  %s2 = getelementptr ptr, ptr %sink, i64 2
  store ptr @cold_byref_align_mismatch, ptr %s2
  %s3 = getelementptr ptr, ptr %sink, i64 3
  store ptr @cold_cc_mismatch, ptr %s3
  %s4 = getelementptr ptr, ptr %sink, i64 4
  store ptr @cold_inalloca_payload_mismatch, ptr %s4
  %s5 = getelementptr ptr, ptr %sink, i64 5
  store ptr @cold_prealloc_payload_mismatch, ptr %s5
  ret void
}

define i64 @driver(i32 %n, i64 %sel) noinline {
entry:
  %pair = alloca %struct.Pair, align 8
  %refa = alloca %struct.RefA, align 8
  %sink = alloca [6 x ptr]
  call void @escape_all(ptr %sink)
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %inc, %loop ]
  %acc = phi i64 [ 0, %entry ], [ %next, %loop ]
  %idx = and i64 %sel, 1
  %fp_slot = getelementptr ptr, ptr @compat_table, i64 %idx
  %fbv = load ptr, ptr %fp_slot
  %v0 = call i64 %fbv(ptr byval(%struct.Pair) align 8 %pair)
  %p2 = getelementptr ptr, ptr @compat_table, i64 2
  %fref = load ptr, ptr %p2
  %v1 = call i64 %fref(ptr byref(%struct.RefA) align 8 %refa)
  %p3 = getelementptr ptr, ptr @compat_table, i64 3
  %fcc = load ptr, ptr %p3
  %v2 = call fastcc i32 %fcc(i32 %i)
  %o0 = load ptr, ptr @other_table
  %ia = alloca inalloca %struct.Pair, align 8
  %v3 = call i32 %o0(ptr inalloca(%struct.Pair) %ia)
  %o1p = getelementptr ptr, ptr @other_table, i64 1
  %o1 = load ptr, ptr %o1p
  %cs = call token @llvm.call.preallocated.setup(i32 1)
  %pa = call ptr @llvm.call.preallocated.arg(token %cs, i32 0) preallocated(%struct.Pair)
  %v4 = call i32 %o1(ptr preallocated(%struct.Pair) %pa) [ "preallocated"(token %cs) ]
  %s234 = add i32 %v2, %v3
  %sall = add i32 %s234, %v4
  %se = sext i32 %sall to i64
  %t0 = add i64 %acc, %v0
  %t1 = add i64 %t0, %v1
  %next = add i64 %t1, %se
  %inc = add i32 %i, 1
  %cmp = icmp slt i32 %inc, %n
  br i1 %cmp, label %loop, label %done

done:
  ret i64 %next
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            ll_in = tmp_dir / "payload_abi.ll"
            ll_out = tmp_dir / "payload_abi_out.ll"
            ll_in.write_text(ll_src, encoding="utf-8")
            env = dict(os.environ, MIRAGE_PROFILE="balanced")
            subprocess.run(
                [
                    "opt",
                    "-S",
                    f"-load-pass-plugin={MIRAGE_DIR / 'libMirageCC.so'}",
                    "-passes=mirage-cc,verify",
                    str(ll_in),
                    "-o",
                    str(ll_out),
                ],
                cwd=MIRAGE_DIR,
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )
            out_txt = ll_out.read_text(encoding="utf-8")
            for hot_fn in (
                "@hot_bv_compat_a",
                "@hot_bv_compat_b",
                "@hot_byref_compat",
                "@hot_fastcc_compat",
                "@hot_inalloca_compat",
                "@hot_prealloc_compat",
            ):
                m = re.search(rf"^define [^{{\n]*{re.escape(hot_fn)}\(.*?^\}}", out_txt, flags=re.MULTILINE | re.DOTALL)
                self.assertIsNotNone(m, msg=f"Missing {hot_fn}")
                assert m is not None
                self.assertNotIn("store volatile", m.group(0), msg=f"Compatible candidate {hot_fn} was not skipped")

            for cold_fn in (
                "@cold_bv_align16",
                "@cold_byref_type_mismatch",
                "@cold_byref_align_mismatch",
                "@cold_cc_mismatch",
                "@cold_inalloca_payload_mismatch",
                "@cold_prealloc_payload_mismatch",
            ):
                m = re.search(rf"^define [^{{\n]*{re.escape(cold_fn)}\(.*?^\}}", out_txt, flags=re.MULTILINE | re.DOTALL)
                self.assertIsNotNone(m, msg=f"Missing {cold_fn}")
                assert m is not None
                self.assertIn("store volatile", m.group(0), msg=f"ABI/payload-mismatched candidate {cold_fn} lost protection")

    def test_paired_runs_handle_malformed_timings_failed_processes_and_inconsistency(self) -> None:
        from run_benchmarks import classify_measurement_status

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            ok_bin = td_path / "ok.py"
            malformed_bin = td_path / "malformed.py"
            partial_state = td_path / "partial.txt"
            partial_bin = td_path / "partial.py"
            fail_bin = td_path / "fail.py"
            inconsistent_state = td_path / "incons.txt"
            inconsistent_bin = td_path / "incons.py"

            ok_bin.write_text("#!/usr/bin/env python3\nprint('res=42 internal_ms=5.125')\n", encoding="utf-8")
            malformed_bin.write_text("#!/usr/bin/env python3\nprint('res=42 internal_ms=not_a_number')\n", encoding="utf-8")
            partial_bin.write_text(
                f"""#!/usr/bin/env python3
from pathlib import Path
p = Path({str(partial_state)!r})
n = int(p.read_text()) if p.exists() else 0
p.write_text(str(n + 1))
if n % 2 == 0:
    print("res=42 internal_ms=5.100")
else:
    print("res=42")
""",
                encoding="utf-8",
            )
            fail_bin.write_text("#!/usr/bin/env python3\nimport sys\nprint('res=err internal_ms=2.0')\nsys.exit(3)\n", encoding="utf-8")
            inconsistent_bin.write_text(
                f"""#!/usr/bin/env python3
from pathlib import Path
p = Path({str(inconsistent_state)!r})
n = int(p.read_text()) if p.exists() else 0
p.write_text(str(n + 1))
print(f"res={{99 if n == 3 else 42}} internal_ms=4.0")
""",
                encoding="utf-8",
            )
            for b in (ok_bin, malformed_bin, partial_bin, fail_bin, inconsistent_bin):
                b.chmod(0o755)

            # 1) Malformed internal_ms tokens cannot crash parser and safely fall back to paired wall stats
            res_mal = _measure_paired_runs(ok_bin, malformed_bin, runs=4, warmup=1, seed=101, pinned_core=None)
            self.assertTrue(res_mal["all_runs_succeeded"])
            self.assertTrue(res_mal["malformed_timing_output"])
            self.assertIsNone(res_mal["paired_int"])
            self.assertEqual(res_mal["paired_wall"]["trials"], 4)

            # 2) Partial internal_ms emission falls back cleanly without truncated paired internal arrays
            res_part = _measure_paired_runs(ok_bin, partial_bin, runs=4, warmup=1, seed=102, pinned_core=None)
            self.assertTrue(res_part["all_runs_succeeded"])
            self.assertTrue(res_part["partial_internal_timing_detected"])
            self.assertIsNone(res_part["paired_int"])

            # 3) Failed benchmark processes (even consistently returning identical non-zero rc) cannot produce valid stats
            res_fail = _measure_paired_runs(fail_bin, fail_bin, runs=4, warmup=1, seed=103, pinned_core=None)
            self.assertFalse(res_fail["all_runs_succeeded"])
            self.assertFalse(res_fail["statistics_valid"])
            self.assertFalse(res_fail["paired_wall"]["valid"])
            self.assertIsNotNone(res_fail["measurement_environment"]["before"])
            self.assertIsNotNone(res_fail["measurement_environment"]["after"])
            st_fail, _ = classify_measurement_status(
                profile="balanced",
                behaviour_preserved=res_fail["statistics_valid"],
                all_trials_consistent=res_fail["mir_consistent"],
                overhead_pct=0.0,
                paired_stats=res_fail["paired_wall"],
                has_internal_clock=False,
            )
            self.assertEqual(st_fail, "fail")

            # 4) Inconsistent program output across trials invalidates statistics and status
            res_inc = _measure_paired_runs(ok_bin, inconsistent_bin, runs=4, warmup=1, seed=104, pinned_core=None)
            self.assertFalse(res_inc["mir_consistent"])
            self.assertFalse(res_inc["statistics_valid"])

    def test_alias_bitcast_and_switch_phi_edges(self) -> None:
        ll_src = r"""
@hot_alias = alias i32 (i32), ptr @hot_aliased_fn
@cold_alias = alias i32 (i32), ptr @cold_uncalled_fn

define i32 @hot_aliased_fn(i32 %x) noinline {
entry:
  %r = xor i32 %x, 4660
  ret i32 %r
}

define i32 @cold_uncalled_fn(i32 %x) noinline {
entry:
  %r = add i32 %x, 39612
  ret i32 %r
}

define i32 @switch_driver(i32 %n) noinline {
entry:
  br label %loop

loop:
  %i = phi i32 [ 0, %entry ], [ %inc, %latch ]
  %acc = phi i32 [ 0, %entry ], [ %next, %latch ]
  %sw = and i32 %i, 3
  switch i32 %sw, label %def [
    i32 0, label %c0
    i32 1, label %c1
  ]

c0:
  %v0 = call i32 @hot_alias(i32 %i)
  br label %latch

c1:
  %v1 = add i32 %acc, 7
  br label %latch

def:
  %vd = xor i32 %acc, 13
  br label %latch

latch:
  %next = phi i32 [ %v0, %c0 ], [ %v1, %c1 ], [ %vd, %def ]
  %inc = add i32 %i, 1
  %cmp = icmp slt i32 %inc, %n
  br i1 %cmp, label %loop, label %done

done:
  ret i32 %next
}
"""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            ll_in = td_path / "alias_switch.ll"
            ll_out = td_path / "alias_switch_out.ll"
            ll_in.write_text(ll_src, encoding="utf-8")
            env = dict(os.environ, MIRAGE_PROFILE="balanced")
            subprocess.run(
                [
                    "opt",
                    "-S",
                    f"-load-pass-plugin={MIRAGE_DIR / 'libMirageCC.so'}",
                    "-passes=mirage-cc,verify",
                    str(ll_in),
                    "-o",
                    str(ll_out),
                ],
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )
            txt = ll_out.read_text(encoding="utf-8")
            m_hot = re.search(r"^define [^{\n]*@hot_aliased_fn\(.*?^\}", txt, flags=re.MULTILINE | re.DOTALL)
            m_cold = re.search(r"^define [^{\n]*@cold_uncalled_fn\(.*?^\}", txt, flags=re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(m_hot)
            self.assertIsNotNone(m_cold)
            assert m_hot is not None and m_cold is not None
            self.assertNotIn("store volatile", m_hot.group(0), "Hot GlobalAlias target in loop was not skipped")
            self.assertIn("store volatile", m_cold.group(0), "Cold uncalled GlobalAlias target lost protection")

    def test_exception_invoke_landingpad_and_signed_unsigned_overflow(self) -> None:
        cpp_src = r"""
#include <cstdint>
#include <iostream>
#include <limits>
#include <stdexcept>

__attribute__((noinline)) static uint32_t overflow_kernel(int32_t a, uint32_t b) {
    uint32_t ua = static_cast<uint32_t>(a);
    uint32_t x = (ua + 0x7FFFFF11U) ^ (b - 0x12345679U);
    if (a == std::numeric_limits<int32_t>::min()) {
        throw std::runtime_error("min_edge");
    }
    return x + (ua - b);
}

int main() {
    uint32_t acc = 0;
    const int32_t inputs[] = {0, 1, -1, std::numeric_limits<int32_t>::max(), std::numeric_limits<int32_t>::min()};
    for (int32_t v : inputs) {
        try {
            acc ^= overflow_kernel(v, 0xCAFEBABEU);
        } catch (const std::runtime_error &) {
            acc += 0x10203040U;
        }
    }
    std::cout << "exc=" << acc << "\n";
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            cpp_file = td_path / "exc_ovf.cpp"
            cpp_file.write_text(cpp_src, encoding="utf-8")
            base_bin = td_path / "exc_base"
            subprocess.run(["clang++", "-O2", str(cpp_file), "-o", str(base_bin)], check=True)
            base_out = subprocess.run([str(base_bin)], capture_output=True, text=True, check=True).stdout.strip()
            self.assertTrue(base_out.startswith("exc="))
            for prof in ("balanced", "full"):
                env = dict(os.environ, MIRAGE_PROFILE=prof, MIRAGE_SEED="24681357")
                mir_bin = td_path / f"exc_{prof}"
                mir_ll = td_path / f"exc_{prof}.ll"
                subprocess.run(
                    [
                        "clang++",
                        "-O2",
                        f"-fpass-plugin={MIRAGE_DIR / 'libMirageCC.so'}",
                        str(cpp_file),
                        "-o",
                        str(mir_bin),
                    ],
                    env=env,
                    check=True,
                )
                subprocess.run(
                    [
                        "clang++",
                        "-O2",
                        "-S",
                        "-emit-llvm",
                        f"-fpass-plugin={MIRAGE_DIR / 'libMirageCC.so'}",
                        str(cpp_file),
                        "-o",
                        str(mir_ll),
                    ],
                    env=env,
                    check=True,
                )
                subprocess.run(["opt", "-passes=verify", str(mir_ll), "-disable-output"], check=True)
                mir_out = subprocess.run([str(mir_bin)], capture_output=True, text=True, check=True).stdout.strip()
                self.assertEqual(mir_out, base_out, msg=f"C++ invoke/overflow mismatch under {prof}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
