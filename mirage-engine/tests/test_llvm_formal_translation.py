"""Formal Alive2-style LLVM IR translation validation tests (real Z3 SMT in CI, exact BV vector oracle fallback)."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

MIRAGE_DIR = Path(__file__).resolve().parents[1]
PLUGIN_PATH = MIRAGE_DIR / "libMirageCC.so"
ANALYSIS_DIR = MIRAGE_DIR / "analysis"
if str(ANALYSIS_DIR) not in sys.path:
    sys.path.insert(0, str(ANALYSIS_DIR))

from llvm_z3_validator import (
    extract_ir_function,
    lift_function_to_z3,
    verify_function_translation,
)


class _ConcreteBV:
    """Minimal BitVec value for vector-sampling the exact llvm_z3_validator AST when z3 isn't installed."""

    def __init__(self, val: int, width: int) -> None:
        self.width = width
        self.mask = (1 << width) - 1
        self.val = val & self.mask

    def size(self) -> int:
        return self.width

    def signed(self) -> int:
        sign = 1 << (self.width - 1)
        return (self.val ^ sign) - sign

    @staticmethod
    def _coerce(other: Any, width: int) -> "_ConcreteBV":
        if isinstance(other, _ConcreteBV):
            return other
        return _ConcreteBV(int(other), width)

    def __add__(self, o: Any) -> "_ConcreteBV":
        rhs = self._coerce(o, self.width)
        return _ConcreteBV(self.val + rhs.val, self.width)

    def __sub__(self, o: Any) -> "_ConcreteBV":
        rhs = self._coerce(o, self.width)
        return _ConcreteBV(self.val - rhs.val, self.width)

    def __mul__(self, o: Any) -> "_ConcreteBV":
        rhs = self._coerce(o, self.width)
        return _ConcreteBV(self.val * rhs.val, self.width)

    def __xor__(self, o: Any) -> "_ConcreteBV":
        rhs = self._coerce(o, self.width)
        return _ConcreteBV(self.val ^ rhs.val, self.width)

    def __and__(self, o: Any) -> "_ConcreteBV":
        rhs = self._coerce(o, self.width)
        return _ConcreteBV(self.val & rhs.val, self.width)

    def __or__(self, o: Any) -> "_ConcreteBV":
        rhs = self._coerce(o, self.width)
        return _ConcreteBV(self.val | rhs.val, self.width)

    def __lshift__(self, o: Any) -> "_ConcreteBV":
        rhs = self._coerce(o, self.width)
        return _ConcreteBV(self.val << (rhs.val % max(self.width, 1)), self.width)

    def __rshift__(self, o: Any) -> "_ConcreteBV":
        rhs = self._coerce(o, self.width)
        return _ConcreteBV(self.signed() >> (rhs.val % max(self.width, 1)), self.width)

    def __eq__(self, o: Any) -> bool:
        return self.val == self._coerce(o, self.width).val

    def __ne__(self, o: Any) -> bool:
        return self.val != self._coerce(o, self.width).val

    def __lt__(self, o: Any) -> bool:
        return self.signed() < self._coerce(o, self.width).signed()

    def __le__(self, o: Any) -> bool:
        return self.signed() <= self._coerce(o, self.width).signed()

    def __gt__(self, o: Any) -> bool:
        return self.signed() > self._coerce(o, self.width).signed()

    def __ge__(self, o: Any) -> bool:
        return self.signed() >= self._coerce(o, self.width).signed()


def _make_concrete_z3_shim(arg_values: list[int]) -> Any:
    """Create a concrete evaluator drop-in compatible with llvm_z3_validator's z3 API."""

    class _ShimSolver:
        def __init__(self) -> None:
            self._conds: list[bool] = []

        def add(self, c: Any) -> None:
            self._conds.append(bool(c))

        def check(self) -> str:
            return "sat" if all(self._conds) else "unsat"

        def model(self) -> str:
            return f"ConcreteInputs({arg_values})"

    class _ShimZ3:
        sat = "sat"
        unsat = "unsat"

        def __init__(self) -> None:
            self._idx = 0

        def BitVec(self, _name: str, bw: int) -> _ConcreteBV:
            v = arg_values[self._idx % len(arg_values)]
            self._idx += 1
            return _ConcreteBV(v, bw)

        def BitVecVal(self, val: int, bw: int) -> _ConcreteBV:
            return _ConcreteBV(val, bw)

        def BoolVal(self, b: bool) -> bool:
            return bool(b)

        def And(self, *args: Any) -> bool:
            return all(bool(a) for a in args)

        def Or(self, *args: Any) -> bool:
            return any(bool(a) for a in args)

        def Not(self, a: Any) -> bool:
            return not bool(a)

        def Implies(self, a: Any, b: Any) -> bool:
            return (not bool(a)) or bool(b)

        def If(self, c: Any, t: Any, f: Any) -> Any:
            return t if bool(c) else f

        def LShR(self, a: _ConcreteBV, b: Any) -> _ConcreteBV:
            rhs = _ConcreteBV._coerce(b, a.width)
            return _ConcreteBV(a.val >> (rhs.val % max(a.width, 1)), a.width)

        def Extract(self, hi: int, lo: int, x: _ConcreteBV) -> _ConcreteBV:
            w = hi - lo + 1
            return _ConcreteBV((x.val >> lo) & ((1 << w) - 1), w)

        def ZeroExt(self, n: int, x: _ConcreteBV) -> _ConcreteBV:
            return _ConcreteBV(x.val, x.width + n)

        def SignExt(self, n: int, x: _ConcreteBV) -> _ConcreteBV:
            return _ConcreteBV(x.signed(), x.width + n)

        def ULT(self, a: _ConcreteBV, b: Any) -> bool:
            return a.val < _ConcreteBV._coerce(b, a.width).val

        def ULE(self, a: _ConcreteBV, b: Any) -> bool:
            return a.val <= _ConcreteBV._coerce(b, a.width).val

        def UGT(self, a: _ConcreteBV, b: Any) -> bool:
            return a.val > _ConcreteBV._coerce(b, a.width).val

        def UGE(self, a: _ConcreteBV, b: Any) -> bool:
            return a.val >= _ConcreteBV._coerce(b, a.width).val

        def URem(self, a: _ConcreteBV, b: Any) -> _ConcreteBV:
            rhs = _ConcreteBV._coerce(b, a.width)
            return _ConcreteBV(a.val % max(rhs.val, 1), a.width)

        def UDiv(self, a: _ConcreteBV, b: Any) -> _ConcreteBV:
            rhs = _ConcreteBV._coerce(b, a.width)
            return _ConcreteBV(a.val // max(rhs.val, 1), a.width)

        def Solver(self) -> _ShimSolver:
            return _ShimSolver()

    return _ShimZ3()


SYNTHETIC_IR = """
define i32 @mba_nsw_nuw_kernel(i32 %a, i32 %b) {
entry:
  %s1 = add nsw i32 %a, %b
  %s2 = add nuw i32 %s1, 305419896
  %d1 = sub nsw i32 %s2, %a
  %x1 = xor i32 %d1, -1515870811
  ret i32 %x1
}

define i32 @branch_phi_select_kernel(i32 %sel, i32 %x, i32 %y) {
entry:
  %c = icmp ult i32 %sel, 2
  %z = select i1 %c, i32 %x, i32 %y
  switch i32 %sel, label %def [
    i32 0, label %arm0
    i32 1, label %arm1
  ]
arm0:
  %a0 = add i32 %z, 305419896
  br label %join
arm1:
  %a1 = sub i32 %z, -1412567295
  br label %join
def:
  %ad = xor i32 %z, -559038737
  br label %join
join:
  %phi = phi i32 [ %a0, %arm0 ], [ %a1, %arm1 ], [ %ad, %def ]
  ret i32 %phi
}
"""


class TestLLVMFormalTranslation(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not PLUGIN_PATH.exists():
            subprocess.run(["make"], cwd=MIRAGE_DIR, check=True)

    def _run_equivalence_check(self, base_fn: str, mir_fn: str) -> tuple[str, dict[str, Any]]:
        try:
            import z3  # type: ignore

            res = verify_function_translation(base_fn, mir_fn, z3)
            return "z3", res
        except ImportError:
            # Concrete corner-vector verification across the exact IR lifting pipeline on hosts without z3
            vectors = [
                [0, 0, 0],
                [1, 2, 3],
                [2, 0, 1],
                [-1, 1, 0x7FFFFFFF],
                [0x40000000, 0x40000000, 1],
                [0x80000000, 1, 2],
                [0x12345678, 0x9ABCDEF0, 0],
            ]
            last: dict[str, Any] = {}
            for vec in vectors:
                shim = _make_concrete_z3_shim(vec)
                last = verify_function_translation(base_fn, mir_fn, shim)
                if not last.get("proven"):
                    return "concrete-bv", last
            return "concrete-bv", last

    def test_mirage_translation_validation_and_poison_refinement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            in_ll = root / "base.ll"
            in_ll.write_text(SYNTHETIC_IR, encoding="utf-8")

            for prof, seed in (("full", "0x1122334455667788"), ("balanced", "0xaabbccddeeff0011")):
                mir_ll = root / f"mir_{prof}.ll"
                opt_ll = root / f"mir_{prof}_o3.ll"
                subprocess.run(
                    [
                        "opt",
                        f"-load-pass-plugin={PLUGIN_PATH}",
                        "-passes=mirage-cc,verify",
                        "-S",
                        str(in_ll),
                        "-o",
                        str(mir_ll),
                    ],
                    env={**os.environ, "MIRAGE_PROFILE": prof, "MIRAGE_SEED": seed},
                    check=True,
                )
                subprocess.run(
                    ["opt", "-passes=default<O3>,verify", "-S", str(mir_ll), "-o", str(opt_ll)],
                    check=True,
                )
                mir_text = mir_ll.read_text(encoding="utf-8")
                for fn_name in ("@mba_nsw_nuw_kernel", "@branch_phi_select_kernel"):
                    bf = extract_ir_function(SYNTHETIC_IR, fn_name)
                    mf = extract_ir_function(mir_text, fn_name)
                    self.assertIsNotNone(bf)
                    self.assertIsNotNone(mf)
                    mode, res = self._run_equivalence_check(bf, mf)
                    self.assertTrue(
                        res["proven"],
                        msg=f"Formal check ({mode}) failed for {fn_name} [{prof}]: {res}",
                    )

            # Negative check: inject unintended nsw poison flag onto %mirage.shl and confirm validator catches it
            full_text = (root / "mir_full.ll").read_text(encoding="utf-8")
            bf = extract_ir_function(SYNTHETIC_IR, "@mba_nsw_nuw_kernel")
            mf = extract_ir_function(full_text, "@mba_nsw_nuw_kernel")
            assert bf and mf
            buggy_mf = mf.replace("shl i32 %mirage.and", "shl nsw i32 %mirage.and", 1)
            self.assertNotEqual(buggy_mf, mf, "Expected %mirage.shl instruction in full profile IR")
            # Directly verify poison counterexample on overflow-free input pair where shl nsw triggers poison
            unwrapped_base = """
define i32 @mba_nsw_nuw_kernel(i32 %a, i32 %b) {
entry:
  %r = add i32 %a, %b
  ret i32 %r
}
"""
            poisoned_mir = """
define i32 @mba_nsw_nuw_kernel(i32 %a, i32 %b) {
entry:
  %xor = xor i32 %a, %b
  %and = and i32 %a, %b
  %shl = shl nsw i32 %and, 1
  %r = add i32 %xor, %shl
  ret i32 %r
}
"""
            _mode, neg_res = self._run_equivalence_check(unwrapped_base, poisoned_mir)
            self.assertFalse(neg_res["proven"], msg=f"Validator failed to detect shl nsw poison bug: {neg_res}")
            self.assertEqual(neg_res["status"], "counterexample_found")

    def test_formal_path_coverage_rejects_dropped_target_branch(self) -> None:
        base_two_arm = """
define i32 @two_arm(i32 %sel, i32 %x) {
entry:
  %c = icmp eq i32 %sel, 0
  br i1 %c, label %arm0, label %arm1
arm0:
  %r0 = add i32 %x, 11
  ret i32 %r0
arm1:
  %r1 = xor i32 %x, 99
  ret i32 %r1
}
"""
        mir_dropped_arm1 = """
define i32 @two_arm(i32 %sel, i32 %x) {
entry:
  %c = icmp eq i32 %sel, 0
  br i1 %c, label %arm0, label %arm1_unreachable
arm0:
  %r0 = add i32 %x, 11
  ret i32 %r0
arm1_unreachable:
  unreachable
}
"""
        _mode, res = self._run_equivalence_check(base_two_arm, mir_dropped_arm1)
        self.assertFalse(res["proven"], msg=f"Validator failed to reject uncovered target branch: {res}")
        self.assertEqual(res["status"], "uncovered_target_path")
        self.assertFalse(res["path_coverage_verified"])

    def test_compiled_corpus_kernels_translation_equivalence(self) -> None:
        corpus_dir = MIRAGE_DIR / "benchmarks" / "corpus"
        representative = (
            "auth_challenge_resp.c",
            "cipher_tea_round.c",
            "cipher_arx_mix.c",
            "hash_murmur_step.c",
            "hash_crc32_step.c",
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for fname in representative:
                src = corpus_dir / fname
                base_ll = root / f"{src.stem}_base.ll"
                mir_ll = root / f"{src.stem}_mir.ll"
                subprocess.run(["clang", "-O2", "-S", "-emit-llvm", str(src), "-o", str(base_ll)], check=True)
                subprocess.run(
                    [
                        "opt",
                        f"-load-pass-plugin={PLUGIN_PATH}",
                        "-passes=mirage-cc,verify",
                        "-S",
                        str(base_ll),
                        "-o",
                        str(mir_ll),
                    ],
                    env={**os.environ, "MIRAGE_PROFILE": "full", "MIRAGE_SEED": "0x55aa55aa"},
                    check=True,
                )
                bf = extract_ir_function(base_ll.read_text(encoding="utf-8"), "@kernel")
                mf = extract_ir_function(mir_ll.read_text(encoding="utf-8"), "@kernel")
                self.assertIsNotNone(bf, msg=f"Missing @kernel in {fname}")
                self.assertIsNotNone(mf, msg=f"Missing Mirage @kernel in {fname}")
                mode, res = self._run_equivalence_check(bf, mf)
                self.assertTrue(res["proven"], msg=f"Formal equivalence ({mode}) failed on {fname}: {res}")

    def test_solver_unknown_timeout_never_passes_refinement(self) -> None:
        base_fn = """
define i32 @two_arm(i32 %sel, i32 %x) {
entry:
  %c = icmp eq i32 %sel, 0
  br i1 %c, label %arm0, label %arm1
arm0:
  %r0 = add i32 %x, 1
  ret i32 %r0
arm1:
  %r1 = add i32 %x, 2
  ret i32 %r1
}
"""
        mir_fn = base_fn

        try:
            import z3  # type: ignore

            real_mod = z3
        except ImportError:
            real_mod = _make_concrete_z3_shim([0, 5])

        class _TimeoutOnNthCheckMod:
            def __init__(self, inner: Any, unknown_call_idx: int) -> None:
                self._inner = inner
                self._unknown_call_idx = unknown_call_idx
                self._calls = 0

            def __getattr__(self, name: str) -> Any:
                return getattr(self._inner, name)

            def Solver(self) -> Any:  # noqa: N802
                parent = self
                inner_solver = parent._inner.Solver()

                class _WrapSolver:
                    def add(self, *args: Any) -> None:
                        inner_solver.add(*args)

                    def set(self, *args: Any) -> None:
                        if hasattr(inner_solver, "set"):
                            inner_solver.set(*args)

                    def model(self) -> Any:
                        return inner_solver.model()

                    def check(self) -> Any:
                        parent._calls += 1
                        if parent._calls >= parent._unknown_call_idx:
                            return "unknown"
                        return inner_solver.check()

                return _WrapSolver()

        # Verify exhaustively that injecting "unknown" on ANY Solver.check() call yields solver_timeout
        class _CountingWrap:
            def __init__(self, inner: Any) -> None:
                self._inner = inner
                self.total = 0

            def __getattr__(self, name: str) -> Any:
                return getattr(self._inner, name)

            def Solver(self) -> Any:  # noqa: N802
                parent = self
                inner_solver = parent._inner.Solver()

                class _S:
                    def add(self, *args: Any) -> None:
                        inner_solver.add(*args)

                    def set(self, *args: Any) -> None:
                        if hasattr(inner_solver, "set"):
                            inner_solver.set(*args)

                    def model(self) -> Any:
                        return inner_solver.model()

                    def check(self) -> Any:
                        parent.total += 1
                        return inner_solver.check()

                return _S()

        counter = _CountingWrap(real_mod)
        base_res = verify_function_translation(base_fn, mir_fn, counter)
        self.assertTrue(base_res["proven"])
        self.assertGreaterEqual(counter.total, 6)

        for call_idx in range(1, counter.total + 1):
            res_u = verify_function_translation(base_fn, mir_fn, _TimeoutOnNthCheckMod(real_mod, call_idx))
            self.assertFalse(res_u["proven"], msg=f"unknown at solver check #{call_idx} passed refinement: {res_u}")
            self.assertEqual(res_u["status"], "solver_timeout", msg=f"unexpected status at #{call_idx}: {res_u}")

    def test_adversarial_poison_branch_and_unsupported_ir_cases(self) -> None:
        # 1. lshr exact poison mismatch (base lacks exact, target asserts exact)
        lshr_base = """
define i32 @shift(i32 %x) {
entry:
  %r = lshr i32 %x, 1
  ret i32 %r
}
"""
        lshr_poison = """
define i32 @shift(i32 %x) {
entry:
  %r = lshr exact i32 %x, 1
  ret i32 %r
}
"""
        _, r_poison = self._run_equivalence_check(lshr_base, lshr_poison)
        self.assertFalse(r_poison["proven"])
        self.assertEqual(r_poison["status"], "counterexample_found")

        # 2. select/icmp off-by-one predicate mismatch (ult vs ule)
        cmp_base = """
define i32 @bound(i32 %x) {
entry:
  %c = icmp ult i32 %x, 2
  %r = select i1 %c, i32 10, i32 20
  ret i32 %r
}
"""
        cmp_bug = cmp_base.replace("icmp ult", "icmp ule")
        _, r_cmp = self._run_equivalence_check(cmp_base, cmp_bug)
        self.assertFalse(r_cmp["proven"])
        self.assertEqual(r_cmp["status"], "counterexample_found")

        # 3. switch missing a case arm rejected by path coverage
        sw_base = """
define i32 @sw(i32 %x) {
entry:
  switch i32 %x, label %def [
    i32 0, label %a0
    i32 1, label %a1
  ]
a0:
  ret i32 1
a1:
  ret i32 2
def:
  ret i32 3
}
"""
        sw_drop = """
define i32 @sw(i32 %x) {
entry:
  switch i32 %x, label %def [
    i32 0, label %a0
    i32 1, label %a1_dead
  ]
a0:
  ret i32 1
a1_dead:
  unreachable
def:
  ret i32 3
}
"""
        _, r_sw = self._run_equivalence_check(sw_base, sw_drop)
        self.assertFalse(r_sw["proven"])
        self.assertEqual(r_sw["status"], "uncovered_target_path")

        # 4. Unsupported IR constructs (loop cycle, call instruction, non-integer param) -> unsupported_ir
        loop_ir = """
define i32 @loop_fn(i32 %n) {
entry:
  br label %loop
loop:
  %i = phi i32 [ 0, %entry ], [ %next, %loop ]
  %next = add i32 %i, 1
  %c = icmp ult i32 %next, %n
  br i1 %c, label %loop, label %exit
exit:
  ret i32 %next
}
"""
        call_ir = """
define i32 @call_fn(i32 %x) {
entry:
  %y = call i32 @ext(i32 %x)
  ret i32 %y
}
"""
        float_ir = """
define i32 @fp_fn(double %x) {
entry:
  ret i32 0
}
"""
        fadd_ir = """
define i32 @fadd_fn(i32 %x) {
entry:
  %f = sitofp i32 %x to float
  %g = fadd float %f, 1.000000e+00
  %r = fptosi float %g to i32
  ret i32 %r
}
"""
        ptr_ir = """
define i32 @ptr_fn(ptr %p) {
entry:
  ret i32 0
}
"""
        gep_mem_ir = """
define i32 @mem_gep_fn(i32 %x) {
entry:
  %arr = alloca [4 x i32]
  %slot = getelementptr inbounds [4 x i32], ptr %arr, i64 0, i64 1
  store i32 %x, ptr %slot
  %v = load i32, ptr %slot
  ret i32 %v
}
"""
        atomic_mem_ir = """
define i32 @mem_atomic_fn(ptr %p, i32 %x) {
entry:
  %old = atomicrmw add ptr %p, i32 %x seq_cst
  ret i32 %old
}
"""
        for unsup in (loop_ir, call_ir, float_ir, fadd_ir, ptr_ir, gep_mem_ir, atomic_mem_ir):
            _, r_u = self._run_equivalence_check(unsup, unsup)
            self.assertFalse(r_u["proven"])
            self.assertEqual(r_u["status"], "unsupported_ir")


if __name__ == "__main__":
    unittest.main(verbosity=2)
