"""Dedicated LLVM IR correctness tests for nsw/nuw, poison flags, PHIs, loops & build seeds."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

MIRAGE_DIR = Path(__file__).resolve().parents[1]
PLUGIN_PATH = MIRAGE_DIR / "libMirageCC.so"


class TestLLVMIRSemantics(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not PLUGIN_PATH.exists():
            subprocess.run(["make"], cwd=MIRAGE_DIR, check=True)

    def test_nsw_nuw_flags_never_create_intermediate_poison_and_pass_verify(self) -> None:
        ir = """
define i32 @wrap_nsw_nuw(i32 %a, i32 %b) {
entry:
  %s1 = add nsw i32 %a, %b
  %s2 = add nuw i32 %s1, 305419896
  %d1 = sub nsw i32 %s2, %a
  %d2 = sub nuw i32 %d1, %b
  %x1 = xor i32 %d2, 2779096485
  ret i32 %x1
}

define i32 @multi_edge_phi_switch(i32 %sel, i32 %x) {
entry:
  switch i32 %sel, label %def [
    i32 0, label %arm0
    i32 1, label %arm1
  ]
arm0:
  %a0 = add nsw i32 %x, 123456
  br label %join
arm1:
  %a1 = sub nuw i32 %x, 654321
  br label %join
def:
  br label %join
join:
  %phi = phi i32 [ 3735928559, %def ], [ %a0, %arm0 ], [ %a1, %arm1 ]
  ret i32 %phi
}
"""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            in_ll = td_path / "input.ll"
            out_ll = td_path / "mirage.ll"
            opt_ll = td_path / "mirage_o3.ll"
            in_ll.write_text(ir, encoding="utf-8")

            for prof in ("full", "balanced"):
                env = {**os.environ, "MIRAGE_PROFILE": prof, "MIRAGE_SEED": "0x1122334455667788"}
                subprocess.run(
                    [
                        "opt",
                        f"-load-pass-plugin={PLUGIN_PATH}",
                        "-passes=mirage-cc,verify",
                        "-S",
                        str(in_ll),
                        "-o",
                        str(out_ll),
                    ],
                    env=env,
                    check=True,
                )
                txt = out_ll.read_text(encoding="utf-8")
                # Assert no MBA rewrite instruction inherited nsw/nuw poison flags
                for ln in txt.splitlines():
                    if "%mirage.shl" in ln or "%mirage.mba_add" in ln or "%mirage.mba_sub" in ln:
                        self.assertNotIn(" nsw ", ln, msg=f"Unexpected nsw flag in: {ln}")
                        self.assertNotIn(" nuw ", ln, msg=f"Unexpected nuw flag in: {ln}")

                # Ensure LLVM default<O3> + verify accepts transformed IR cleanly
                subprocess.run(["opt", "-passes=default<O3>,verify", "-S", str(out_ll), "-o", str(opt_ll)], check=True)

            # Differential runtime check via C driver linked against baseline vs Mirage IR object
            driver_c = td_path / "driver.c"
            driver_c.write_text(
                """
#include <stdint.h>
#include <stdio.h>
extern int32_t wrap_nsw_nuw(int32_t a, int32_t b);
extern int32_t multi_edge_phi_switch(int32_t sel, int32_t x);
int main(void) {
    int32_t xs[] = {0, -1, 1, 0x7fffffff, (int32_t)0x80000000u, (int32_t)0xdeadbeefu};
    for (int i = 0; i < 6; i++) {
        for (int j = 0; j < 6; j++) {
            int32_t r1 = wrap_nsw_nuw(xs[i], xs[j]);
            int32_t p0 = multi_edge_phi_switch(i % 3, xs[j]);
            printf("%08x:%08x\\n", (uint32_t)r1, (uint32_t)p0);
        }
    }
    return 0;
}
""",
                encoding="utf-8",
            )
            base_exe = td_path / "base_exe"
            mir_exe = td_path / "mir_exe"
            subprocess.run(["clang", "-O2", str(in_ll), str(driver_c), "-o", str(base_exe)], check=True)
            subprocess.run(["clang", "-O2", str(out_ll), str(driver_c), "-o", str(mir_exe)], check=True)
            base_out = subprocess.run([str(base_exe)], capture_output=True, text=True, check=True).stdout
            mir_out = subprocess.run([str(mir_exe)], capture_output=True, text=True, check=True).stdout
            self.assertEqual(base_out, mir_out)

    def test_mixed_widths_nested_loops_and_seeded_blinding_variance(self) -> None:
        c_src = """
#include <stdint.h>
#include <stdio.h>
int main(int argc, char **argv) {
    (void)argv;
    uint8_t u8 = (uint8_t)(0xFEu + (uint32_t)argc);
    uint16_t u16 = (uint16_t)(0x8001u ^ (uint32_t)argc);
    int32_t i32 = (int32_t)(0x7FFFFFF0u + (uint32_t)argc);
    uint64_t u64 = 0xCAFEBABE12345678ULL ^ (uint64_t)argc;
    for (int outer = 0; outer < 12; outer++) {
        for (int inner = 0; inner < 7; inner++) {
            u8 = (uint8_t)((u8 + (uint8_t)inner) ^ (uint8_t)(u8 - 3u));
            u16 = (uint16_t)((u16 - (uint16_t)(outer * 7)) + 0x1357u);
            i32 = (int32_t)(((uint32_t)i32 ^ 0x9E3779B9u) + (uint32_t)(outer ^ inner));
            u64 = (u64 + 0x9E3779B97F4A7C15ULL) ^ (u64 >> 13);
        }
    }
    printf("%02x-%04x-%08x-%016llx\\n", u8, u16, (uint32_t)i32, (unsigned long long)u64);
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            src = td_path / "widths.c"
            ll_in = td_path / "widths.ll"
            ll_a = td_path / "widths_a.ll"
            ll_b = td_path / "widths_b.ll"
            bin_base = td_path / "bin_base"
            bin_mir = td_path / "bin_mir"
            src.write_text(c_src, encoding="utf-8")

            subprocess.run(["clang", "-O2", "-S", "-emit-llvm", str(src), "-o", str(ll_in)], check=True)
            subprocess.run(["clang", "-O2", str(src), "-o", str(bin_base)], check=True)

            # Random/unpinned builds must vary blinded shares while preserving exact runtime result
            env_a = {k: v for k, v in os.environ.items() if k != "MIRAGE_SEED"}
            subprocess.run(
                ["opt", f"-load-pass-plugin={PLUGIN_PATH}", "-passes=mirage-cc,verify", "-S", str(ll_in), "-o", str(ll_a)],
                env=env_a,
                check=True,
            )
            subprocess.run(
                ["opt", f"-load-pass-plugin={PLUGIN_PATH}", "-passes=mirage-cc,verify", "-S", str(ll_in), "-o", str(ll_b)],
                env=env_a,
                check=True,
            )
            txt_a = ll_a.read_text(encoding="utf-8")
            txt_b = ll_b.read_text(encoding="utf-8")
            shares_a = re.findall(r"%mirage\.blind_s1 = xor i\d+ %[^,]+, (-?\d+)", txt_a) + re.findall(
                r"%mirage\.blind_s1 = xor i\d+ (-?\d+),", txt_a
            )
            shares_b = re.findall(r"%mirage\.blind_s1 = xor i\d+ %[^,]+, (-?\d+)", txt_b) + re.findall(
                r"%mirage\.blind_s1 = xor i\d+ (-?\d+),", txt_b
            )
            self.assertTrue(shares_a and shares_b)
            self.assertNotEqual(shares_a, shares_b)

            for prof in ("full", "balanced"):
                env_p = {**os.environ, "MIRAGE_PROFILE": prof}
                subprocess.run(
                    ["clang", "-O2", f"-fpass-plugin={PLUGIN_PATH}", str(src), "-o", str(bin_mir)],
                    env=env_p,
                    check=True,
                )
                out_base = subprocess.run([str(bin_base)], capture_output=True, text=True, check=True).stdout
                out_mir = subprocess.run([str(bin_mir)], capture_output=True, text=True, check=True).stdout
                self.assertEqual(out_base, out_mir)


if __name__ == "__main__":
    unittest.main(verbosity=2)
