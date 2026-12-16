"""Randomized property/fuzz equivalence tests for MirageCC across -O0/-O1/-O2/-O3."""

from __future__ import annotations

import random
import subprocess
import tempfile
import unittest
from pathlib import Path

MIRAGE_DIR = Path(__file__).resolve().parents[1]
PLUGIN_PATH = MIRAGE_DIR / "libMirageCC.so"


def _generate_random_c_program(seed: int) -> str:
    rng = random.Random(seed)
    ops = ["+", "-", "^", "&", "|"]
    lines = [
        "#include <stdint.h>",
        "#include <stdio.h>",
        "",
        "__attribute__((noinline))",
        "static uint32_t fuzz_kernel(uint32_t a, uint32_t b, uint32_t c) {",
        "    uint32_t x = a ^ 0x12345678u;",
        "    uint32_t y = b + 0x9e3779b9u;",
    ]
    for step in range(12):
        op = rng.choice(ops)
        lhs = rng.choice(["x", "y", "a", "b", "c"])
        rhs = rng.choice(["x", "y", "a", "b", "c", f"0x{rng.randint(1, 0xffff):x}u"])
        target = "x" if step % 2 == 0 else "y"
        lines.append(f"    {target} = ({lhs} {op} {rhs});")
        if step % 4 == 3:
            lines.append("    if ((x & 3u) == 1u) { x = x + (y ^ 0x55u); } else { y = y - (x & 0xffu); }")
    lines += [
        "    return (x ^ y) + (x - y);",
        "}",
        "",
        "int main(void) {",
        "    uint32_t acc = 0;",
        "    for (uint32_t i = 0; i < 200u; i++) {",
        f"        acc ^= fuzz_kernel(i * {rng.randint(3, 97)}u, i + {rng.randint(1, 500)}u, {rng.randint(0, 0xffff)}u);",
        "    }",
        '    printf("fuzz=%08x\\n", acc);',
        "    return 0;",
        "}",
    ]
    return "\n".join(lines) + "\n"


class TestMirageFuzzEquivalence(unittest.TestCase):
    def test_randomized_programs_across_optimization_levels(self) -> None:
        if not PLUGIN_PATH.exists():
            subprocess.run(["make"], cwd=MIRAGE_DIR, check=True)

        seeds = list(range(101, 126))  # 25 randomized programs x 4 optimization levels = 100 pairs
        opt_levels = ["-O0", "-O1", "-O2", "-O3"]

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            for seed in seeds:
                src = tmp_dir / f"fuzz_{seed}.c"
                src.write_text(_generate_random_c_program(seed), encoding="utf-8")

                expected_output = None
                for opt in opt_levels:
                    base_bin = tmp_dir / f"base_{seed}_{opt[1:]}"
                    mir_bin = tmp_dir / f"mir_{seed}_{opt[1:]}"

                    subprocess.run(["clang", opt, str(src), "-o", str(base_bin)], check=True)
                    subprocess.run(
                        ["clang", opt, f"-fpass-plugin={PLUGIN_PATH}", str(src), "-o", str(mir_bin)],
                        check=True,
                    )

                    base_run = subprocess.run([str(base_bin)], capture_output=True, text=True, check=True)
                    mir_run = subprocess.run([str(mir_bin)], capture_output=True, text=True, check=True)

                    if expected_output is None:
                        expected_output = base_run.stdout.strip()
                    self.assertEqual(base_run.stdout.strip(), expected_output)
                    self.assertEqual(
                        mir_run.stdout.strip(),
                        expected_output,
                        msg=f"Semantics mismatch for seed={seed} opt={opt}",
                    )


if __name__ == "__main__":
    unittest.main(verbosity=2)
