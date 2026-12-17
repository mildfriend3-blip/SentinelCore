"""Randomized property/fuzz equivalence tests for MirageCC across -O0/-O1/-O2/-O3 + sanitizers & minimizer."""

from __future__ import annotations

import random
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Callable

MIRAGE_DIR = Path(__file__).resolve().parents[1]
PLUGIN_PATH = MIRAGE_DIR / "libMirageCC.so"


def _supports_ubsan() -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "san_probe.c"
        bin_p = Path(tmp) / "san_probe"
        src.write_text("int main(void) { return 0; }\n", encoding="utf-8")
        proc = subprocess.run(
            ["clang", "-O1", "-fsanitize=undefined", "-fno-sanitize-recover=all", str(src), "-o", str(bin_p)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            return False
        return subprocess.run([str(bin_p)], capture_output=True).returncode == 0


def minimize_failing_case(lines: list[str], is_failing: Callable[[str], bool]) -> list[str]:
    """Ddmin-style line minimizer shrinking a failing fuzz case while preserving failure."""
    cur = list(lines)
    chunk = max(1, len(cur) // 2)
    while chunk >= 1 and len(cur) > 1:
        reduced = False
        idx = 0
        while idx < len(cur) and len(cur) > 1:
            candidate = cur[:idx] + cur[idx + chunk:]
            if candidate and is_failing("\n".join(candidate) + "\n"):
                cur = candidate
                reduced = True
            else:
                idx += chunk
        if not reduced:
            if chunk == 1:
                break
            chunk = max(1, chunk // 2)
    return cur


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
        if step % 6 == 3:
            lines.append("    switch ((x >> 1) & 3u) {")
            lines.append("        case 0u: x += (y ^ 0x55u); break;")
            lines.append("        case 1u: y -= (x & 0xffu); break;")
            lines.append("        case 2u: x ^= (c + 0x19u); break;")
            lines.append("        default: y ^= (x >> 3); break;")
            lines.append("    }")
        elif step % 4 == 3:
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

        use_ubsan = _supports_ubsan()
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
                    extra_flags = (
                        ["-fsanitize=undefined", "-fno-sanitize-recover=all"]
                        if (use_ubsan and opt == "-O1" and seed % 5 == 0)
                        else []
                    )

                    subprocess.run(["clang", opt, *extra_flags, str(src), "-o", str(base_bin)], check=True)
                    subprocess.run(
                        ["clang", opt, *extra_flags, f"-fpass-plugin={PLUGIN_PATH}", str(src), "-o", str(mir_bin)],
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

    def test_minimizer_shrinks_synthetic_failure(self) -> None:
        sample_lines = [
            "a = 1",
            "b = 2",
            "TRIGGER_BUG = 1",
            "c = 3",
            "d = 4",
            "e = 5",
        ]
        shrunk = minimize_failing_case(sample_lines, lambda txt: "TRIGGER_BUG" in txt)
        self.assertEqual(shrunk, ["TRIGGER_BUG = 1"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
