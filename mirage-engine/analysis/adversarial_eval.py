"""Adversarial static-analysis evaluation harness for MirageCC."""

from __future__ import annotations

import json
import math
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

MIRAGE_DIR = Path(__file__).resolve().parents[1]
PLUGIN_PATH = MIRAGE_DIR / "libMirageCC.so"
SAMPLES_DIR = MIRAGE_DIR / "benchmarks" / "samples"

if str(MIRAGE_DIR / "benchmarks") not in sys.path:
    sys.path.insert(0, str(MIRAGE_DIR / "benchmarks"))
from run_benchmarks import benchmark_sample

MAGIC_CONSTANTS = {
    "crc_checksum.c": ["9e3779b9"],
    "license_verify.c": ["a5a55a5a", "13572468"],
    "xorshift_cipher.c": ["45d9f3b", "243f6a88", "a5a55a5a"],
    "quicksort_bench.c": ["cafebabe"],
    "sub_overflow_edge.c": ["55555555", "2aaaaaaa"],
}

INSN_RE = re.compile(r"^\s*[0-9a-f]+:\s+(?:[0-9a-f]+\s+)+\s*([a-zA-Z0-9_.]+)(?:\s+(.*))?$")


def _shannon_entropy(items: list[str]) -> float:
    if not items:
        return 0.0
    counts = Counter(items)
    n = len(items)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 3)


def _inspect_static_features(binary: Path, expected_constants: list[str]) -> dict[str, Any]:
    objdump = shutil.which("llvm-objdump") or shutil.which("objdump")
    disasm_text = ""
    mnemonics: list[str] = []
    if objdump:
        proc = subprocess.run([objdump, "-d", str(binary)], capture_output=True, text=True, check=False)
        disasm_text = proc.stdout.lower()
        for ln in disasm_text.splitlines():
            m = INSN_RE.match(ln)
            if m:
                mnemonics.append(m.group(1))

    # Also check raw binary hex bytes (little-endian 32-bit) for literal constant visibility
    raw_bytes = binary.read_bytes()
    recovered_constants = []
    for hex_c in expected_constants:
        val = int(hex_c, 16)
        le_bytes = val.to_bytes(4, byteorder="little")
        if hex_c.lower() in disasm_text or le_bytes in raw_bytes:
            recovered_constants.append(hex_c)

    # Heuristic pattern matcher: detects clean single-instruction add/eor/sub idioms
    # vs MBA-expanded multi-instruction bit-sliced patterns.
    add_count = mnemonics.count("add") + mnemonics.count("adds")
    bool_count = sum(mnemonics.count(m) for m in ("eor", "xor", "and", "ands", "orr", "orn"))
    mba_ratio = round(bool_count / max(add_count, 1), 3)

    return {
        "mnemonic_entropy": _shannon_entropy(mnemonics),
        "total_instructions": len(mnemonics),
        "mba_boolean_to_add_ratio": mba_ratio,
        "magic_constants_total": len(expected_constants),
        "magic_constants_recovered": len(recovered_constants),
        "constant_recovery_rate": round(len(recovered_constants) / max(len(expected_constants), 1), 3),
    }


def evaluate_adversarial_resilience(precomputed_samples: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    if not PLUGIN_PATH.exists():
        subprocess.run(["make"], cwd=MIRAGE_DIR, check=True)

    by_sample = {s["sample"]: s for s in (precomputed_samples or [])}
    sample_reports = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        for src in sorted(SAMPLES_DIR.glob("*.c")):
            bench = by_sample.get(src.name) or benchmark_sample(src, opt_level="-O2", runs=15, warmup=2)
            base_bin = tmp_dir / f"{src.stem}_base"
            mir_bin = tmp_dir / f"{src.stem}_mir"
            subprocess.run(["clang", "-O2", str(src), "-o", str(base_bin)], check=True)
            subprocess.run(
                ["clang", "-O2", f"-fpass-plugin={PLUGIN_PATH}", str(src), "-o", str(mir_bin)],
                check=True,
            )

            constants = MAGIC_CONSTANTS.get(src.name, [])
            base_feat = _inspect_static_features(base_bin, constants)
            mir_feat = _inspect_static_features(mir_bin, constants)

            sample_reports.append(
                {
                    "sample": src.name,
                    "timing_source": bench.get("timing_source"),
                    "behaviour_preserved": bench["behaviour_preserved"],
                    "binary_size_overhead_pct": bench["binary_size_overhead_pct"],
                    "execution_time_overhead_pct": bench["execution_time_overhead_pct"],
                    "wall_execution_time_overhead_pct": bench.get("wall_execution_time_overhead_pct"),
                    "internal_execution_time_overhead_pct": bench.get("internal_execution_time_overhead_pct"),
                    "baseline_analysis": base_feat,
                    "mirage_analysis": mir_feat,
                    "boolean_to_add_ratio_delta": round(
                        mir_feat["mba_boolean_to_add_ratio"] - base_feat["mba_boolean_to_add_ratio"], 3
                    ),
                    "instruction_expansion_pct": round(
                        ((mir_feat["total_instructions"] - base_feat["total_instructions"])
                         / max(base_feat["total_instructions"], 1)) * 100.0,
                        2,
                    ),
                }
            )

    return {
        "evaluation": "MirageCC v0.9 Adversarial Static-Analysis Baseline vs Transformed",
        "all_behaviours_preserved": all(r["behaviour_preserved"] for r in sample_reports),
        "methodology_note": (
            "Measures static mnemonic entropy, boolean-to-add MBA expansion, instruction growth, "
            "and literal constant visibility alongside reconciled N=15 median benchmark timings. "
            "Literal constants remain recoverable because constant blinding is not yet implemented in MirageCC v0.9."
        ),
        "samples": sample_reports,
    }


if __name__ == "__main__":
    print(json.dumps(evaluate_adversarial_resilience(), indent=2))
