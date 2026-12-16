"""Benchmark harness for MirageCC: behaviour preservation, size, speed & IR complexity."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

MIRAGE_DIR = Path(__file__).resolve().parents[1]
PLUGIN_PATH = MIRAGE_DIR / "libMirageCC.so"
SAMPLES_DIR = MIRAGE_DIR / "benchmarks" / "samples"

import sys
if str(MIRAGE_DIR / "analysis") not in sys.path:
    sys.path.insert(0, str(MIRAGE_DIR / "analysis"))
from disasm_metrics import analyze_binary


def _ensure_plugin() -> Path:
    if not PLUGIN_PATH.exists():
        subprocess.run(["make"], cwd=MIRAGE_DIR, check=True)
    return PLUGIN_PATH


def _measure_runs(binary: Path, runs: int = 10) -> tuple[str, int, float]:
    outputs: list[str] = []
    codes: list[int] = []
    timings_ms: list[float] = []
    for _ in range(runs):
        t0 = time.perf_counter()
        proc = subprocess.run([str(binary)], capture_output=True, text=True, check=False)
        dt = (time.perf_counter() - t0) * 1000.0
        outputs.append(proc.stdout.strip())
        codes.append(proc.returncode)
        timings_ms.append(dt)
    avg_ms = sum(timings_ms) / len(timings_ms)
    return outputs[0], codes[0], round(avg_ms, 3)


def benchmark_sample(source_path: Path, runs: int = 8) -> dict[str, Any]:
    plugin = _ensure_plugin()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        base_bin = tmp_dir / f"{source_path.stem}_base"
        mirage_bin = tmp_dir / f"{source_path.stem}_mirage"
        report_file = tmp_dir / "mirage_pass.jsonl"

        subprocess.run(
            ["clang", "-O2", str(source_path), "-o", str(base_bin)],
            check=True,
            capture_output=True,
            text=True,
        )

        env = os.environ.copy()
        env["MIRAGE_REPORT_PATH"] = str(report_file)
        subprocess.run(
            ["clang", "-O2", f"-fpass-plugin={plugin}", str(source_path), "-o", str(mirage_bin)],
            check=True,
            env=env,
            capture_output=True,
            text=True,
        )

        base_out, base_rc, base_ms = _measure_runs(base_bin, runs=runs)
        mir_out, mir_rc, mir_ms = _measure_runs(mirage_bin, runs=runs)

        base_size = base_bin.stat().st_size
        mir_size = mirage_bin.stat().st_size
        size_overhead_pct = round(((mir_size - base_size) / base_size) * 100.0, 2)
        time_overhead_pct = round(((mir_ms - base_ms) / max(base_ms, 0.001)) * 100.0, 2)

        base_disasm = analyze_binary(base_bin)
        mir_disasm = analyze_binary(mirage_bin)

        pass_metrics = {}
        if report_file.exists():
            lines = [ln.strip() for ln in report_file.read_text().splitlines() if ln.strip()]
            if lines:
                pass_metrics = json.loads(lines[-1])

        return {
            "sample": source_path.name,
            "behaviour_preserved": (base_out == mir_out) and (base_rc == mir_rc),
            "baseline_output": base_out,
            "mirage_output": mir_out,
            "baseline_size_bytes": base_size,
            "mirage_size_bytes": mir_size,
            "binary_size_overhead_pct": size_overhead_pct,
            "baseline_avg_ms": base_ms,
            "mirage_avg_ms": mir_ms,
            "execution_time_overhead_pct": time_overhead_pct,
            "disassembly": {
                "baseline": base_disasm,
                "mirage": mir_disasm,
            },
            "ir_metrics": pass_metrics,
        }


def run_all() -> dict[str, Any]:
    samples = sorted(SAMPLES_DIR.glob("*.c"))
    results = [benchmark_sample(s) for s in samples]
    return {
        "engine": "MirageCC",
        "plugin": str(PLUGIN_PATH),
        "all_behaviours_preserved": all(r["behaviour_preserved"] for r in results),
        "samples": results,
    }


if __name__ == "__main__":
    print(json.dumps(run_all(), indent=2))
