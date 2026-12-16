"""Benchmark harness for MirageCC across optimization levels (-O0, -O2, -O3)."""

from __future__ import annotations

import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

MIRAGE_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = MIRAGE_DIR.parent
PLUGIN_PATH = MIRAGE_DIR / "libMirageCC.so"
SAMPLES_DIR = MIRAGE_DIR / "benchmarks" / "samples"

if str(MIRAGE_DIR / "analysis") not in sys.path:
    sys.path.insert(0, str(MIRAGE_DIR / "analysis"))
from disasm_metrics import analyze_binary

INTERNAL_MS_RE = re.compile(r"internal_ms=([0-9.]+)")


def _ensure_plugin() -> Path:
    if not PLUGIN_PATH.exists():
        subprocess.run(["make"], cwd=MIRAGE_DIR, check=True)
    return PLUGIN_PATH


def _measure_runs(binary: Path, runs: int = 7) -> tuple[str, int, float, float | None]:
    outputs: list[str] = []
    codes: list[int] = []
    wall_timings_ms: list[float] = []
    internal_timings_ms: list[float] = []

    for _ in range(runs):
        t0 = time.perf_counter()
        proc = subprocess.run([str(binary)], capture_output=True, text=True, check=False)
        dt = (time.perf_counter() - t0) * 1000.0
        out = proc.stdout.strip()
        outputs.append(INTERNAL_MS_RE.sub("internal_ms=*", out))
        codes.append(proc.returncode)
        wall_timings_ms.append(dt)
        m = INTERNAL_MS_RE.search(out)
        if m:
            internal_timings_ms.append(float(m.group(1)))

    median_wall = round(statistics.median(wall_timings_ms), 3)
    median_internal = round(statistics.median(internal_timings_ms), 3) if internal_timings_ms else None
    return outputs[0], codes[0], median_wall, median_internal


def benchmark_sample(source_path: Path, opt_level: str = "-O2", runs: int = 7) -> dict[str, Any]:
    plugin = _ensure_plugin()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        base_bin = tmp_dir / f"{source_path.stem}_base"
        mirage_bin = tmp_dir / f"{source_path.stem}_mirage"
        report_file = tmp_dir / "mirage_pass.jsonl"

        rel_src = str(source_path.resolve().relative_to(REPO_ROOT.resolve()))
        subprocess.run(
            ["clang", opt_level, rel_src, "-o", str(base_bin)],
            cwd=REPO_ROOT,
            check=True,
            capture_output=True,
            text=True,
        )

        env = os.environ.copy()
        env["MIRAGE_REPORT_PATH"] = str(report_file)
        subprocess.run(
            ["clang", opt_level, f"-fpass-plugin={plugin}", rel_src, "-o", str(mirage_bin)],
            cwd=REPO_ROOT,
            check=True,
            env=env,
            capture_output=True,
            text=True,
        )

        base_out, base_rc, base_wall_ms, base_int_ms = _measure_runs(base_bin, runs=runs)
        mir_out, mir_rc, mir_wall_ms, mir_int_ms = _measure_runs(mirage_bin, runs=runs)

        base_ms = base_int_ms if base_int_ms is not None else base_wall_ms
        mir_ms = mir_int_ms if mir_int_ms is not None else mir_wall_ms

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
            "opt_level": opt_level,
            "timing_source": "internal_clock_monotonic" if base_int_ms is not None else "wall_median",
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


def run_all(opt_levels: tuple[str, ...] = ("-O0", "-O2", "-O3")) -> dict[str, Any]:
    samples = sorted(SAMPLES_DIR.glob("*.c"))
    primary_results = [benchmark_sample(s, opt_level="-O2") for s in samples]
    matrix_results = []
    for opt in opt_levels:
        for s in samples:
            matrix_results.append(benchmark_sample(s, opt_level=opt, runs=5))

    return {
        "engine": "MirageCC",
        "plugin": str(PLUGIN_PATH.resolve().relative_to(REPO_ROOT.resolve())),
        "all_behaviours_preserved": all(r["behaviour_preserved"] for r in matrix_results),
        "samples": primary_results,
        "optimization_matrix": matrix_results,
    }


if __name__ == "__main__":
    print(json.dumps(run_all(), indent=2))
