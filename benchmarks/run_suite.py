"""HalfLifeFS + MirageCC unified benchmark suite."""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "halflife-engine") not in sys.path:
    sys.path.insert(0, str(ROOT / "halflife-engine"))
if str(ROOT / "mirage-engine" / "benchmarks") not in sys.path:
    sys.path.insert(0, str(ROOT / "mirage-engine" / "benchmarks"))
if str(ROOT / "mirage-engine" / "analysis") not in sys.path:
    sys.path.insert(0, str(ROOT / "mirage-engine" / "analysis"))

from adversarial_eval import evaluate_adversarial_resilience
from core.engine import HalfLifeEngine
from deobfuscation_eval import evaluate_corpus as evaluate_deobfuscation_corpus
from re_workflow_eval import evaluate_re_workflows
from run_benchmarks import run_all as run_mirage_benchmarks


def run_halflife_benchmarks() -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        engine = HalfLifeEngine(tmp)
        payload_sizes = [256, 4096, 65536]
        size_results = []
        created_ids = []

        for sz in payload_sizes:
            data = (b"SentinelCoreDPDP" * ((sz // 16) + 1))[:sz]
            t0 = time.perf_counter()
            rec = engine.create_record(f"bench-{sz}b", data, policy_id="dpdp-consent-30d", actor="bench")
            enc_ms = round((time.perf_counter() - t0) * 1000.0, 3)

            t1 = time.perf_counter()
            pt = engine.read_record(rec["record_id"], actor="bench")
            dec_ms = round((time.perf_counter() - t1) * 1000.0, 3)
            assert pt == data

            t2 = time.perf_counter()
            ver = engine.destroy_record_key(rec["record_id"], reason="bench_erasure", actor="bench")
            erase_ms = round((time.perf_counter() - t2) * 1000.0, 3)
            assert ver["verified"]

            created_ids.append(rec["record_id"])
            size_results.append(
                {
                    "plaintext_bytes": sz,
                    "ciphertext_bytes": rec["ciphertext_size"],
                    "storage_overhead_bytes": rec["ciphertext_size"] - sz,
                    "encrypt_ms": enc_ms,
                    "decrypt_ms": dec_ms,
                    "erase_and_verify_ms": erase_ms,
                    "deletion_verified": ver["verified"],
                }
            )

        chain = engine.audit.verify_chain()
        engine.close()
        return {
            "engine": "HalfLifeFS",
            "audit_chain_valid": chain["valid"],
            "checked_audit_events": chain["checked_events"],
            "payload_benchmarks": size_results,
        }


def _sanitize_paths(obj: Any) -> Any:
    root_prefix = str(ROOT.resolve()) + "/"
    if isinstance(obj, dict):
        return {k: _sanitize_paths(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_paths(v) for v in obj]
    if isinstance(obj, str) and obj.startswith(root_prefix):
        return obj[len(root_prefix):]
    return obj


def _collect_provenance() -> dict[str, Any]:
    clang_ver = "unknown"
    try:
        proc = subprocess.run(["clang", "--version"], capture_output=True, text=True, check=False)
        if proc.returncode == 0 and proc.stdout:
            clang_ver = proc.stdout.splitlines()[0].strip()
    except OSError:
        pass
    git_sha = "unknown"
    try:
        proc = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            git_sha = proc.stdout.strip()
    except OSError:
        pass
    return {
        "os": platform.system(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "python_version": platform.python_version(),
        "clang_version": clang_ver,
        "git_commit": git_sha,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _render_markdown_report(combined: dict[str, Any]) -> str:
    prov = combined["provenance"]
    hl = combined["halflife"]
    mir = combined["mirage"]
    deobf = combined["deobfuscation_baseline"]
    re_wf = combined["re_workflow_evaluation"]
    lines = [
        "# SentinelCore v0.9 Reproducible Benchmark Report",
        "",
        "Generated automatically by `python3 benchmarks/run_suite.py` directly from "
        "[benchmarks/latest_results.json](../benchmarks/latest_results.json).",
        "",
        "## 1. Execution Environment & Provenance",
        f"- **OS / Architecture:** `{prov['os']}` / `{prov['machine']}` (`{prov['cpu_count']}` logical CPUs)",
        f"- **Compiler / Runtime:** `{prov['clang_version']}` | Python `{prov['python_version']}`",
        f"- **Timestamp (UTC) / Commit:** `{prov['generated_at_utc']}` | `{prov['git_commit']}`",
        "",
        "## 2. Measurement Methodology (Zero Mismatched Figures)",
        "- **`subprocess_wall_median`**: 15 measured runs + 2 warmup runs discarded via Python `time.perf_counter()` around child execution (includes process launch overhead).",
        "- **`internal_clock_monotonic`**: 15 measured runs + 2 warmup runs using `clock_gettime(CLOCK_MONOTONIC)` inside the binary loop (excludes process startup; used when `internal_ms=` is emitted, while `wall_execution_time_overhead_pct` is always recorded alongside).",
        "- **`adversarial_evaluation` reconciliation**: Reuses the exact same `N=15` `-O2` sample measurements rather than re-running a separate 5-trial timing pass.",
        "",
        "## 3. HalfLifeFS Cryptographic Latency & Audit Integrity",
        f"- **Audit Chain Valid:** `{hl['audit_chain_valid']}` (`{hl['checked_audit_events']}` checked events)",
        "",
        "| Plaintext Bytes | Ciphertext Bytes | Encrypt (ms) | Decrypt (ms) | Erase & Verify (ms) | Verified |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in hl["payload_benchmarks"]:
        lines.append(
            f"| {row['plaintext_bytes']} | {row['ciphertext_bytes']} | {row['encrypt_ms']} | {row['decrypt_ms']} | {row['erase_and_verify_ms']} | {row['deletion_verified']} |"
        )
    lines.extend([
        "",
        "## 4. MirageCC -O2 Primary Workload & Timing Variance (`N=15`, `warmup=2`)",
        f"- **All Measured Trials Consistent & Exact Output Preserved:** `{mir['all_behaviours_preserved']}`",
        "",
        "| Sample | Timing Method | Primary Overhead % | Wall Overhead % | Baseline Median (ms) | Mirage Median (ms) | Mirage IQR / Stdev (ms) | Binary Size Overhead % |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ])
    for s in mir["samples"]:
        ms = s["mirage_timing_stats"]
        lines.append(
            f"| `{s['sample']}` | `{s['timing_source']}` | `{s['execution_time_overhead_pct']:+.2f}%` | `{s['wall_execution_time_overhead_pct']:+.2f}%` | {s['baseline_avg_ms']} | {s['mirage_avg_ms']} | {ms['iqr_ms']} / {ms['stdev_ms']} | `{s['binary_size_overhead_pct']:+.2f}%` |"
        )
    lines.extend([
        "",
        "## 5. 40-Kernel Reverse-Engineering & De-obfuscation Findings",
        f"- **40-Kernel Behaviour Preserved:** `{deobf['all_behaviours_preserved']}`",
        f"- **Stripped ELF (`-s`) Machine Instruction / Bool-Arith Expansion:** `+{deobf['avg_stripped_binary_instruction_expansion_pct']}%` / `+{deobf['avg_stripped_binary_bool_arith_expansion_pct']}%`",
        f"- **Stripped Object Native Basic-Block Expansion / McCabe Delta:** `+{re_wf['native_stripped_cfg_summary']['avg_stripped_object_bb_expansion_pct']}%` / `+{re_wf['native_stripped_cfg_summary']['avg_stripped_object_cyclomatic_delta']}`",
        f"- **LLVM `opt -O3` Recovery (`expression_recovery_rate` / `cfg_simplification_rate` / `survival_ratio`):** `{deobf['avg_expression_recovery_rate']}` / `{deobf['avg_cfg_simplification_rate']}` / `{deobf['avg_post_o3_ir_survival_ratio']}`",
        f"- **Structural SSA MBA Pattern Oracle Hits (Pre-O3 -> Post-O3 Residual):** `{re_wf['mba_pattern_oracle_summary']['pre_o3_matched_mba_and_opaque_patterns']}` → `{re_wf['mba_pattern_oracle_summary']['post_o3_residual_matched_patterns']}`",
        f"- **External Headless Decompiler (`{re_wf['external_decompiler_probe']['engine']}`):** `{re_wf['external_decompiler_probe']['status']}`",
        "",
        "| Structural IR Classifier | Baseline Acc | Post-Mirage Acc | Post-`opt -O3` Acc |",
        "| --- | --- | --- | --- |",
    ])
    for name, m in deobf["classifier_models"].items():
        lines.append(
            f"| `{name}` | {m['baseline_accuracy']} | {m['post_mirage_accuracy']} | {m['post_opt_o3_accuracy']} |"
        )
    lines.append("")
    return "\n".join(lines)


def run_full_suite(write_output: bool = True) -> dict[str, Any]:
    halflife = run_halflife_benchmarks()
    mirage = run_mirage_benchmarks()
    adversarial = evaluate_adversarial_resilience(precomputed_samples=mirage["samples"])
    deobfuscation = evaluate_deobfuscation_corpus()
    re_workflow = evaluate_re_workflows()
    combined = _sanitize_paths(
        {
            "generated_at_epoch": time.time(),
            "provenance": _collect_provenance(),
            "halflife": halflife,
            "mirage": mirage,
            "adversarial_evaluation": adversarial,
            "deobfuscation_baseline": deobfuscation,
            "re_workflow_evaluation": re_workflow,
        }
    )
    if write_output:
        payload = json.dumps(combined, indent=2)
        out_path = ROOT / "benchmarks" / "latest_results.json"
        out_path.write_text(payload, encoding="utf-8")
        dash_path = ROOT / "dashboard" / "benchmarks.json"
        dash_path.write_text(payload, encoding="utf-8")
        report_path = ROOT / "docs" / "benchmark-report.md"
        report_path.write_text(_render_markdown_report(combined), encoding="utf-8")
    return combined


if __name__ == "__main__":
    print(json.dumps(run_full_suite(write_output=True), indent=2))
