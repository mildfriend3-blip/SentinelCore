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

if str(ROOT / "benchmarks") not in sys.path:
    sys.path.insert(0, str(ROOT / "benchmarks"))

from adversarial_eval import evaluate_adversarial_resilience
from check_regressions import find_inconclusive_measurements
from core.engine import HalfLifeEngine
from deobfuscation_eval import evaluate_corpus as evaluate_deobfuscation_corpus
from provenance import collect_provenance, sign_benchmark_artifacts
from re_workflow_eval import evaluate_re_workflows
from run_benchmarks import run_all as run_mirage_benchmarks
from sync_docs import sync_all_docs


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


def _render_markdown_report(combined: dict[str, Any]) -> str:
    prov = combined["provenance"]
    hl = combined["halflife"]
    mir = combined["mirage"]
    deobf = combined["deobfuscation_baseline"]
    re_wf = combined["re_workflow_evaluation"]
    ext = re_wf["external_decompiler_probe"]
    z3_o = re_wf["z3_smt_oracle"]
    const_c = re_wf["corpus_constant_exposure_summary"]
    cfg_val = re_wf["cfg_ground_truth_validation"]
    ext_line = f"`{ext['status']}`"
    if ext.get("available"):
        r2_r = ext.get("pearson_r_objdump_vs_r2_agj_bb")
        r2_mae = ext.get("mae_objdump_vs_r2_agj_bb")
        r2_xchk = f" | `llvm-objdump` vs `r2` MAE=`{r2_mae}` BBs, `r={r2_r}`" if r2_r is not None else ""
        ext_line = (
            f"`executed` (`{ext['engine']}` across {ext['samples_evaluated']} stripped binaries: "
            f"`+{ext['avg_pdc_line_expansion_pct']}%` `pdc` pseudo-C lines, "
            f"`+{ext['avg_agj_block_expansion_pct']}%` `agj` CFG blocks{r2_xchk})"
        )
    z3_line = f"`{z3_o['status']}`"
    if z3_o.get("available"):
        z3_line = (
            f"`executed` (`{z3_o['engine']}`, Alive2-style IR refinement: "
            f"`{z3_o.get('corpus_kernels_formally_proven_equiv', 0)}/{z3_o.get('corpus_kernels_within_loop_free_fragment', 0)}` "
            f"loop-free corpus `@kernel` functions formally proven equivalent (`{z3_o.get('translation_counterexamples_found', 0)}` counterexamples), "
            f"`{z3_o['identities_proven_invertible']}/{z3_o['identities_tested']}` MBA rules proven, "
            f"`{z3_o.get('emitted_opaque_predicates_solved_unsat', 0)}` opaque predicates unsat, "
            f"`{z3_o.get('blinded_shares_z3_recovered', 0)}/{z3_o.get('blinded_shares_seen', 0)}` "
            f"blinded shares symbolically recovered)"
        )

    bal_by_sample = {s["sample"]: s for s in mir.get("selective_balanced_samples", [])}
    wl_full = mir.get("realistic_workloads", {}).get("full", [])
    wl_bal_map = {s["sample"]: s for s in mir.get("realistic_workloads", {}).get("balanced", [])}

    host_role = (
        f"GitHub Actions CI (`ci_run_id={prov.get('ci_run_id')}`, OIDC Sigstore-attested)"
        if prov.get("ci_run_id")
        else f"Local Developer/Device Reproduction Snapshot (`ci_run_id=null` — run CI Pages artifact for `Linux/x86_64` + Z3/radare2)"
    )

    lines = [
        "# SentinelCore v2.0.0-rc.1 Reproducible Benchmark Report",
        "",
        "Generated automatically by `python3 benchmarks/run_suite.py` with Ed25519 integrity manifest "
        "[benchmarks/latest_results.manifest.json](../benchmarks/latest_results.manifest.json) "
        "(and Sigstore OIDC CI attestation on GitHub Actions pushes via `actions/attest-build-provenance`).",
        "Verify local manifest integrity anytime with `./scripts/verify_release.sh` or `python3 benchmarks/verify_artifact.py`.",
        "",
        "## 1. Execution Environment & Cryptographic Provenance",
        f"- **Provenance Role:** {host_role}",
        f"- **OS / Architecture:** `{prov['os']}` / `{prov['machine']}` (`{prov.get('cpu_model', 'unknown')}`, `{prov['cpu_count']}` logical CPUs, load `{prov.get('load_average_1m_5m_15m')}`)",
        f"- **Compiler / Runtime:** `{prov['clang_version']}` (`LLVM: {prov.get('llvm_version', 'unknown')}`) | Python `{prov['python_version']}`",
        f"- **Timestamp (UTC) / Git Commit:** `{prov['generated_at_utc']}` | `{prov['git_commit']}` (`git_core_dirty={prov['git_core_dirty']}`)",
        f"- **Source Tree SHA-256 (`source_tree_sha256`):** `{prov['source_tree_sha256']}`",
        f"- **CI Run ID:** `{prov.get('ci_run_id')}`",
        "",
        "## 2. Measurement Methodology & Experimental Controls",
        "- **Randomized Interleaved Paired Ordering (`AB`/`BA`):** Every `N=30` (+3 warmup) trial runs the baseline and transformed binaries back-to-back in deterministic `crc32`-seeded random `AB` / `BA` order (`execution_order_mode=randomized_interleaved_paired`, `pairing_seed` recorded per sample) to cancel slow thermal drift and background load trends.",
        "- **CPU Core Pinning (`cpu_affinity_core`):** Child benchmark processes call `os.sched_setaffinity(0, {core})` via `preexec_fn` (when exposed by the host OS) to eliminate big.LITTLE core migration between paired runs. Note: host DVFS frequency scaling within a single core cannot be locked without privileged kernel governor control, so residual variance is quantified via paired confidence intervals.",
        "- **Paired Student-t 95% Confidence Intervals & Explicit `inconclusive` Classification:** Each sample computes `paired_timing_stats` (`mirage_i - baseline_i` mean/median diff, stdev, `paired_ci95_ms`, `paired_ci95_pct`, and `paired_ci95_width_pct`) alongside unpaired stats, and emits `measurement_status` (`pass`, `inconclusive`, or `fail`) whenever uncertainty spans acceptable bounds or exceeds the 25% paired CI width budget.",
        "- **`internal_clock_monotonic` vs `subprocess_wall`:** Compute-loop internal monotonic timing excludes `execve`/loader startup; `paired_wall_timing_stats` and `wall_execution_time_overhead_pct` are always recorded alongside. Negative `balanced` deltas reflect host timing variance within paired confidence intervals — never an optimization speedup.",
        "- **Profile Comparison (`full` vs `balanced`):** `full` applies constant blinding + uniform MBA across functions; `balanced` uses LLVM `DominatorTree` + `LoopInfo` + ABI-aware inter-procedural callsite heat analysis to skip hot-loop MBA (`loopDepth > 0` / loop callees) and per-call volatile constant spills inside hot-loop callees while retaining entry-hoisted constant blinding in callers and non-loop CFG transforms.",
        "- **`adversarial_evaluation` reconciliation:** Reuses the exact `N=30` `-O2` sample measurements rather than re-running a separate timing pass.",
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
        "## 4. MirageCC -O2 Micro-Samples (`full` N=30 paired vs `balanced` N=30 paired) & Realistic Workloads",
        f"- **All Measured Trials Consistent & Exact Output Preserved:** `{mir['all_behaviours_preserved']}`",
        "",
        "| Sample | Timing Method | Full Overhead % | Balanced Overhead % | Balanced Paired 95% CI % | Status (`balanced`) | Skipped Hot Ops (`balanced`) | Binary Size Overhead % |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ])
    for s in mir["samples"]:
        bs = bal_by_sample.get(s["sample"], {})
        bal_pct = f"`{bs['execution_time_overhead_pct']:+.2f}%`" if "execution_time_overhead_pct" in bs else "N/A"
        bp_ci = (bs.get("paired_timing_stats") or {}).get("paired_ci95_pct")
        bal_ci = f"`[{bp_ci[0]:+.2f}%, {bp_ci[1]:+.2f}%]`" if bp_ci else "N/A"
        b_status = f"`{bs.get('measurement_status', 'pass')}`"
        skipped = bs.get("ir_metrics", {}).get("skipped_hot_loop_ops", "N/A")
        lines.append(
            f"| `{s['sample']}` | `{s['timing_source']}` | `{s['execution_time_overhead_pct']:+.2f}%` | {bal_pct} | {bal_ci} | {b_status} | `{skipped}` | `{s['binary_size_overhead_pct']:+.2f}%` |"
        )
    if wl_full:
        lines.extend([
            "",
            "### Realistic Multi-Function Crypto/Compute Workloads (`internal_clock_monotonic_paired`, `N=30` paired + 3 warmup)",
            "",
            "| Workload | Baseline Median / Mean (ms) | Full Overhead % | Balanced Overhead % | Balanced Paired 95% CI % | Status (`balanced`) | Skipped Hot Ops |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ])
        for wf in wl_full:
            wb = wl_bal_map.get(wf["sample"], {})
            bs = wf["baseline_timing_stats"]
            wb_pct = f"`{wb['execution_time_overhead_pct']:+.2f}%`" if "execution_time_overhead_pct" in wb else "N/A"
            wp_ci = (wb.get("paired_timing_stats") or {}).get("paired_ci95_pct")
            wl_ci = f"`[{wp_ci[0]:+.2f}%, {wp_ci[1]:+.2f}%]`" if wp_ci else "N/A"
            w_status = f"`{wb.get('measurement_status', 'pass')}`"
            skipped = wb.get("ir_metrics", {}).get("skipped_hot_loop_ops", "N/A")
            lines.append(
                f"| `{wf['sample']}` | {bs['median_ms']} / {bs['mean_ms']} | `{wf['execution_time_overhead_pct']:+.2f}%` | {wb_pct} | {wl_ci} | {w_status} | `{skipped}` |"
            )
    inconclusive_list = find_inconclusive_measurements(combined)
    lines.extend([
        "",
        f"### Paired Measurement Uncertainty Audit (`inconclusive_count={len(inconclusive_list)}`)",
    ])
    if inconclusive_list:
        for item in inconclusive_list:
            lines.append(f"- **INCONCLUSIVE:** `{item}`")
    else:
        lines.append("- **All `-O2` samples and realistic workloads completed within statistical precision bounds (`0` inconclusive measurements).**")
    lines.extend([
        "",
        "## 5. 40-Kernel Reverse-Engineering, Constant Blinding & CFG Validation",
        f"- **40-Kernel Behaviour Preserved:** `{deobf['all_behaviours_preserved']}`",
        f"- **Stripped ELF (`-s`) Machine Instruction / Bool-Arith Expansion:** `+{deobf['avg_stripped_binary_instruction_expansion_pct']}%` / `+{deobf['avg_stripped_binary_bool_arith_expansion_pct']}%`",
        f"- **Stripped Object Native Basic-Block Expansion / McCabe Delta:** `+{re_wf['native_stripped_cfg_summary']['avg_stripped_object_bb_expansion_pct']}%` / `+{re_wf['native_stripped_cfg_summary']['avg_stripped_object_cyclomatic_delta']}`",
        f"- **CFG Ground-Truth Validation vs `{cfg_val['reference_tool']}`:** LLVM `.dot` BB expansion `+{cfg_val['avg_llvm_dot_bb_expansion_pct']}%` | MAE delta `{cfg_val['mae_bb_delta_dot_vs_stripped_native']}` BBs | Pearson `r={cfg_val['pearson_r_dot_vs_native_bb_counts']}` across 80 IR/native pairs",
        f"- **40-Kernel Constant Exposure Audit (`{const_c['kernels_with_hex_literals']}` kernels with hex literals):** `{const_c['recovered_from_stripped_objects']}/{const_c['total_constants_found']}` recovered (`{const_c['corpus_constant_exposure_rate']}` exposure rate after entry-hoisted XOR blinding)",
        f"- **LLVM `opt -O3` Recovery (`expression_recovery_rate` / `cfg_simplification_rate` / `survival_ratio`):** `{deobf['avg_expression_recovery_rate']}` / `{deobf['avg_cfg_simplification_rate']}` / `{deobf['avg_post_o3_ir_survival_ratio']}`",
        f"- **Structural SSA MBA Pattern Oracle Hits (Pre-O3 -> Post-O3 Residual):** `{re_wf['mba_pattern_oracle_summary']['pre_o3_matched_mba_and_opaque_patterns']}` → `{re_wf['mba_pattern_oracle_summary']['post_o3_residual_matched_patterns']}`",
        f"- **Z3 SMT IR & MBA Oracle:** {z3_line}",
        f"- **External Headless Decompiler (`{ext['engine']}`):** {ext_line}",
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
    provenance = collect_provenance(ROOT)
    halflife = run_halflife_benchmarks()
    mirage = run_mirage_benchmarks()
    adversarial = evaluate_adversarial_resilience(precomputed_samples=mirage["samples"])
    deobfuscation = evaluate_deobfuscation_corpus()
    re_workflow = evaluate_re_workflows()
    combined = _sanitize_paths(
        {
            "generated_at_epoch": time.time(),
            "provenance": provenance,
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
        sync_all_docs(ROOT, combined)
        sign_benchmark_artifacts(ROOT, [out_path, dash_path, report_path], provenance)
    return combined


if __name__ == "__main__":
    print(json.dumps(run_full_suite(write_output=True), indent=2))
