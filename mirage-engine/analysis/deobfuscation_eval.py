"""Independent MirageCC evaluation: 40-kernel corpus, 3 baseline classifiers, opt -O3 survival & stripped-ELF metrics."""

from __future__ import annotations

import json
import math
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

MIRAGE_DIR = Path(__file__).resolve().parents[1]
PLUGIN_PATH = MIRAGE_DIR / "libMirageCC.so"
CORPUS_DIR = MIRAGE_DIR / "benchmarks" / "corpus"

if str(MIRAGE_DIR / "analysis") not in sys.path:
    sys.path.insert(0, str(MIRAGE_DIR / "analysis"))
from disasm_metrics import analyze_binary

IR_INSN_RE = re.compile(r"^\s{2,}(?:%[A-Za-z0-9_.]+ = )?([a-z]+)\b")
IR_BB_RE = re.compile(r"^[A-Za-z0-9_.]+:")


def _extract_kernel_ir(ir_text: str) -> str:
    lines = ir_text.splitlines()
    out: list[str] = []
    in_fn = False
    for ln in lines:
        if ln.startswith("define ") and "@kernel(" in ln:
            in_fn = True
            out.append(ln)
            continue
        if in_fn:
            out.append(ln)
            if ln.strip() == "}":
                break
    return "\n".join(out)


def _count_ir_features(ir_text: str) -> dict[str, int]:
    insns = bbs = add_sub = bitwise = branches = cmps = mem_ops = 0
    for ln in ir_text.splitlines():
        if IR_BB_RE.match(ln):
            bbs += 1
            continue
        m = IR_INSN_RE.match(ln)
        if m:
            op = m.group(1)
            insns += 1
            if op in ("add", "sub", "mul"):
                add_sub += 1
            elif op in ("xor", "and", "or", "shl", "lshr", "ashr"):
                bitwise += 1
            elif op in ("br", "switch"):
                branches += 1
            elif op == "icmp":
                cmps += 1
            elif op in ("load", "store", "getelementptr"):
                mem_ops += 1
    return {
        "ir_instructions": insns,
        "ir_basic_blocks": max(bbs, 1),
        "add_sub_mul": add_sub,
        "bitwise": bitwise,
        "branches": branches,
        "cmps": cmps,
        "mem_ops": mem_ops,
    }


def _category_for(filename: str) -> str:
    return filename.split("_", 1)[0]


def _kernel_feature_vector(ir_stats: dict[str, int]) -> list[float]:
    n = max(ir_stats["ir_instructions"], 1)
    return [
        ir_stats["bitwise"] / n,
        ir_stats["add_sub_mul"] / n,
        ir_stats["cmps"] / n,
        ir_stats["mem_ops"] / n,
        ir_stats["branches"] / n,
        float(ir_stats["ir_basic_blocks"]),
    ]


def _zscore_stats(vecs: list[list[float]]) -> tuple[list[float], list[float]]:
    dim = len(vecs[0])
    means = [sum(v[d] for v in vecs) / len(vecs) for d in range(dim)]
    stds = [math.sqrt(sum((v[d] - means[d]) ** 2 for v in vecs) / len(vecs)) or 1.0 for d in range(dim)]
    return means, stds


def _norm(v: list[float], means: list[float], stds: list[float]) -> list[float]:
    return [(v[i] - means[i]) / stds[i] for i in range(len(v))]


def _predict_nearest_centroid(train_items: list[tuple[str, list[float]]], test_vec: list[float]) -> str:
    means, stds = _zscore_stats([v for _, v in train_items])
    by_cat: dict[str, list[list[float]]] = {}
    for cat, vec in train_items:
        by_cat.setdefault(cat, []).append(_norm(vec, means, stds))
    target = _norm(test_vec, means, stds)

    best_cat, best_dist = "", float("inf")
    for cat, vecs in by_cat.items():
        centroid = [sum(v[d] for v in vecs) / len(vecs) for d in range(len(target))]
        dist = sum((target[d] - centroid[d]) ** 2 for d in range(len(target)))
        if dist < best_dist:
            best_dist, best_cat = dist, cat
    return best_cat


def _predict_knn(train_items: list[tuple[str, list[float]]], test_vec: list[float], k: int = 3) -> str:
    means, stds = _zscore_stats([v for _, v in train_items])
    target = _norm(test_vec, means, stds)
    dists = []
    for cat, vec in train_items:
        nv = _norm(vec, means, stds)
        d = sum((target[i] - nv[i]) ** 2 for i in range(len(target)))
        dists.append((d, cat))
    dists.sort(key=lambda x: x[0])
    top_k = [cat for _, cat in dists[:k]]
    return Counter(top_k).most_common(1)[0][0]


def _predict_gaussian_nb(train_items: list[tuple[str, list[float]]], test_vec: list[float]) -> str:
    means, stds = _zscore_stats([v for _, v in train_items])
    by_cat: dict[str, list[list[float]]] = {}
    for cat, vec in train_items:
        by_cat.setdefault(cat, []).append(_norm(vec, means, stds))
    target = _norm(test_vec, means, stds)

    best_cat, best_score = "", -float("inf")
    for cat, vecs in by_cat.items():
        score = math.log(len(vecs) / len(train_items))
        for d in range(len(target)):
            mu = sum(v[d] for v in vecs) / len(vecs)
            var = max(sum((v[d] - mu) ** 2 for v in vecs) / len(vecs), 1e-2)
            score -= 0.5 * (math.log(2 * math.pi * var) + ((target[d] - mu) ** 2) / var)
        if score > best_score:
            best_score, best_cat = score, cat
    return best_cat


def evaluate_corpus() -> dict[str, Any]:
    if not PLUGIN_PATH.exists():
        subprocess.run(["make"], cwd=MIRAGE_DIR, check=True)

    kernels = sorted(CORPUS_DIR.glob("*.c"))
    records: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        for src in kernels:
            cat = _category_for(src.name)
            base_ll = tmp_dir / f"{src.stem}_base.ll"
            mir_ll = tmp_dir / f"{src.stem}_mir.ll"
            rec_ll = tmp_dir / f"{src.stem}_recovered.ll"

            base_bin = tmp_dir / f"{src.stem}_base"
            mir_bin = tmp_dir / f"{src.stem}_mir"

            subprocess.run(["clang", "-O2", "-S", "-emit-llvm", str(src), "-o", str(base_ll)], check=True)
            subprocess.run(
                ["opt", f"-load-pass-plugin={PLUGIN_PATH}", "-passes=mirage-cc", "-S", str(base_ll), "-o", str(mir_ll)],
                env={**os.environ, "MIRAGE_PROFILE": "full"},
                check=True,
            )
            subprocess.run(["opt", "-passes=default<O3>", "-S", str(mir_ll), "-o", str(rec_ll)], check=True)

            subprocess.run(["clang", "-O2", "-s", str(src), "-o", str(base_bin)], check=True)
            subprocess.run(
                ["clang", "-O2", "-s", f"-fpass-plugin={PLUGIN_PATH}", str(src), "-o", str(mir_bin)],
                env={**os.environ, "MIRAGE_PROFILE": "full"},
                check=True,
            )

            base_out = subprocess.run([str(base_bin)], capture_output=True, text=True, check=True).stdout.strip()
            mir_out = subprocess.run([str(mir_bin)], capture_output=True, text=True, check=True).stdout.strip()

            base_ir = _count_ir_features(_extract_kernel_ir(base_ll.read_text(encoding="utf-8")))
            mir_ir = _count_ir_features(_extract_kernel_ir(mir_ll.read_text(encoding="utf-8")))
            rec_ir = _count_ir_features(_extract_kernel_ir(rec_ll.read_text(encoding="utf-8")))

            added_ir = max(mir_ir["ir_instructions"] - base_ir["ir_instructions"], 1)
            survived_ir = max(rec_ir["ir_instructions"] - base_ir["ir_instructions"], 0)
            ir_survival_ratio = round(survived_ir / added_ir, 3)

            added_expr = max((mir_ir["add_sub_mul"] + mir_ir["bitwise"]) - (base_ir["add_sub_mul"] + base_ir["bitwise"]), 1)
            survived_expr = max((rec_ir["add_sub_mul"] + rec_ir["bitwise"]) - (base_ir["add_sub_mul"] + base_ir["bitwise"]), 0)
            expr_recovery_rate = round(max(0.0, 1.0 - (survived_expr / added_expr)), 3)

            added_bbs = max(mir_ir["ir_basic_blocks"] - base_ir["ir_basic_blocks"], 1)
            survived_bbs = max(rec_ir["ir_basic_blocks"] - base_ir["ir_basic_blocks"], 0)
            cfg_simplification_rate = round(max(0.0, 1.0 - (survived_bbs / added_bbs)), 3)

            base_disasm = analyze_binary(base_bin)
            mir_disasm = analyze_binary(mir_bin)
            stripped_insn_exp = round(
                ((mir_disasm["disasm_instructions"] - base_disasm["disasm_instructions"])
                 / max(base_disasm["disasm_instructions"], 1)) * 100.0,
                2,
            )
            stripped_arith_exp = round(
                ((mir_disasm["boolean_arith_instructions"] - base_disasm["boolean_arith_instructions"])
                 / max(base_disasm["boolean_arith_instructions"], 1)) * 100.0,
                2,
            )

            records.append(
                {
                    "kernel": src.name,
                    "category": cat,
                    "behaviour_preserved": base_out == mir_out,
                    "baseline_size_bytes": base_bin.stat().st_size,
                    "mirage_size_bytes": mir_bin.stat().st_size,
                    "stripped_re_metrics": {
                        "instruction_expansion_pct": stripped_insn_exp,
                        "bool_arith_expansion_pct": stripped_arith_exp,
                    },
                    "ir_stages": {
                        "baseline_kernel": base_ir,
                        "mirage_kernel": mir_ir,
                        "post_opt_o3_recovery_kernel": rec_ir,
                        "ir_expansion_survival_ratio": ir_survival_ratio,
                        "expression_recovery_rate": expr_recovery_rate,
                        "cfg_simplification_rate": cfg_simplification_rate,
                    },
                    "disassembly": {
                        "baseline": base_disasm,
                        "mirage": mir_disasm,
                    },
                    "_base_vec": _kernel_feature_vector(base_ir),
                    "_mir_vec": _kernel_feature_vector(mir_ir),
                    "_rec_vec": _kernel_feature_vector(rec_ir),
                }
            )

    classifiers = {
        "nearest_centroid": _predict_nearest_centroid,
        "knn_k3": _predict_knn,
        "gaussian_nb": _predict_gaussian_nb,
    }
    summary_models: dict[str, Any] = {}
    n = len(records)

    for model_name, fn in classifiers.items():
        b_ok = m_ok = r_ok = 0
        for i, rec in enumerate(records):
            train_base = [(r["category"], r["_base_vec"]) for j, r in enumerate(records) if j != i]
            if fn(train_base, rec["_base_vec"]) == rec["category"]:
                b_ok += 1
            if fn(train_base, rec["_mir_vec"]) == rec["category"]:
                m_ok += 1
            if fn(train_base, rec["_rec_vec"]) == rec["category"]:
                r_ok += 1
        summary_models[model_name] = {
            "baseline_accuracy": round(b_ok / max(n, 1), 3),
            "post_mirage_accuracy": round(m_ok / max(n, 1), 3),
            "post_opt_o3_accuracy": round(r_ok / max(n, 1), 3),
            "accuracy_drop_pp": round(((b_ok - m_ok) / max(n, 1)) * 100.0, 1),
        }

    for rec in records:
        del rec["_base_vec"]
        del rec["_mir_vec"]
        del rec["_rec_vec"]

    avg_survival = round(sum(r["ir_stages"]["ir_expansion_survival_ratio"] for r in records) / max(n, 1), 3)
    avg_expr_recovery = round(sum(r["ir_stages"]["expression_recovery_rate"] for r in records) / max(n, 1), 3)
    avg_cfg_simplification = round(sum(r["ir_stages"]["cfg_simplification_rate"] for r in records) / max(n, 1), 3)
    avg_stripped_insn_exp = round(sum(r["stripped_re_metrics"]["instruction_expansion_pct"] for r in records) / max(n, 1), 2)
    avg_stripped_arith_exp = round(sum(r["stripped_re_metrics"]["bool_arith_expansion_pct"] for r in records) / max(n, 1), 2)
    nc = summary_models["nearest_centroid"]
    return {
        "evaluation": "MirageCC v0.9 Multi-Classifier, Stripped-Binary & De-obfuscation Evaluation",
        "corpus_size": n,
        "all_behaviours_preserved": all(r["behaviour_preserved"] for r in records),
        "baseline_classifier_accuracy": nc["baseline_accuracy"],
        "post_mirage_classifier_accuracy": nc["post_mirage_accuracy"],
        "post_opt_o3_classifier_accuracy": nc["post_opt_o3_accuracy"],
        "classifier_accuracy_drop": round(nc["baseline_accuracy"] - nc["post_mirage_accuracy"], 3),
        "classifier_models": summary_models,
        "avg_post_o3_ir_survival_ratio": avg_survival,
        "avg_expression_recovery_rate": avg_expr_recovery,
        "avg_cfg_simplification_rate": avg_cfg_simplification,
        "avg_stripped_binary_instruction_expansion_pct": avg_stripped_insn_exp,
        "avg_stripped_binary_bool_arith_expansion_pct": avg_stripped_arith_exp,
        "methodology_note": (
            "Evaluates 40 labeled C kernels across 4 categories (algo, auth, cipher, hash) with 3 independent "
            "leave-one-out classifiers (NearestCentroid, kNN-3, GaussianNB), LLVM opt -O3 expression/CFG "
            "recovery workflows, and stripped-symbol (-s) ELF disassembly expansion. Caveat: accuracy shifts "
            "on structural IR classifiers demonstrate feature-distribution shift, not resistance against human "
            "analysts, interactive decompilers (Ghidra/IDA), or AI reverse-engineering agents."
        ),
        "kernels": records,
    }


if __name__ == "__main__":
    print(json.dumps(evaluate_corpus(), indent=2))
