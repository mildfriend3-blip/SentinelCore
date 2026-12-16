"""Independent MirageCC evaluation: LLVM opt -O3 re-simplification & 12-kernel baseline classifier."""

from __future__ import annotations

import json
import math
import re
import subprocess
import sys
import tempfile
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
    insns = 0
    bbs = 0
    add_sub = 0
    bitwise = 0
    branches = 0
    cmps = 0
    mem_ops = 0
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
    stds = []
    for d in range(dim):
        var = sum((v[d] - means[d]) ** 2 for v in vecs) / len(vecs)
        stds.append(math.sqrt(var) or 1.0)
    return means, stds


def _norm(v: list[float], means: list[float], stds: list[float]) -> list[float]:
    return [(v[i] - means[i]) / stds[i] for i in range(len(v))]


def _predict_nearest_centroid(
    train_items: list[tuple[str, list[float]]],
    test_vec: list[float],
) -> str:
    means, stds = _zscore_stats([v for _, v in train_items])
    by_cat: dict[str, list[list[float]]] = {}
    for cat, vec in train_items:
        by_cat.setdefault(cat, []).append(_norm(vec, means, stds))
    target = _norm(test_vec, means, stds)

    best_cat = ""
    best_dist = float("inf")
    for cat, vecs in by_cat.items():
        dim = len(target)
        centroid = [sum(v[d] for v in vecs) / len(vecs) for d in range(dim)]
        dist = sum((target[d] - centroid[d]) ** 2 for d in range(dim))
        if dist < best_dist:
            best_dist = dist
            best_cat = cat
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
                check=True,
            )
            # Evaluate whether LLVM's own -O3 optimizer collapses MirageCC's transformations
            subprocess.run(["opt", "-passes=default<O3>", "-S", str(mir_ll), "-o", str(rec_ll)], check=True)

            subprocess.run(["clang", "-O2", str(src), "-o", str(base_bin)], check=True)
            subprocess.run(
                ["clang", "-O2", f"-fpass-plugin={PLUGIN_PATH}", str(src), "-o", str(mir_bin)],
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

            base_disasm = analyze_binary(base_bin)
            mir_disasm = analyze_binary(mir_bin)

            records.append(
                {
                    "kernel": src.name,
                    "category": cat,
                    "behaviour_preserved": base_out == mir_out,
                    "baseline_size_bytes": base_bin.stat().st_size,
                    "mirage_size_bytes": mir_bin.stat().st_size,
                    "ir_stages": {
                        "baseline_kernel": base_ir,
                        "mirage_kernel": mir_ir,
                        "post_opt_o3_recovery_kernel": rec_ir,
                        "ir_expansion_survival_ratio": ir_survival_ratio,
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

    base_correct = 0
    mir_correct = 0
    rec_correct = 0
    for i, rec in enumerate(records):
        train_base = [(r["category"], r["_base_vec"]) for j, r in enumerate(records) if j != i]
        pred_base = _predict_nearest_centroid(train_base, rec["_base_vec"])
        pred_mir = _predict_nearest_centroid(train_base, rec["_mir_vec"])
        pred_rec = _predict_nearest_centroid(train_base, rec["_rec_vec"])
        rec["baseline_classifier_pred"] = pred_base
        rec["mirage_classifier_pred"] = pred_mir
        rec["post_o3_classifier_pred"] = pred_rec
        if pred_base == rec["category"]:
            base_correct += 1
        if pred_mir == rec["category"]:
            mir_correct += 1
        if pred_rec == rec["category"]:
            rec_correct += 1

    for rec in records:
        del rec["_base_vec"]
        del rec["_mir_vec"]
        del rec["_rec_vec"]

    n = len(records)
    avg_survival = round(sum(r["ir_stages"]["ir_expansion_survival_ratio"] for r in records) / max(n, 1), 3)
    return {
        "evaluation": "MirageCC v0.4 De-obfuscation & Code-Understanding Baseline",
        "corpus_size": n,
        "all_behaviours_preserved": all(r["behaviour_preserved"] for r in records),
        "baseline_classifier_accuracy": round(base_correct / max(n, 1), 3),
        "post_mirage_classifier_accuracy": round(mir_correct / max(n, 1), 3),
        "post_opt_o3_classifier_accuracy": round(rec_correct / max(n, 1), 3),
        "classifier_accuracy_drop": round((base_correct - mir_correct) / max(n, 1), 3),
        "avg_post_o3_ir_survival_ratio": avg_survival,
        "methodology_note": (
            "Evaluates 12 labeled C kernels across 4 categories (algo, auth, cipher, hash): "
            "(1) functional equivalence after MirageCC, (2) IR expansion survival after LLVM opt -O3 "
            "re-optimization, and (3) leave-one-out structural nearest-centroid classifier accuracy "
            "on @kernel IR features before MirageCC, after MirageCC, and after opt -O3 recovery."
        ),
        "kernels": records,
    }


if __name__ == "__main__":
    print(json.dumps(evaluate_corpus(), indent=2))
