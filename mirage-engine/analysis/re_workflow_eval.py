"""Real reverse-engineering workflow evaluation for MirageCC:
1. Stripped-ELF (-s / --strip-all) native machine-code CFG & McCabe complexity recovery via llvm-objdump.
2. Literal constant / .rodata exposure audit on stripped binaries.
3. Structural SSA MBA & opaque-predicate pattern de-obfuscation solver after opt -O3.
4. Optional external decompiler hook (radare2 / rizin) when installed on host.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

MIRAGE_DIR = Path(__file__).resolve().parents[1]
PLUGIN_PATH = MIRAGE_DIR / "libMirageCC.so"
SAMPLES_DIR = MIRAGE_DIR / "benchmarks" / "samples"
CORPUS_DIR = MIRAGE_DIR / "benchmarks" / "corpus"

MAGIC_CONSTANTS: dict[str, list[str]] = {
    "crc_checksum.c": ["9e3779b9"],
    "license_verify.c": ["a5a55a5a", "13572468"],
    "xorshift_cipher.c": ["45d9f3b", "243f6a88", "a5a55a5a"],
    "quicksort_bench.c": ["cafebabe"],
    "sub_overflow_edge.c": ["55555555", "2aaaaaaa"],
}

OBJ_INSN_RE = re.compile(r"^\s*([0-9a-f]+):\s+(?:[0-9a-f]+\s+)+\s*([a-zA-Z0-9_.]+)(?:\s+(.*))?$")
HEX_ADDR_RE = re.compile(r"\b0x([0-9a-f]+)\b")
COND_BRANCHES = {
    "cbz", "cbnz", "tbz", "tbnz",
    "je", "jne", "jz", "jnz", "jg", "jge", "jl", "jle", "ja", "jae", "jb", "jbe", "js", "jns", "jo", "jno",
}
UNCOND_BRANCHES = {"b", "jmp", "br"}
RET_MNEMONICS = {"ret", "retq", "retn"}
CALL_MNEMONICS = {"bl", "blr", "call", "callq"}

SSA_BINOP_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.]+)\s*=\s*(add|sub|mul|xor|and|or|shl|lshr|ashr)\s+"
    r"(?:(?:nsw|nuw|exact|disjoint)\s+)*i\d+\s+([^,\s]+),\s*([^\s,]+)"
)
SSA_ICMP_RE = re.compile(
    r"^\s*(%[A-Za-z0-9_.]+)\s*=\s*icmp\s+(eq|ne|slt|sgt|sle|sge|ult|ugt|ule|uge)\s+\S+\s+([^,\s]+),\s*([^\s,]+)"
)


def _count_connected_components(n_nodes: int, edges: set[tuple[int, int]]) -> int:
    if n_nodes == 0:
        return 0
    adj: list[list[int]] = [[] for _ in range(n_nodes)]
    for u, v in edges:
        adj[u].append(v)
        adj[v].append(u)
    seen = [False] * n_nodes
    comps = 0
    for start in range(n_nodes):
        if seen[start]:
            continue
        comps += 1
        stack = [start]
        seen[start] = True
        while stack:
            cur = stack.pop()
            for nxt in adj[cur]:
                if not seen[nxt]:
                    seen[nxt] = True
                    stack.append(nxt)
    return comps


def analyze_stripped_native_cfg(obj_or_bin: Path) -> dict[str, Any]:
    """Reconstruct basic-block CFG and McCabe complexity directly from stripped machine disassembly."""
    objdump = shutil.which("llvm-objdump") or shutil.which("objdump")
    if not objdump:
        return {"instructions": 0, "basic_blocks": 0, "cfg_edges": 0, "cyclomatic_complexity": 0}

    proc = subprocess.run([objdump, "-d", str(obj_or_bin)], capture_output=True, text=True, check=False)
    insns: list[tuple[int, str, str]] = []
    for ln in proc.stdout.splitlines():
        m = OBJ_INSN_RE.match(ln)
        if m:
            addr = int(m.group(1), 16)
            mnem = m.group(2).lower()
            ops = (m.group(3) or "").split("//")[0].split("#")[0].strip().lower()
            insns.append((addr, mnem, ops))

    if not insns:
        return {"instructions": 0, "basic_blocks": 0, "cfg_edges": 0, "cyclomatic_complexity": 0}

    addr_to_idx = {addr: idx for idx, (addr, _, _) in enumerate(insns)}
    leaders: set[int] = {0}
    cond_indices: set[int] = set()
    uncond_targets: dict[int, int] = {}
    cond_targets: dict[int, int] = {}
    call_count = 0

    for idx, (_addr, mnem, ops) in enumerate(insns):
        is_cond = mnem in COND_BRANCHES or mnem.startswith("b.")
        is_uncond = mnem in UNCOND_BRANCHES
        is_ret = mnem in RET_MNEMONICS
        if mnem in CALL_MNEMONICS:
            call_count += 1

        if is_cond or is_uncond:
            target_idx = None
            matches = HEX_ADDR_RE.findall(ops)
            if matches:
                t_addr = int(matches[-1], 16)
                target_idx = addr_to_idx.get(t_addr)
            if target_idx is not None:
                leaders.add(target_idx)
                if is_cond:
                    cond_targets[idx] = target_idx
                else:
                    uncond_targets[idx] = target_idx
            if is_cond:
                cond_indices.add(idx)
            if idx + 1 < len(insns):
                leaders.add(idx + 1)
        elif is_ret and idx + 1 < len(insns):
            leaders.add(idx + 1)

    sorted_leaders = sorted(leaders)
    bb_for_insn: dict[int, int] = {}
    for bb_id, start_idx in enumerate(sorted_leaders):
        end_idx = sorted_leaders[bb_id + 1] if bb_id + 1 < len(sorted_leaders) else len(insns)
        for i in range(start_idx, end_idx):
            bb_for_insn[i] = bb_id

    edges: set[tuple[int, int]] = set()
    for bb_id, start_idx in enumerate(sorted_leaders):
        end_idx = (sorted_leaders[bb_id + 1] if bb_id + 1 < len(sorted_leaders) else len(insns)) - 1
        _addr, mnem, _ops = insns[end_idx]
        if end_idx in uncond_targets:
            edges.add((bb_id, bb_for_insn[uncond_targets[end_idx]]))
        elif end_idx in cond_indices:
            if end_idx in cond_targets:
                edges.add((bb_id, bb_for_insn[cond_targets[end_idx]]))
            if end_idx + 1 < len(insns):
                edges.add((bb_id, bb_for_insn[end_idx + 1]))
        elif mnem not in RET_MNEMONICS and mnem not in UNCOND_BRANCHES:
            if end_idx + 1 < len(insns):
                edges.add((bb_id, bb_for_insn[end_idx + 1]))

    n_bbs = len(sorted_leaders)
    n_edges = len(edges)
    n_comps = _count_connected_components(n_bbs, edges)
    cyclomatic = max(n_comps, n_edges - n_bbs + 2 * n_comps)
    return {
        "instructions": len(insns),
        "basic_blocks": n_bbs,
        "cfg_edges": n_edges,
        "components": n_comps,
        "cyclomatic_complexity": cyclomatic,
        "call_sites": call_count,
    }


def _strip_object(c_src: Path, out_obj: Path, plugin: Path | None = None) -> None:
    cmd = ["clang", "-O2", "-c"]
    if plugin is not None:
        cmd.append(f"-fpass-plugin={plugin}")
    cmd.extend([str(c_src), "-o", str(out_obj)])
    subprocess.run(cmd, check=True)
    strip_tool = shutil.which("llvm-strip") or shutil.which("strip")
    if strip_tool:
        subprocess.run([strip_tool, "--strip-all", str(out_obj)], check=True)


def run_pattern_deobfuscation_oracle(ir_text: str) -> dict[str, Any]:
    """Static structural SSA pattern oracle (does NOT rely on LLVM instruction symbol names).

    Detects:
      - Add MBA: add(xor(a,b), shl(and(a,b), 1))
      - Xor MBA: sub(or(a,b), and(a,b))
      - Sub MBA: sub(and(a, xor(b, -1)), and(xor(a, -1), b))
      - Even-product opaque predicate: icmp eq(and(mul(v, add(v, 1)), 1), 0)
    """
    defs: dict[str, tuple[str, str, str]] = {}
    icmps: list[tuple[str, str, str, str]] = []
    for ln in ir_text.splitlines():
        m = SSA_BINOP_RE.match(ln)
        if m:
            defs[m.group(1)] = (m.group(2), m.group(3), m.group(4))
            continue
        im = SSA_ICMP_RE.match(ln)
        if im:
            icmps.append((im.group(1), im.group(2), im.group(3), im.group(4)))

    def _pair(a: str, b: str) -> tuple[str, str]:
        return (a, b) if a <= b else (b, a)

    def _is_not(reg: str) -> str | None:
        node = defs.get(reg)
        if not node or node[0] != "xor":
            return None
        if node[1] == "-1":
            return node[2]
        if node[2] == "-1":
            return node[1]
        return None

    cracked_add = 0
    cracked_xor = 0
    cracked_sub = 0
    cracked_opaque = 0

    for _reg, (op, lhs, rhs) in defs.items():
        if op == "add":
            l_node, r_node = defs.get(lhs), defs.get(rhs)
            for xor_cand, shl_cand in ((l_node, r_node), (r_node, l_node)):
                if xor_cand and xor_cand[0] == "xor" and shl_cand and shl_cand[0] == "shl" and shl_cand[2] == "1":
                    and_node = defs.get(shl_cand[1])
                    if and_node and and_node[0] == "and" and _pair(xor_cand[1], xor_cand[2]) == _pair(and_node[1], and_node[2]):
                        cracked_add += 1
                        break
        elif op == "sub":
            l_node, r_node = defs.get(lhs), defs.get(rhs)
            if l_node and l_node[0] == "or" and r_node and r_node[0] == "and":
                if _pair(l_node[1], l_node[2]) == _pair(r_node[1], r_node[2]):
                    cracked_xor += 1
                    continue
            if l_node and l_node[0] == "and" and r_node and r_node[0] == "and":
                a_cand = l_node[1] if _is_not(l_node[2]) else (l_node[2] if _is_not(l_node[1]) else None)
                b_cand = _is_not(l_node[2]) or _is_not(l_node[1])
                na_cand = _is_not(r_node[1]) or _is_not(r_node[2])
                b2_cand = r_node[2] if _is_not(r_node[1]) else (r_node[1] if _is_not(r_node[2]) else None)
                if a_cand and b_cand and na_cand == a_cand and b2_cand == b_cand:
                    cracked_sub += 1

    for _reg, pred, lhs, rhs in icmps:
        if pred == "eq" and rhs == "0":
            and_node = defs.get(lhs)
            if and_node and and_node[0] == "and" and "1" in (and_node[1], and_node[2]):
                mul_ref = and_node[1] if and_node[2] == "1" else and_node[2]
                mul_node = defs.get(mul_ref)
                if mul_node and mul_node[0] == "mul":
                    a_n, b_n = defs.get(mul_node[1]), defs.get(mul_node[2])
                    if (b_n and b_n[0] == "add" and "1" in (b_n[1], b_n[2]) and mul_node[1] in (b_n[1], b_n[2])) or (
                        a_n and a_n[0] == "add" and "1" in (a_n[1], a_n[2]) and mul_node[2] in (a_n[1], a_n[2])
                    ):
                        cracked_opaque += 1

    return {
        "cracked_mba_add": cracked_add,
        "cracked_mba_xor": cracked_xor,
        "cracked_mba_sub": cracked_sub,
        "cracked_opaque_predicates": cracked_opaque,
        "total_cracked": cracked_add + cracked_xor + cracked_sub + cracked_opaque,
    }


def _extract_hex_constants(c_src: Path) -> list[str]:
    txt = c_src.read_text(encoding="utf-8", errors="ignore")
    found = re.findall(r"\b0x([0-9a-fA-F]{4,8})[uUlL]*\b", txt)
    seen: list[str] = []
    for h in found:
        norm = h.lower()
        if norm not in seen:
            seen.append(norm)
    return seen


def _audit_constant_leakage(binary: Path, expected_constants: list[str]) -> dict[str, Any]:
    objdump = shutil.which("llvm-objdump") or shutil.which("objdump")
    disasm_text = ""
    if objdump:
        disasm_text = subprocess.run([objdump, "-d", str(binary)], capture_output=True, text=True, check=False).stdout.lower()
    raw_bytes = binary.read_bytes()
    recovered = []
    for c in expected_constants:
        val = int(c, 16)
        le = val.to_bytes(4, byteorder="little")
        # Also detect split 16-bit MOVZ/MOVK halves on AArch64 or raw literal in disassembly
        hi16 = f"{(val >> 16) & 0xffff:x}"
        lo16 = f"{val & 0xffff:x}"
        if c.lower() in disasm_text or le in raw_bytes or (hi16 != "0" and f"#{'' if hi16 == '0' else '0x' + hi16}" in disasm_text and f"0x{lo16}" in disasm_text):
            recovered.append(c)
    return {
        "total": len(expected_constants),
        "recovered": len(recovered),
        "exposure_rate": round(len(recovered) / len(expected_constants), 3) if expected_constants else None,
    }


def _run_z3_smt_mba_probe() -> dict[str, Any]:
    """Use Microsoft Z3 SMT solver (when installed) to check algebraic invertibility of MirageCC rules."""
    try:
        import z3  # type: ignore
    except ImportError:
        return {"engine": "z3-solver", "available": False, "status": "not_installed_on_host"}

    a, b, v = z3.BitVecs("a b v", 32)
    checks = {
        "mba_add": ((a ^ b) + ((a & b) << 1)) != (a + b),
        "mba_xor": ((a | b) - (a & b)) != (a ^ b),
        "mba_sub": ((a & ~b) - (~a & b)) != (a - b),
        "opaque_even_product": (((v * (v + 1)) & 1) != 0),
    }
    results = {}
    proven = 0
    for name, neg_claim in checks.items():
        s = z3.Solver()
        s.add(neg_claim)
        res = s.check()
        eq_ok = res == z3.unsat
        if eq_ok:
            proven += 1
        results[name] = "unsat_no_counterexample" if eq_ok else str(res)
    return {
        "engine": f"z3 {z3.get_version_string()}",
        "available": True,
        "status": "executed",
        "identities_proven_invertible": proven,
        "identities_tested": len(checks),
        "proofs": results,
    }


def _probe_external_decompiler_sample(base_bin: Path, mir_bin: Path) -> dict[str, Any]:
    r2 = shutil.which("r2") or shutil.which("rizin")
    if not r2:
        return {"engine": "radare2/rizin", "available": False, "status": "not_installed_on_host"}
    out: dict[str, Any] = {}
    for label, p in (("baseline", base_bin), ("mirage", mir_bin)):
        aflj = subprocess.run([r2, "-q", "-e", "scr.color=0", "-c", "aaa; aflj", str(p)], capture_output=True, text=True, check=False)
        pdc = subprocess.run([r2, "-q", "-e", "scr.color=0", "-c", "aaa; s main; pdc", str(p)], capture_output=True, text=True, check=False)
        agj = subprocess.run([r2, "-q", "-e", "scr.color=0", "-c", "aaa; s main; agj", str(p)], capture_output=True, text=True, check=False)
        pdc_lines = [ln for ln in pdc.stdout.splitlines() if ln.strip()]
        gotos = sum(1 for ln in pdc_lines if "goto " in ln)
        agj_blocks = 0
        agj_cc = 0
        if agj.stdout.strip().startswith("["):
            parsed = json.loads(agj.stdout)
            if parsed and isinstance(parsed[0], dict):
                blocks = parsed[0].get("blocks", [])
                agj_blocks = len(blocks)
                agj_edges = sum(int(bool(b.get("jump") is not None)) + int(bool(b.get("fail") is not None)) for b in blocks)
                agj_cc = max(1, agj_edges - agj_blocks + 2) if agj_blocks else 0
        aflj_funcs = len(json.loads(aflj.stdout)) if aflj.stdout.strip().startswith("[") else 0
        out[label] = {
            "recovered_functions": aflj_funcs,
            "main_agj_blocks": agj_blocks,
            "main_agj_cyclomatic": agj_cc,
            "main_pdc_lines": len(pdc_lines),
            "main_pdc_gotos": gotos,
        }
    b_pdc = max(out["baseline"]["main_pdc_lines"], 1)
    b_blk = max(out["baseline"]["main_agj_blocks"], 1)
    ver_proc = subprocess.run([r2, "-version"], capture_output=True, text=True, check=False)
    ver = ver_proc.stdout.splitlines()[0].strip() if ver_proc.stdout else Path(r2).name
    return {
        "engine": ver,
        "available": True,
        "status": "executed",
        "pdc_line_expansion_pct": round(((out["mirage"]["main_pdc_lines"] - b_pdc) / b_pdc) * 100.0, 2),
        "agj_block_expansion_pct": round(((out["mirage"]["main_agj_blocks"] - b_blk) / b_blk) * 100.0, 2),
        **out,
    }


def evaluate_re_workflows() -> dict[str, Any]:
    """Run 40-kernel stripped-ELF CFG recovery, 40-kernel constant audit, MBA oracle, Z3 & r2 checks."""
    if not PLUGIN_PATH.exists():
        subprocess.run(["make"], cwd=MIRAGE_DIR, check=True)

    corpus_cfg_rows: list[dict[str, Any]] = []
    corpus_const_rows: list[dict[str, Any]] = []
    oracle_rows: list[dict[str, Any]] = []
    sample_re_rows: list[dict[str, Any]] = []
    ext_decompiler_reports: list[dict[str, Any]] = []
    ext_probe_meta: dict[str, Any] = {"engine": "radare2/rizin", "available": False, "status": "not_installed_on_host"}

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)

        for src in sorted(CORPUS_DIR.glob("*.c")):
            base_obj = tmp_dir / f"{src.stem}_base.o"
            mir_obj = tmp_dir / f"{src.stem}_mir.o"
            _strip_object(src, base_obj, plugin=None)
            _strip_object(src, mir_obj, plugin=PLUGIN_PATH)

            b_cfg = analyze_stripped_native_cfg(base_obj)
            m_cfg = analyze_stripped_native_cfg(mir_obj)
            corpus_cfg_rows.append(
                {
                    "kernel": src.name,
                    "baseline_native": b_cfg,
                    "mirage_native": m_cfg,
                    "native_bb_expansion_pct": round(
                        ((m_cfg["basic_blocks"] - b_cfg["basic_blocks"]) / max(b_cfg["basic_blocks"], 1)) * 100.0,
                        2,
                    ),
                    "native_cyclomatic_delta": m_cfg["cyclomatic_complexity"] - b_cfg["cyclomatic_complexity"],
                }
            )

            hex_consts = _extract_hex_constants(src)
            const_info = _audit_constant_leakage(mir_obj, hex_consts)
            corpus_const_rows.append({"kernel": src.name, **const_info})

            base_ll = tmp_dir / f"{src.stem}_base.ll"
            mir_ll = tmp_dir / f"{src.stem}_mir.ll"
            rec_ll = tmp_dir / f"{src.stem}_rec.ll"
            subprocess.run(["clang", "-O2", "-S", "-emit-llvm", str(src), "-o", str(base_ll)], check=True)
            subprocess.run(
                ["opt", f"-load-pass-plugin={PLUGIN_PATH}", "-passes=mirage-cc", "-S", str(base_ll), "-o", str(mir_ll)],
                check=True,
            )
            subprocess.run(["opt", "-passes=default<O3>", "-S", str(mir_ll), "-o", str(rec_ll)], check=True)

            mir_text = mir_ll.read_text(encoding="utf-8")
            rec_text = rec_ll.read_text(encoding="utf-8")
            mir_cracked = run_pattern_deobfuscation_oracle(mir_text)
            rec_cracked = run_pattern_deobfuscation_oracle(rec_text)
            oracle_rows.append(
                {
                    "kernel": src.name,
                    "pre_o3_pattern_hits": mir_cracked["total_cracked"],
                    "post_o3_residual_pattern_hits": rec_cracked["total_cracked"],
                    "breakdown_pre_o3": mir_cracked,
                    "breakdown_post_o3": rec_cracked,
                }
            )

        for src in sorted(SAMPLES_DIR.glob("*.c")):
            base_bin = tmp_dir / f"{src.stem}_sbase"
            mir_bin = tmp_dir / f"{src.stem}_smir"
            subprocess.run(["clang", "-O2", "-s", str(src), "-o", str(base_bin)], check=True)
            subprocess.run(
                ["clang", "-O2", "-s", f"-fpass-plugin={PLUGIN_PATH}", str(src), "-o", str(mir_bin)],
                check=True,
            )
            b_cfg = analyze_stripped_native_cfg(base_bin)
            m_cfg = analyze_stripped_native_cfg(mir_bin)
            consts = MAGIC_CONSTANTS.get(src.name) or _extract_hex_constants(src)
            const_info = _audit_constant_leakage(mir_bin, consts)
            de_probe = _probe_external_decompiler_sample(base_bin, mir_bin)
            if de_probe.get("available"):
                ext_probe_meta = {
                    "engine": de_probe["engine"],
                    "available": True,
                    "status": "executed",
                }
                ext_decompiler_reports.append({"sample": src.name, **de_probe})
            sample_re_rows.append(
                {
                    "sample": src.name,
                    "stripped_exe_baseline_cfg": b_cfg,
                    "stripped_exe_mirage_cfg": m_cfg,
                    "constant_exposure": const_info,
                }
            )

    n_k = max(len(corpus_cfg_rows), 1)
    avg_bb_exp = round(sum(r["native_bb_expansion_pct"] for r in corpus_cfg_rows) / n_k, 2)
    avg_cyclo_delta = round(sum(r["native_cyclomatic_delta"] for r in corpus_cfg_rows) / n_k, 2)
    total_pre_o3_hits = sum(r["pre_o3_pattern_hits"] for r in oracle_rows)
    total_post_o3_hits = sum(r["post_o3_residual_pattern_hits"] for r in oracle_rows)

    kernels_with_consts = [r for r in corpus_const_rows if r["total"] > 0]
    total_corpus_consts = sum(r["total"] for r in corpus_const_rows)
    rec_corpus_consts = sum(r["recovered"] for r in corpus_const_rows)
    corpus_const_rate = round(rec_corpus_consts / max(total_corpus_consts, 1), 3) if total_corpus_consts else 0.0

    avg_sample_const_exposure = round(
        sum((r["constant_exposure"]["exposure_rate"] or 0.0) for r in sample_re_rows) / max(len(sample_re_rows), 1),
        3,
    )

    if ext_decompiler_reports:
        ext_summary: dict[str, Any] = {
            **ext_probe_meta,
            "samples_evaluated": len(ext_decompiler_reports),
            "avg_pdc_line_expansion_pct": round(
                sum(r["pdc_line_expansion_pct"] for r in ext_decompiler_reports) / len(ext_decompiler_reports), 2
            ),
            "avg_agj_block_expansion_pct": round(
                sum(r["agj_block_expansion_pct"] for r in ext_decompiler_reports) / len(ext_decompiler_reports), 2
            ),
            "samples": ext_decompiler_reports,
        }
    else:
        ext_summary = ext_probe_meta

    return {
        "evaluation": "MirageCC v1.0 Reverse-Engineering Workflow & De-obfuscation Oracle",
        "corpus_size": len(corpus_cfg_rows),
        "native_stripped_cfg_summary": {
            "avg_stripped_object_bb_expansion_pct": avg_bb_exp,
            "avg_stripped_object_cyclomatic_delta": avg_cyclo_delta,
        },
        "mba_pattern_oracle_summary": {
            "pre_o3_matched_mba_and_opaque_patterns": total_pre_o3_hits,
            "post_o3_residual_matched_patterns": total_post_o3_hits,
            "honest_finding": (
                "Single-layer algebraic MBA identities and (v*(v+1))&1 opaque predicates are structurally "
                "recognizable in SSA IR by a rule-based pattern matcher, demonstrating why multi-round "
                "composite MBA & constant blinding are needed before making anti-decompiler claims."
            ),
        },
        "z3_smt_oracle": _run_z3_smt_mba_probe(),
        "corpus_constant_exposure_summary": {
            "kernels_audited": len(corpus_const_rows),
            "kernels_with_hex_literals": len(kernels_with_consts),
            "total_constants_found": total_corpus_consts,
            "recovered_from_stripped_objects": rec_corpus_consts,
            "corpus_constant_exposure_rate": corpus_const_rate,
        },
        "stripped_executable_constant_exposure": {
            "avg_magic_constant_exposure_rate": avg_sample_const_exposure,
            "samples": sample_re_rows,
        },
        "external_decompiler_probe": ext_summary,
        "corpus_native_cfg": corpus_cfg_rows,
        "corpus_constants": corpus_const_rows,
        "corpus_pattern_oracle": oracle_rows,
    }


if __name__ == "__main__":
    print(json.dumps(evaluate_re_workflows(), indent=2))