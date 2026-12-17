"""Alive2-style formal LLVM IR translation validation using Z3 BitVec SMT semantics.

Checks refinement: for every path in a loop-free integer LLVM IR function pair (src, tgt),
    src_defined(args) => (tgt_defined(args) AND src_ret(args) == tgt_ret(args))
including poison semantics (nsw/nuw/exact), constant blinding (alloca + volatile load/store),
opaque predicate dead-branch elimination, phi/switch/select/icmp lowering, and MBA identities.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


class SolverTimeoutError(RuntimeError):
    """Raised when an SMT solver query returns unknown instead of sat/unsat."""

FN_HEADER_RE = re.compile(r"^define\b[^@]*(@[A-Za-z0-9_.$]+)\((.*)$")
BINOP_RE = re.compile(
    r"^(%[A-Za-z0-9_.]+)\s*=\s*(add|sub|mul|xor|and|or|shl|lshr|ashr|urem|udiv)\s+(.+?)\s+i(\d+)\s+([^,\s]+),\s*([^\s,]+)"
)
BINOP_PLAIN_RE = re.compile(
    r"^(%[A-Za-z0-9_.]+)\s*=\s*(add|sub|mul|xor|and|or|shl|lshr|ashr|urem|udiv)\s+i(\d+)\s+([^,\s]+),\s*([^\s,]+)"
)
CAST_RE = re.compile(
    r"^(%[A-Za-z0-9_.]+)\s*=\s*(trunc|zext|sext)\s+(?:nneg\s+)?i(\d+)\s+([^\s,]+)\s+to\s+i(\d+)"
)
ICMP_RE = re.compile(
    r"^(%[A-Za-z0-9_.]+)\s*=\s*icmp\s+(?:samesign\s+)?(eq|ne|slt|sgt|sle|sge|ult|ugt|ule|uge)\s+i(\d+)\s+([^,\s]+),\s*([^\s,]+)"
)
SELECT_RE = re.compile(
    r"^(%[A-Za-z0-9_.]+)\s*=\s*select\s+i1\s+([^,\s]+),\s+i(\d+)\s+([^,\s]+),\s+i\d+\s+([^\s,]+)"
)
ALLOCA_RE = re.compile(r"^(%[A-Za-z0-9_.]+)\s*=\s*alloca\s+\S+")
STORE_RE = re.compile(r"^store\s+(?:volatile\s+)?i(\d+)\s+([^,\s]+),\s+ptr\s+([^\s,]+)")
LOAD_RE = re.compile(r"^(%[A-Za-z0-9_.]+)\s*=\s*load\s+(?:volatile\s+)?i(\d+),\s+ptr\s+([^\s,]+)")
PHI_RE = re.compile(r"^(%[A-Za-z0-9_.]+)\s*=\s*phi\s+i(\d+)\s+(.+)$")
BR_COND_RE = re.compile(r"^br\s+i1\s+([^,\s]+),\s+label\s+(%[A-Za-z0-9_.]+),\s+label\s+(%[A-Za-z0-9_.]+)")
BR_UNCOND_RE = re.compile(r"^br\s+label\s+(%[A-Za-z0-9_.]+)")
RET_RE = re.compile(r"^ret\s+i(\d+)\s+([^\s,]+)")


@dataclass(frozen=True)
class BasicBlock:
    label: str
    instructions: list[str]


def extract_function_names(ir_text: str) -> list[str]:
    names: list[str] = []
    for ln in ir_text.splitlines():
        m = FN_HEADER_RE.match(ln.strip())
        if m:
            names.append(m.group(1))
    return names


def extract_ir_function(ir_text: str, fn_name: str) -> str | None:
    lines = ir_text.splitlines()
    out: list[str] = []
    in_fn = False
    for ln in lines:
        s = ln.strip()
        if not in_fn and FN_HEADER_RE.match(s):
            m = FN_HEADER_RE.match(s)
            if m and m.group(1) == fn_name:
                in_fn = True
                out.append(ln)
                continue
        if in_fn:
            out.append(ln)
            if s == "}":
                return "\n".join(out)
    return None


def _split_top_level_args(param_str: str) -> list[str]:
    """Split LLVM parameter list on commas outside nested attribute parentheses (e.g. range(i32 0, 5000))."""
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in param_str:
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return [p for p in parts if p]


def _extract_param_str(header: str) -> str | None:
    """Extract balanced (...) parameter list after @fn_name even when range(...) attrs appear inside."""
    m = FN_HEADER_RE.match(header)
    if not m:
        return None
    at_pos = header.find(m.group(1))
    open_idx = header.find("(", at_pos + len(m.group(1)))
    if open_idx == -1:
        return None
    depth = 0
    for idx in range(open_idx, len(header)):
        ch = header[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return header[open_idx + 1 : idx]
    return None


def _parse_params(param_str: str, z3_mod: Any) -> tuple[dict[str, Any], list[Any], int, Any]:
    """Parse LLVM function parameter list and range(...) preconditions cleanly."""
    env: dict[str, Any] = {}
    arg_syms: list[Any] = []
    preconds: list[Any] = []
    idx = 0
    if not param_str.strip():
        return env, arg_syms, 0, z3_mod.BoolVal(True)
    for arg in _split_top_level_args(param_str):
        if arg == "...":
            continue
        m_bw = re.match(r"^i(\d+)\b", arg)
        if not m_bw:
            raise ValueError(f"Unsupported non-integer parameter: {arg}")
        bw = int(m_bw.group(1))
        sym = z3_mod.BitVec(f"arg_{idx}", bw)
        arg_syms.append(sym)
        m_rng = re.search(r"range\(i\d+\s+(-?\d+),\s*(-?\d+)\)", arg)
        if m_rng:
            lo = int(m_rng.group(1))
            hi = int(m_rng.group(2))
            span = (hi - lo) & ((1 << bw) - 1)
            if span != 0:
                preconds.append(z3_mod.ULT(sym - z3_mod.BitVecVal(lo, bw), z3_mod.BitVecVal(span, bw)))
        m_name = re.search(r"(%[A-Za-z0-9_.]+)$", arg)
        key = m_name.group(1) if m_name else f"%{idx}"
        env[key] = sym
        idx += 1
    init_def = z3_mod.And(*preconds) if len(preconds) > 1 else (preconds[0] if preconds else z3_mod.BoolVal(True))
    return env, arg_syms, idx, init_def


def _parse_basic_blocks(fn_ir: str, unnamed_entry_idx: int) -> tuple[str, dict[str, BasicBlock]]:
    """Split a function body into labeled basic blocks; handle switch multi-line syntax cleanly."""
    lines = fn_ir.splitlines()
    start_idx = next((idx for idx, l in enumerate(lines) if l.strip().startswith("define ")), 0)
    body_lines = lines[start_idx + 1 :]
    joined_lines: list[str] = []
    i = 0
    while i < len(body_lines):
        s = body_lines[i].split(";")[0].strip()
        if not s or s == "}":
            i += 1
            continue
        if s.startswith("switch ") and "[" in s and "]" not in s:
            buf = [s]
            i += 1
            while i < len(body_lines):
                nxt = body_lines[i].split(";")[0].strip()
                buf.append(nxt)
                i += 1
                if "]" in nxt:
                    break
            joined_lines.append(" ".join(buf))
            continue
        joined_lines.append(s)
        i += 1

    blocks: dict[str, list[str]] = {}
    current_label = ""
    first_label = ""
    for line in joined_lines:
        m_lbl = re.match(r"^([A-Za-z0-9_.]+):$", line)
        if m_lbl:
            lbl = f"%{m_lbl.group(1)}"
            current_label = lbl
            if not first_label:
                first_label = lbl
            blocks.setdefault(lbl, [])
            continue
        if not current_label:
            # Implicit LLVM entry block (unnamed) has ID %unnamed_entry_idx
            current_label = f"%{unnamed_entry_idx}"
            first_label = current_label
            blocks.setdefault(current_label, [])
        blocks[current_label].append(line)

    parsed = {lbl: BasicBlock(lbl, insns) for lbl, insns in blocks.items()}
    return first_label, parsed


def _check_binop_defined(
    op: str,
    flags: set[str],
    bw: int,
    a: Any,
    b: Any,
    z3_mod: Any,
) -> Any:
    """Compute Z3 predicate asserting no poison was generated by nsw/nuw/exact flags."""
    conds: list[Any] = []
    if op == "add":
        if "nsw" in flags:
            ext_a, ext_b = z3_mod.SignExt(1, a), z3_mod.SignExt(1, b)
            conds.append(ext_a + ext_b == z3_mod.SignExt(1, a + b))
        if "nuw" in flags:
            ext_a, ext_b = z3_mod.ZeroExt(1, a), z3_mod.ZeroExt(1, b)
            conds.append(ext_a + ext_b == z3_mod.ZeroExt(1, a + b))
    elif op == "sub":
        if "nsw" in flags:
            ext_a, ext_b = z3_mod.SignExt(1, a), z3_mod.SignExt(1, b)
            conds.append(ext_a - ext_b == z3_mod.SignExt(1, a - b))
        if "nuw" in flags:
            conds.append(z3_mod.UGE(a, b))
    elif op == "mul":
        if "nsw" in flags:
            ext_a, ext_b = z3_mod.SignExt(bw, a), z3_mod.SignExt(bw, b)
            conds.append(ext_a * ext_b == z3_mod.SignExt(bw, a * b))
        if "nuw" in flags:
            ext_a, ext_b = z3_mod.ZeroExt(bw, a), z3_mod.ZeroExt(bw, b)
            conds.append(ext_a * ext_b == z3_mod.ZeroExt(bw, a * b))
    elif op == "shl":
        # LLVM shl with shift >= bitwidth is poison regardless
        conds.append(z3_mod.ULT(b, z3_mod.BitVecVal(bw, bw)))
        res = a << b
        if "nsw" in flags:
            conds.append((res >> b) == a)
        if "nuw" in flags:
            conds.append(z3_mod.LShR(res, b) == a)
    elif op in ("lshr", "ashr"):
        conds.append(z3_mod.ULT(b, z3_mod.BitVecVal(bw, bw)))
        if "exact" in flags:
            shifted = z3_mod.LShR(a, b) if op == "lshr" else (a >> b)
            conds.append((shifted << b) == a)
    elif op in ("urem", "udiv"):
        conds.append(b != z3_mod.BitVecVal(0, bw))

    if not conds:
        return z3_mod.BoolVal(True)
    return z3_mod.And(*conds) if len(conds) > 1 else conds[0]


@dataclass
class PathOutcome:
    path_cond: Any
    defined_cond: Any
    ret_expr: Any


def _make_solver(z3_mod: Any, timeout_ms: int = 1200) -> Any:
    s = z3_mod.Solver()
    if hasattr(s, "set"):
        s.set("timeout", timeout_ms)
    return s


_AXIOM_CACHE: dict[tuple[int, int], bool] = {}


def _prove_mba_axioms(z3_mod: Any, bw: int) -> bool:
    """Verify the three local MBA rewrite axioms universally over BitVec(bw) with Z3."""
    if not hasattr(z3_mod, "get_version_string"):
        return False
    key = (id(z3_mod), bw)
    if key in _AXIOM_CACHE:
        return _AXIOM_CACHE[key]
    a, b = z3_mod.BitVec("ax_a", bw), z3_mod.BitVec("ax_b", bw)
    one = z3_mod.BitVecVal(1, bw)
    neg_one = z3_mod.BitVecVal(-1, bw)
    claims = [
        ((a ^ b) + ((a & b) << one)) != (a + b),
        ((a | b) - (a & b)) != (a ^ b),
        ((a & (b ^ neg_one)) - ((a ^ neg_one) & b)) != (a - b),
    ]
    ok = True
    for neg_c in claims:
        s = _make_solver(z3_mod, 1500)
        s.add(neg_c)
        if s.check() != z3_mod.unsat:
            ok = False
            break
    _AXIOM_CACHE[key] = ok
    return ok


def lift_function_to_z3(
    fn_ir: str,
    z3_mod: Any,
    shared_args: list[Any] | None = None,
    max_paths: int = 32,
    fold_verified_mba: bool = False,
) -> tuple[list[Any], list[PathOutcome]] | None:
    """Symbolically execute a loop-free LLVM IR integer function into Z3 PathOutcomes.

    Returns None when encountering unsupported instructions (loops, calls, dynamic ptr aliasing).
    """
    lines = [ln for ln in fn_ir.splitlines() if ln.strip() and not ln.strip().startswith(";")]
    header = lines[0].strip() if lines else ""
    param_str = _extract_param_str(header)
    if param_str is None:
        return None
    try:
        init_env, arg_syms, unnamed_entry_idx, init_def = _parse_params(param_str, z3_mod)
    except ValueError:
        return None

    if shared_args is not None:
        if len(shared_args) != len(arg_syms):
            return None
        remap = {id(old): new for old, new in zip(arg_syms, shared_args)}
        init_env = {k: remap.get(id(v), v) for k, v in init_env.items()}
        arg_syms = list(shared_args)
        # Re-extract range() preconditions bound to shared_args directly
        _, _, _, init_def = _parse_params(param_str, z3_mod)
        # Remap any fresh arg_syms created by _parse_params via name lookup in init_env
        if pre_env_map := {k: init_env[k] for k in init_env}:
            preconds_shared = []
            for idx_a, arg_txt in enumerate(_split_top_level_args(param_str)):
                m_rng = re.search(r"range\(i\d+\s+(-?\d+),\s*(-?\d+)\)", arg_txt)
                if m_rng and idx_a < len(arg_syms):
                    sym_s = arg_syms[idx_a]
                    bw_s = sym_s.size()
                    lo, hi = int(m_rng.group(1)), int(m_rng.group(2))
                    span = (hi - lo) & ((1 << bw_s) - 1)
                    if span != 0:
                        preconds_shared.append(z3_mod.ULT(sym_s - z3_mod.BitVecVal(lo, bw_s), z3_mod.BitVecVal(span, bw_s)))
            init_def = (
                z3_mod.And(*preconds_shared)
                if len(preconds_shared) > 1
                else (preconds_shared[0] if preconds_shared else z3_mod.BoolVal(True))
            )

    first_label, blocks = _parse_basic_blocks(fn_ir, unnamed_entry_idx)
    if not first_label or first_label not in blocks:
        return None

    outcomes: list[PathOutcome] = []
    fresh_id = 0

    def _strip_meta(insn: str) -> str:
        # Strip trailing debug/tbaa annotations like `, !dbg !12`
        return re.sub(r",\s*![A-Za-z0-9_.]+\s+!\d+", "", insn).strip()

    def _resolve_val(tok: str, bw: int, env: dict[str, Any]) -> Any:
        tok = tok.strip()
        if tok in env:
            val = env[tok]
            if val.size() != bw:
                raise ValueError(f"Bitwidth mismatch on {tok}: {val.size()} vs {bw}")
            return val
        if tok == "true":
            return z3_mod.BitVecVal(1, 1)
        if tok == "false":
            return z3_mod.BitVecVal(0, 1)
        if tok.startswith("%") or tok.startswith("@"):
            raise ValueError(f"Unbound symbol {tok}")
        return z3_mod.BitVecVal(int(tok, 0) if tok.startswith("0x") else int(tok), bw)

    def _is_feasible(cond: Any) -> bool:
        s = _make_solver(z3_mod, 1000)
        s.add(cond)
        res = s.check()
        if res == z3_mod.sat:
            return True
        if res == z3_mod.unsat:
            return False
        raise SolverTimeoutError(f"Branch feasibility returned {res}")

    def _exec_block(
        lbl: str,
        prev_lbl: str | None,
        visited: frozenset[str],
        path_cond: Any,
        def_cond: Any,
        env: dict[str, Any],
        mem: dict[str, Any],
        ssa_defs: dict[str, tuple[str, int, str, str, set[str]]],
    ) -> None:
        nonlocal fresh_id
        if len(outcomes) >= max_paths:
            raise ValueError("Path limit exceeded")
        if lbl in visited:
            raise ValueError(f"Cycle detected at {lbl} (loop verification out of scope)")
        if lbl not in blocks:
            raise ValueError(f"Missing block {lbl}")

        visited = visited | {lbl}
        env = dict(env)
        mem = dict(mem)
        ssa_defs = dict(ssa_defs)
        insns = blocks[lbl].instructions

        # First evaluate all PHI nodes simultaneously from incoming predecessor label
        non_phi_idx = 0
        phi_updates: dict[str, Any] = {}
        for idx, raw_insn in enumerate(insns):
            s = _strip_meta(raw_insn)
            m_phi = PHI_RE.match(s)
            if not m_phi:
                non_phi_idx = idx
                break
            dst, bw_s, arms_s = m_phi.groups()
            bw = int(bw_s)
            chosen = None
            for val_tok, arm_lbl in re.findall(r"\[\s*([^,\]]+)\s*,\s*(%[A-Za-z0-9_.]+)\s*\]", arms_s):
                if arm_lbl == prev_lbl:
                    chosen = _resolve_val(val_tok, bw, env)
                    break
            if chosen is None:
                raise ValueError(f"Missing phi edge from {prev_lbl} in {lbl}")
            phi_updates[dst] = chosen
        else:
            non_phi_idx = len(insns)
        env.update(phi_updates)

        for raw_insn in insns[non_phi_idx:]:
            s = _strip_meta(raw_insn)
            if not s or s.startswith("unreachable"):
                return
            if re.search(r"\bcall\b", s):
                raise ValueError(f"Unsupported call instruction: {s}")

            m_alloca = ALLOCA_RE.match(s)
            if m_alloca:
                ptr_name = m_alloca.group(1)
                fresh_id += 1
                mem[ptr_name] = z3_mod.BitVec(f"uninit_{fresh_id}", 64)
                continue

            m_store = STORE_RE.match(s)
            if m_store:
                bw = int(m_store.group(1))
                val = _resolve_val(m_store.group(2), bw, env)
                mem[m_store.group(3)] = val
                continue

            m_load = LOAD_RE.match(s)
            if m_load:
                dst, bw_s, ptr_name = m_load.groups()
                bw = int(bw_s)
                if ptr_name in mem and mem[ptr_name].size() == bw:
                    env[dst] = mem[ptr_name]
                else:
                    fresh_id += 1
                    env[dst] = z3_mod.BitVec(f"load_{fresh_id}", bw)
                continue

            m_bin = BINOP_RE.match(s)
            flags: set[str] = set()
            if m_bin:
                dst, op, flag_str, bw_s, a_tok, b_tok = m_bin.groups()
                flags = set(flag_str.split())
            else:
                m_bin2 = BINOP_PLAIN_RE.match(s)
                if m_bin2:
                    dst, op, bw_s, a_tok, b_tok = m_bin2.groups()
                else:
                    m_bin2 = None
            if m_bin or m_bin2:
                bw = int(bw_s)
                a, b = _resolve_val(a_tok, bw, env), _resolve_val(b_tok, bw, env)
                op_def = _check_binop_defined(op, flags, bw, a, b, z3_mod)
                def_cond = z3_mod.And(def_cond, z3_mod.Implies(path_cond, op_def))
                ssa_defs[dst] = (op, bw, a_tok.strip(), b_tok.strip(), flags)

                # Compositional optimization: fold poison-free exact MBA patterns after Z3 axiom proof
                folded_expr = None
                if fold_verified_mba and not flags and _prove_mba_axioms(z3_mod, bw):
                    da = ssa_defs.get(a_tok.strip())
                    db = ssa_defs.get(b_tok.strip())
                    if op == "add" and da and db:
                        # Handle both (xor + shl) and (shl + xor) argument orders
                        if db[0] == "xor" and da[0] == "shl":
                            da, db = db, da
                        if da[0] == "xor" and not da[4] and db[0] == "shl" and not db[4] and db[3] == "1":
                            d_and = ssa_defs.get(db[2])
                            if d_and and d_and[0] == "and" and not d_and[4]:
                                if {da[2], da[3]} == {d_and[2], d_and[3]}:
                                    folded_expr = _resolve_val(da[2], bw, env) + _resolve_val(da[3], bw, env)
                    elif op == "sub" and da and db and not da[4] and not db[4]:
                        if da[0] == "or" and db[0] == "and" and {da[2], da[3]} == {db[2], db[3]}:
                            folded_expr = _resolve_val(da[2], bw, env) ^ _resolve_val(da[3], bw, env)
                        elif da[0] == "and" and db[0] == "and":
                            # (x & (y ^ -1)) - ((x ^ -1) & y) == x - y
                            for x_cand in (da[2], da[3]):
                                not_y_tok = da[3] if x_cand == da[2] else da[2]
                                d_ny = ssa_defs.get(not_y_tok)
                                if d_ny and d_ny[0] == "xor" and not d_ny[4] and "-1" in (d_ny[2], d_ny[3]):
                                    y_cand = d_ny[3] if d_ny[2] == "-1" else d_ny[2]
                                    if y_cand in (db[2], db[3]):
                                        not_x_tok = db[3] if y_cand == db[2] else db[2]
                                        d_nx = ssa_defs.get(not_x_tok)
                                        if d_nx and d_nx[0] == "xor" and not d_nx[4] and {d_nx[2], d_nx[3]} == {x_cand, "-1"}:
                                            folded_expr = _resolve_val(x_cand, bw, env) - _resolve_val(y_cand, bw, env)
                                            break

                if folded_expr is not None:
                    env[dst] = folded_expr
                elif op == "add":
                    env[dst] = a + b
                elif op == "sub":
                    env[dst] = a - b
                elif op == "mul":
                    env[dst] = a * b
                elif op == "xor":
                    env[dst] = a ^ b
                elif op == "and":
                    env[dst] = a & b
                elif op == "or":
                    env[dst] = a | b
                elif op == "shl":
                    env[dst] = a << b
                elif op == "lshr":
                    env[dst] = z3_mod.LShR(a, b)
                elif op == "ashr":
                    env[dst] = a >> b
                elif op == "urem":
                    env[dst] = z3_mod.URem(a, b)
                elif op == "udiv":
                    env[dst] = z3_mod.UDiv(a, b)
                continue

            m_cast = CAST_RE.match(s)
            if m_cast:
                dst, op, src_bw_s, src_tok, dst_bw_s = m_cast.groups()
                src_bw, dst_bw = int(src_bw_s), int(dst_bw_s)
                src = _resolve_val(src_tok, src_bw, env)
                if op == "trunc":
                    env[dst] = z3_mod.Extract(dst_bw - 1, 0, src)
                elif op == "zext":
                    env[dst] = z3_mod.ZeroExt(dst_bw - src_bw, src)
                elif op == "sext":
                    env[dst] = z3_mod.SignExt(dst_bw - src_bw, src)
                continue

            m_icmp = ICMP_RE.match(s)
            if m_icmp:
                dst, pred, bw_s, a_tok, b_tok = m_icmp.groups()
                bw = int(bw_s)
                a, b = _resolve_val(a_tok, bw, env), _resolve_val(b_tok, bw, env)
                cmp_map = {
                    "eq": a == b,
                    "ne": a != b,
                    "slt": a < b,
                    "sgt": a > b,
                    "sle": a <= b,
                    "sge": a >= b,
                    "ult": z3_mod.ULT(a, b),
                    "ugt": z3_mod.UGT(a, b),
                    "ule": z3_mod.ULE(a, b),
                    "uge": z3_mod.UGE(a, b),
                }
                env[dst] = z3_mod.If(cmp_map[pred], z3_mod.BitVecVal(1, 1), z3_mod.BitVecVal(0, 1))
                continue

            m_sel = SELECT_RE.match(s)
            if m_sel:
                dst, c_tok, bw_s, t_tok, f_tok = m_sel.groups()
                bw = int(bw_s)
                cond = _resolve_val(c_tok, 1, env)
                tv = _resolve_val(t_tok, bw, env)
                fv = _resolve_val(f_tok, bw, env)
                env[dst] = z3_mod.If(cond == z3_mod.BitVecVal(1, 1), tv, fv)
                continue

            m_br_c = BR_COND_RE.match(s)
            if m_br_c:
                c_tok, t_lbl, f_lbl = m_br_c.groups()
                cond = _resolve_val(c_tok, 1, env)
                c_true = z3_mod.And(path_cond, cond == z3_mod.BitVecVal(1, 1))
                c_false = z3_mod.And(path_cond, cond == z3_mod.BitVecVal(0, 1))
                if _is_feasible(c_true):
                    _exec_block(t_lbl, lbl, visited, c_true, def_cond, env, mem, ssa_defs)
                if _is_feasible(c_false):
                    _exec_block(f_lbl, lbl, visited, c_false, def_cond, env, mem, ssa_defs)
                return

            m_br_u = BR_UNCOND_RE.match(s)
            if m_br_u:
                _exec_block(m_br_u.group(1), lbl, visited, path_cond, def_cond, env, mem, ssa_defs)
                return

            if s.startswith("switch "):
                m_sw = re.match(r"^switch\s+i(\d+)\s+([^,\s]+),\s+label\s+(%[A-Za-z0-9_.]+)\s+\[(.*)\]$", s)
                if not m_sw:
                    raise ValueError(f"Unparseable switch: {s}")
                sw_bw = int(m_sw.group(1))
                sw_val = _resolve_val(m_sw.group(2), sw_bw, env)
                def_lbl = m_sw.group(3)
                cases = re.findall(r"i\d+\s+(-?\d+),\s+label\s+(%[A-Za-z0-9_.]+)", m_sw.group(4))
                not_cases = []
                for lit_s, c_lbl in cases:
                    lit = z3_mod.BitVecVal(int(lit_s), sw_bw)
                    eq_cond = sw_val == lit
                    not_cases.append(sw_val != lit)
                    c_path = z3_mod.And(path_cond, eq_cond)
                    if _is_feasible(c_path):
                        _exec_block(c_lbl, lbl, visited, c_path, def_cond, env, mem, ssa_defs)
                def_path = z3_mod.And(path_cond, *not_cases) if not_cases else path_cond
                if _is_feasible(def_path):
                    _exec_block(def_lbl, lbl, visited, def_path, def_cond, env, mem, ssa_defs)
                return

            m_ret = RET_RE.match(s)
            if m_ret:
                ret_bw = int(m_ret.group(1))
                ret_v = _resolve_val(m_ret.group(2), ret_bw, env)
                outcomes.append(PathOutcome(path_cond=path_cond, defined_cond=def_cond, ret_expr=ret_v))
                return

            raise ValueError(f"Unsupported instruction: {s}")

    try:
        _exec_block(first_label, None, frozenset(), z3_mod.BoolVal(True), init_def, init_env, {}, {})
    except ValueError:
        return None
    return arg_syms, outcomes


def _check_paths(base_paths: list[PathOutcome], mir_paths: list[PathOutcome], z3_mod: Any, timeout_ms: int) -> dict[str, Any]:
    if not base_paths:
        return {"status": "unsupported_ir", "proven": False, "path_coverage_verified": False, "reason": "No returning baseline paths"}
    # 1. Completeness: every defined input reaching a baseline path MUST be covered by >=1 target path
    all_mir_conds = [mp.path_cond for mp in mir_paths]
    any_mir_path = (
        z3_mod.BoolVal(False)
        if not all_mir_conds
        else (z3_mod.Or(*all_mir_conds) if len(all_mir_conds) > 1 else all_mir_conds[0])
    )
    for bp in base_paths:
        cov_obligation = z3_mod.Implies(z3_mod.And(bp.path_cond, bp.defined_cond), any_mir_path)
        s_cov = _make_solver(z3_mod, timeout_ms)
        s_cov.add(z3_mod.Not(cov_obligation))
        cov_res = s_cov.check()
        if cov_res != z3_mod.unsat:
            is_timeout = cov_res != z3_mod.sat
            return {
                "status": "solver_timeout" if is_timeout else "uncovered_target_path",
                "proven": False,
                "path_coverage_verified": False,
                "pairs_checked": 0,
                "base_paths": len(base_paths),
                "mir_paths": len(mir_paths),
                "counterexample": str(cov_res) if is_timeout else str(s_cov.model()),
            }

    # 2. Refinement: every jointly feasible (bp, mp) pair preserves definedness & exact return value
    pairs_checked = 0
    for bp in base_paths:
        for mp in mir_paths:
            joint_path = z3_mod.And(bp.path_cond, mp.path_cond)
            s_reach = _make_solver(z3_mod, 800)
            s_reach.add(joint_path)
            reach_res = s_reach.check()
            if reach_res == z3_mod.unsat:
                continue
            if reach_res != z3_mod.sat:
                return {
                    "status": "solver_timeout",
                    "proven": False,
                    "path_coverage_verified": True,
                    "pairs_checked": pairs_checked,
                    "base_paths": len(base_paths),
                    "mir_paths": len(mir_paths),
                    "counterexample": str(reach_res),
                }
            pairs_checked += 1
            obligation = z3_mod.Implies(
                z3_mod.And(joint_path, bp.defined_cond),
                z3_mod.And(mp.defined_cond, bp.ret_expr == mp.ret_expr),
            )
            s_chk = _make_solver(z3_mod, timeout_ms)
            s_chk.add(z3_mod.Not(obligation))
            res = s_chk.check()
            if res != z3_mod.unsat:
                is_timeout = res != z3_mod.sat
                return {
                    "status": "solver_timeout" if is_timeout else "counterexample_found",
                    "proven": False,
                    "path_coverage_verified": True,
                    "pairs_checked": pairs_checked,
                    "base_paths": len(base_paths),
                    "mir_paths": len(mir_paths),
                    "counterexample": str(res) if is_timeout else str(s_chk.model()),
                }

    if pairs_checked == 0:
        return {"status": "no_joint_paths", "proven": False, "path_coverage_verified": False, "pairs_checked": 0}
    return {
        "status": "unsat_refinement_verified",
        "proven": True,
        "path_coverage_verified": True,
        "pairs_checked": pairs_checked,
        "base_paths": len(base_paths),
        "mir_paths": len(mir_paths),
    }


def verify_function_translation(base_fn_ir: str, mir_fn_ir: str, z3_mod: Any) -> dict[str, Any]:
    """Formally check Alive2-style IR refinement between baseline and MirageCC LLVM IR."""
    try:
        lifted_base = lift_function_to_z3(base_fn_ir, z3_mod)
    except SolverTimeoutError as exc:
        return {"status": "solver_timeout", "proven": False, "path_coverage_verified": False, "counterexample": str(exc)}
    if lifted_base is None:
        return {"status": "unsupported_ir", "proven": False, "reason": "Baseline IR outside loop-free integer fragment"}
    shared_args, base_paths = lifted_base

    try:
        lifted_mir = lift_function_to_z3(mir_fn_ir, z3_mod, shared_args=shared_args, fold_verified_mba=False)
        direct = (
            {"status": "unsupported_ir", "proven": False, "reason": "Mirage IR outside loop-free integer fragment"}
            if lifted_mir is None
            else _check_paths(base_paths, lifted_mir[1], z3_mod, timeout_ms=750)
        )
    except SolverTimeoutError as exc:
        direct = {"status": "solver_timeout", "proven": False, "path_coverage_verified": False, "counterexample": str(exc)}

    if direct["status"] == "solver_timeout":
        try:
            lifted_mir_norm = lift_function_to_z3(mir_fn_ir, z3_mod, shared_args=shared_args, fold_verified_mba=True)
        except SolverTimeoutError as exc:
            return {"status": "solver_timeout", "proven": False, "path_coverage_verified": False, "counterexample": str(exc)}
        if lifted_mir_norm is not None:
            lemma_res = _check_paths(base_paths, lifted_mir_norm[1], z3_mod, timeout_ms=1500)
            if lemma_res["proven"]:
                lemma_res["proof_mode"] = "z3_compositional_mba_lemmas"
            return lemma_res
    return direct
