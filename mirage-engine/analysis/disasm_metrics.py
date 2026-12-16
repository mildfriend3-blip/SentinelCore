"""Disassembly, CFG complexity & static-analysis surface metrics for MirageCC."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

INSN_RE = re.compile(r"^\s*[0-9a-f]+:\s+(?:[0-9a-f]+\s+)+\s*([a-zA-Z0-9_.]+)(?:\s+(.*))?$")
BRANCH_MNEMONICS = {
    "b", "bl", "br", "blr", "cbz", "cbnz", "tbz", "tbnz",
    "jmp", "je", "jne", "jg", "jge", "jl", "jle", "ja", "jb", "call",
}
LOGIC_ARITH_MNEMONICS = {"add", "adds", "sub", "subs", "eor", "and", "ands", "orr", "orn", "xor", "lsl", "shl"}


def analyze_binary(binary_path: Path) -> dict[str, Any]:
    """Extract .text size, disassembly instruction/branch counts, and mnemonic diversity."""
    objdump = shutil.which("llvm-objdump") or shutil.which("objdump")
    size_tool = shutil.which("llvm-size") or shutil.which("size")

    text_bytes = None
    if size_tool:
        proc = subprocess.run([size_tool, str(binary_path)], capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
            if len(lines) >= 2:
                cols = lines[1].split()
                if cols and cols[0].isdigit():
                    text_bytes = int(cols[0])

    disasm_insns = 0
    disasm_branches = 0
    boolean_arith_insns = 0
    mnemonics: set[str] = set()

    if objdump:
        proc = subprocess.run([objdump, "-d", str(binary_path)], capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            for ln in proc.stdout.splitlines():
                m = INSN_RE.match(ln)
                if m:
                    mnem = m.group(1).lower()
                    disasm_insns += 1
                    mnemonics.add(mnem)
                    if mnem in BRANCH_MNEMONICS or mnem.startswith("b."):
                        disasm_branches += 1
                    if mnem in LOGIC_ARITH_MNEMONICS:
                        boolean_arith_insns += 1

    return {
        "text_section_bytes": text_bytes,
        "disasm_instructions": disasm_insns,
        "disasm_branches": disasm_branches,
        "boolean_arith_instructions": boolean_arith_insns,
        "unique_mnemonics": len(mnemonics),
    }
