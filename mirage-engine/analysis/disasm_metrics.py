"""Disassembly & section-size analysis for baseline vs MirageCC binaries."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

BRANCH_RE = re.compile(r"^\s*[0-9a-f]+:\s+[0-9a-f ]+\s+(b|b\.\w+|bl|br|blr|cbz|cbnz|tbz|tbnz|j\w+|call)\b")
INSN_RE = re.compile(r"^\s*[0-9a-f]+:\s+")


def analyze_binary(binary_path: Path) -> dict[str, Any]:
    """Extract .text byte size and disassembly instruction/branch counts."""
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
    if objdump:
        proc = subprocess.run([objdump, "-d", str(binary_path)], capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            for ln in proc.stdout.splitlines():
                if INSN_RE.match(ln):
                    disasm_insns += 1
                    if BRANCH_RE.match(ln):
                        disasm_branches += 1

    return {
        "text_section_bytes": text_bytes,
        "disasm_instructions": disasm_insns,
        "disasm_branches": disasm_branches,
    }
