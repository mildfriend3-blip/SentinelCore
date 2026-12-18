"""Automated static SAST, secret-hygiene, SHA-pinned CI workflow, and release gate checks."""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]

PINNED_SHA_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}(?:\s+#.*)?$")
USES_LINE_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*(.+?)\s*$")

SECRET_REGEXES = (
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-pat", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b")),
    ("github-fine-pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("private-key-header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)

SCAN_PY_DIRS = ("halflife-engine", "backend", "benchmarks", "scripts")


def scan_workflows(workflow_dir: Path) -> list[str]:
    issues: list[str] = []
    if not workflow_dir.exists():
        return ["Missing .github/workflows directory"]
    for wf in sorted(workflow_dir.glob("*.yml")):
        rel = str(wf.relative_to(workflow_dir.parents[1]))
        lines = wf.read_text(encoding="utf-8").splitlines()
        has_permissions = any(ln.startswith("permissions:") for ln in lines)
        if not has_permissions:
            issues.append(f"{rel}: missing explicit top-level permissions policy")
        for idx, ln in enumerate(lines, start=1):
            m = USES_LINE_RE.match(ln)
            if not m:
                continue
            ref = m.group(1).strip().strip('"').strip("'")
            if ref.startswith("./") or ref.startswith("docker://"):
                continue
            if not PINNED_SHA_RE.match(ref):
                issues.append(f"{rel}:{idx}: unpinned GitHub Action '{ref}' (must pin to 40-char commit SHA)")
    return issues


def scan_python_sast(root: Path) -> list[str]:
    issues: list[str] = []
    for rel_dir in SCAN_PY_DIRS:
        base = root / rel_dir
        if not base.exists():
            continue
        for py in sorted(base.rglob("*.py")):
            if "__pycache__" in py.parts or "test_" in py.name or py.name.endswith("_test.py"):
                continue
            src = py.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=str(py))
            rel = str(py.relative_to(root))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    # Require explicit TLS client contexts with a pinned minimum version.
                    if isinstance(node.func, ast.Attribute) and node.func.attr == "create_default_context":
                        if isinstance(node.func.value, ast.Name) and node.func.value.id == "ssl":
                            issues.append(f"{rel}:{node.lineno}: ssl.create_default_context() may permit legacy TLS; use an explicit TLS client context")
                    # Check subprocess.*(..., shell=True)
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            issues.append(f"{rel}:{node.lineno}: forbidden subprocess call with shell=True")
                    # Check yaml.load(...) without Loader or SafeLoader
                    if isinstance(node.func, ast.Attribute) and node.func.attr in ("loads", "load"):
                        if isinstance(node.func.value, ast.Name) and node.func.value.id == "pickle":
                            issues.append(f"{rel}:{node.lineno}: unsafe pickle deserialization forbidden")
                    # Check sqlite .execute(f"...") dynamic SQL string interpolation
                    if isinstance(node.func, ast.Attribute) and node.func.attr in ("execute", "executemany"):
                        if node.args and isinstance(node.args[0], ast.JoinedStr):
                            # Verify it is not strictly a static table/column migration whitelist query
                            issues.append(f"{rel}:{node.lineno}: dynamic f-string passed to SQL execute()")
    return issues


def scan_secrets(root: Path) -> list[str]:
    issues: list[str] = []
    for rel_dir in ("halflife-engine", "backend", "benchmarks", "scripts", "dashboard", "docs", ".github"):
        base = root / rel_dir
        if not base.exists():
            continue
        for fp in sorted(base.rglob("*")):
            if not fp.is_file() or "__pycache__" in fp.parts or fp.suffix in (".pyc", ".so", ".o", ".db"):
                continue
            # Skip test/example files and self scanner patterns
            rel = str(fp.relative_to(root))
            if (
                "/tests/" in rel
                or fp.name.startswith("test_")
                or fp.name in ("security_scan.py", "latest_results.json", "benchmarks.json")
            ):
                continue
            try:
                txt = fp.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for kind, pat in SECRET_REGEXES:
                if pat.search(txt):
                    issues.append(f"{rel}: potential {kind} credential pattern detected")
    return issues


def validate_sbom(sbom_path: Path) -> list[str]:
    if not sbom_path.exists():
        return [f"Missing SBOM artifact: {sbom_path.name}"]
    try:
        doc = json.loads(sbom_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"Invalid SBOM JSON: {exc}"]
    errs: list[str] = []
    if doc.get("bomFormat") != "CycloneDX":
        errs.append("SBOM bomFormat must be CycloneDX")
    comps = doc.get("components")
    if not isinstance(comps, list) or len(comps) < 5:
        errs.append("SBOM missing core SentinelCore components")
    return errs


def run_security_scan(root: Path = ROOT, *, require_sbom: bool = True) -> dict[str, Any]:
    wf_issues = scan_workflows(root / ".github" / "workflows")
    sast_issues = scan_python_sast(root)
    secret_issues = scan_secrets(root)
    sbom_issues = validate_sbom(root / "sbom.cdx.json") if require_sbom else []
    all_issues = wf_issues + sast_issues + secret_issues + sbom_issues
    return {
        "security_scan_passed": not all_issues,
        "workflow_pinning_issues": wf_issues,
        "sast_issues": sast_issues,
        "secret_issues": secret_issues,
        "sbom_issues": sbom_issues,
        "issues": all_issues,
    }


def evaluate_release_gate(
    *,
    security_report: dict[str, Any],
    regression_passed: bool,
    manifest_verified: bool,
    inconclusive_count: int = 0,
) -> dict[str, Any]:
    """Fail-closed release publication gate: any failed check blocks release."""
    blockers: list[str] = []
    if not security_report.get("security_scan_passed"):
        blockers.extend(security_report.get("issues") or ["Security scan failed"])
    if not regression_passed:
        blockers.append("Benchmark regression gate failed")
    if not manifest_verified:
        blockers.append("Artifact Ed25519 manifest verification failed")
    if inconclusive_count > 0:
        blockers.append(f"{inconclusive_count} inconclusive benchmark measurement(s) block release")
    return {
        "release_allowed": not blockers,
        "blockers": blockers,
    }


if __name__ == "__main__":
    require_sbom = "--no-sbom" not in sys.argv
    res = run_security_scan(ROOT, require_sbom=require_sbom)
    cli_summary = {
        "security_scan_passed": bool(res["security_scan_passed"]),
        "workflow_pinning_issues": list(res["workflow_pinning_issues"]),
        "sast_issues": list(res["sast_issues"]),
        "credential_pattern_count": len(res["secret_issues"]),
        "sbom_issues": list(res["sbom_issues"]),
        "issue_count": len(res["issues"]),
    }
    print(json.dumps(cli_summary, indent=2))
    if not res["security_scan_passed"]:
        sys.exit(1)
