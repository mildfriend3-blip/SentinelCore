"""Generate a CycloneDX 1.5 SBOM with source-component SHA-256 digests and runtime packages."""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import platform
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]

TRACKED_COMPONENT_DIRS = (
    ("halflife-engine", "application", "HalfLifeFS Cryptographic Retention & Audit Engine"),
    ("mirage-engine", "library", "MirageCC LLVM Transformation & Formal Z3 Validation"),
    ("backend", "application", "SentinelCore Control Center REST API & Auth"),
    ("dashboard", "application", "SentinelCore Control Center Dashboard UI"),
    ("benchmarks", "application", "SentinelCore Reproducible Benchmark & Regression Harness"),
)


def _dir_sha256(target: Path) -> str:
    h = hashlib.sha256()
    files = sorted(
        (
            p
            for p in target.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts and p.suffix not in (".pyc", ".o", ".so", ".db")
        ),
        key=lambda p: str(p.relative_to(ROOT)),
    )
    for fp in files:
        h.update(str(fp.relative_to(ROOT)).replace("\\", "/").encode("utf-8") + b"\x00")
        h.update(hashlib.sha256(fp.read_bytes()).digest())
    return h.hexdigest()


def build_sbom(version: str = "2.0.0-rc.1") -> dict[str, Any]:
    components: list[dict[str, Any]] = []
    for rel, ctype, desc in TRACKED_COMPONENT_DIRS:
        p = ROOT / rel
        if not p.exists():
            continue
        components.append(
            {
                "type": ctype,
                "name": f"sentinelcore/{rel}",
                "version": version,
                "description": desc,
                "hashes": [{"alg": "SHA-256", "content": _dir_sha256(p)}],
            }
        )

    for pkg in ("cryptography", "fastapi", "uvicorn", "z3-solver", "boto3", "moto", "pip-audit"):
        try:
            ver = importlib.metadata.version(pkg)
            components.append(
                {
                    "type": "library",
                    "name": pkg,
                    "version": ver,
                    "purl": f"pkg:pypi/{pkg}@{ver}",
                }
            )
        except importlib.metadata.PackageNotFoundError:
            pass

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "SentinelCore",
                "version": version,
                "description": "Cryptographic data-retention and tamper-evident audit platform with experimental LLVM obfuscation research engine",
            },
            "tools": [{"vendor": "SentinelCore", "name": "scripts/generate_sbom.py", "version": version}],
            "properties": [
                {"name": "python_version", "value": platform.python_version()},
                {"name": "target_platform", "value": f"{platform.system()}/{platform.machine()}"},
            ],
        },
        "components": components,
    }


def main() -> None:
    out_path = ROOT / "sbom.cdx.json"
    sbom = build_sbom()
    out_path.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"sbom_path": "sbom.cdx.json", "components": len(sbom["components"])}, indent=2))


if __name__ == "__main__":
    main()
