"""Generate a CycloneDX 1.5 SBOM with source hashes and installed Python distributions."""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import platform
import re
from urllib.parse import quote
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

    # Inventory every installed distribution, including transitive dependencies. CI installs
    # backend/requirements.txt plus the test/build dependencies before generating this SBOM.
    distributions = sorted(
        importlib.metadata.distributions(),
        key=lambda dist: (
            (dist.metadata.get("Name") or "").lower(),
            dist.version,
        ),
    )
    seen_packages: set[tuple[str, str]] = set()
    installed_names: set[str] = set()
    for dist in distributions:
        raw_name = dist.metadata.get("Name")
        package_version = dist.version
        if not raw_name or not package_version:
            continue
        normalized_name = re.sub(r"[-_.]+", "-", raw_name).lower()
        identity = (normalized_name, package_version)
        if identity in seen_packages:
            continue
        seen_packages.add(identity)
        installed_names.add(normalized_name)
        components.append(
            {
                "type": "library",
                "name": normalized_name,
                "version": package_version,
                "purl": f"pkg:pypi/{quote(normalized_name, safe='-._~')}@{quote(package_version, safe='-._~+')}",
            }
        )

    req_file = ROOT / "backend" / "requirements.txt"
    if req_file.exists():
        for raw_line in req_file.read_text(encoding="utf-8").splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            m = re.match(r"^([A-Za-z0-9_.-]+)(.*)$", line)
            if not m:
                continue
            pkg_norm = re.sub(r"[-_.]+", "-", m.group(1)).lower()
            if pkg_norm not in installed_names:
                decl_ver = m.group(2).strip() or "declared"
                components.append(
                    {
                        "type": "library",
                        "name": pkg_norm,
                        "scope": "required",
                        "version": decl_ver,
                        "purl": f"pkg:pypi/{quote(pkg_norm, safe='-._~')}",
                    }
                )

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
