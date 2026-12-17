"""Deterministic source-tree hashing and Ed25519 artifact signing for SentinelCore benchmarks."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SOURCE_DIRS_FOR_HASH = (
    "halflife-engine",
    "mirage-engine/llvm-pass",
    "mirage-engine/analysis",
    "mirage-engine/benchmarks",
    "backend",
    "benchmarks/run_suite.py",
    "benchmarks/provenance.py",
)


def compute_source_tree_sha256(root: Path) -> str:
    """Hash all core engine, pass, backend, and benchmark source files deterministically."""
    hasher = hashlib.sha256()
    files: list[Path] = []
    for rel in SOURCE_DIRS_FOR_HASH:
        target = root / rel
        if target.is_file():
            files.append(target)
        elif target.is_dir():
            for p in target.rglob("*"):
                if not p.is_file():
                    continue
                if "__pycache__" in p.parts or p.suffix in (".pyc", ".so", ".o", ".db"):
                    continue
                files.append(p)
    for p in sorted(set(files), key=lambda x: str(x.relative_to(root))):
        rel_str = str(p.relative_to(root)).replace("\\", "/")
        hasher.update(rel_str.encode("utf-8") + b"\x00")
        hasher.update(hashlib.sha256(p.read_bytes()).digest())
    return hasher.hexdigest()


def _detect_cpu_model() -> str:
    try:
        cpuinfo = Path("/proc/cpuinfo")
        if cpuinfo.exists():
            txt = cpuinfo.read_text(encoding="utf-8", errors="ignore")
            for prefix in ("Model name", "model name", "Hardware", "Processor"):
                for line in txt.splitlines():
                    if line.startswith(prefix) and ":" in line:
                        val = line.split(":", 1)[1].strip()
                        if val:
                            return val
    except OSError:
        pass
    try:
        out = subprocess.run(["lscpu"], capture_output=True, text=True, check=False)
        if out.returncode == 0:
            for line in out.stdout.splitlines():
                if "Model name:" in line:
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def _detect_llvm_version() -> str:
    for cmd in (["llvm-config", "--version"], ["opt", "--version"]):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if proc.returncode == 0 and proc.stdout:
                for line in proc.stdout.splitlines():
                    if "version" in line.lower() or line.strip()[:1].isdigit():
                        return line.strip()
        except OSError:
            continue
    return "unknown"


def collect_provenance(root: Path) -> dict[str, Any]:
    clang_ver = "unknown"
    try:
        proc = subprocess.run(["clang", "--version"], capture_output=True, text=True, check=False)
        if proc.returncode == 0 and proc.stdout:
            clang_ver = proc.stdout.splitlines()[0].strip()
    except OSError:
        pass

    load_avg: list[float] | None = None
    try:
        if hasattr(os, "getloadavg"):
            load_avg = [round(x, 3) for x in os.getloadavg()]
        else:
            p_la = Path("/proc/loadavg")
            if p_la.exists():
                parts = p_la.read_text(encoding="utf-8", errors="ignore").split()
                if len(parts) >= 3:
                    load_avg = [round(float(x), 3) for x in parts[:3]]
    except (OSError, AttributeError, ValueError):
        load_avg = None

    git_sha = os.environ.get("GITHUB_SHA", "").strip()
    if not git_sha:
        try:
            proc = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, check=False)
            if proc.returncode == 0:
                git_sha = proc.stdout.strip()
        except OSError:
            git_sha = "unknown"

    git_dirty = False
    try:
        st = subprocess.run(
            ["git", "status", "--porcelain", "--", "halflife-engine", "mirage-engine", "backend"],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
        if st.returncode == 0:
            git_dirty = bool(st.stdout.strip())
    except OSError:
        pass

    return {
        "os": platform.system(),
        "machine": platform.machine(),
        "cpu_model": _detect_cpu_model(),
        "cpu_count": os.cpu_count(),
        "load_average_1m_5m_15m": load_avg,
        "python_version": platform.python_version(),
        "clang_version": clang_ver,
        "llvm_version": _detect_llvm_version(),
        "git_commit": git_sha or "unknown",
        "git_core_dirty": git_dirty,
        "source_tree_sha256": compute_source_tree_sha256(root),
        "ci_run_id": os.environ.get("GITHUB_RUN_ID") or None,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def sign_benchmark_artifacts(root: Path, artifact_paths: list[Path], provenance: dict[str, Any]) -> Path:
    """Create SHA-256 + Ed25519-signed manifest over the generated benchmark & report files."""
    seed_hex = os.environ.get("SENTINELCORE_BENCH_SIGNING_KEY", "").strip()
    if seed_hex:
        priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
        key_origin = "env:SENTINELCORE_BENCH_SIGNING_KEY"
        trust_level = "operator-key-signed"
    else:
        priv = Ed25519PrivateKey.generate()
        key_origin = "ephemeral-run-ed25519"
        trust_level = (
            "github-oidc-sigstore-attested+local-integrity"
            if os.environ.get("GITHUB_ACTIONS") == "true"
            else "local-integrity-only (verify CI run via `gh attestation verify`)"
        )

    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    artifacts_meta: dict[str, str] = {}
    for p in artifact_paths:
        rel = str(p.resolve().relative_to(root.resolve())).replace("\\", "/")
        artifacts_meta[rel] = hashlib.sha256(p.read_bytes()).hexdigest()

    payload = {
        "schema": "sentinelcore.benchmark.manifest/v1",
        "provenance": provenance,
        "artifacts_sha256": artifacts_meta,
    }
    canonical_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = priv.sign(canonical_bytes)

    manifest = {
        **payload,
        "signature": {
            "algorithm": "Ed25519",
            "key_origin": key_origin,
            "trust_level": trust_level,
            "ed25519_public_key_hex": pub_raw.hex(),
            "signature_hex": sig.hex(),
        },
    }
    manifest_path = root / "benchmarks" / "latest_results.manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest_path


def verify_manifest(root: Path, manifest_path: Path | None = None, check_source_tree: bool = True) -> dict[str, Any]:
    """Verify SHA-256 artifact digests, Ed25519 signature, and optionally source_tree_sha256."""
    mp = manifest_path or (root / "benchmarks" / "latest_results.manifest.json")
    manifest = json.loads(mp.read_text(encoding="utf-8"))
    sig_block = manifest["signature"]
    payload = {
        "schema": manifest["schema"],
        "provenance": manifest["provenance"],
        "artifacts_sha256": manifest["artifacts_sha256"],
    }
    canonical_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(sig_block["ed25519_public_key_hex"]))
    pub.verify(bytes.fromhex(sig_block["signature_hex"]), canonical_bytes)

    for rel, expected_sha in manifest["artifacts_sha256"].items():
        actual_sha = hashlib.sha256((root / rel).read_bytes()).hexdigest()
        if actual_sha != expected_sha:
            raise ValueError(f"SHA-256 mismatch for {rel}: expected {expected_sha}, got {actual_sha}")

    source_match = True
    if check_source_tree:
        current_src_sha = compute_source_tree_sha256(root)
        source_match = current_src_sha == manifest["provenance"]["source_tree_sha256"]
        if not source_match:
            raise ValueError("source_tree_sha256 mismatch against signed manifest provenance")

    return {
        "verified": True,
        "algorithm": sig_block["algorithm"],
        "artifacts_verified": len(manifest["artifacts_sha256"]),
        "source_tree_sha256_match": source_match,
        "git_commit": manifest["provenance"]["git_commit"],
    }
