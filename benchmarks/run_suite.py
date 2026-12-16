"""HalfLifeFS + MirageCC unified benchmark suite."""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "halflife-engine") not in sys.path:
    sys.path.insert(0, str(ROOT / "halflife-engine"))
if str(ROOT / "mirage-engine" / "benchmarks") not in sys.path:
    sys.path.insert(0, str(ROOT / "mirage-engine" / "benchmarks"))
if str(ROOT / "mirage-engine" / "analysis") not in sys.path:
    sys.path.insert(0, str(ROOT / "mirage-engine" / "analysis"))

from adversarial_eval import evaluate_adversarial_resilience
from core.engine import HalfLifeEngine
from deobfuscation_eval import evaluate_corpus as evaluate_deobfuscation_corpus
from run_benchmarks import run_all as run_mirage_benchmarks


def run_halflife_benchmarks() -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        engine = HalfLifeEngine(tmp)
        payload_sizes = [256, 4096, 65536]
        size_results = []
        created_ids = []

        for sz in payload_sizes:
            data = (b"SentinelCoreDPDP" * ((sz // 16) + 1))[:sz]
            t0 = time.perf_counter()
            rec = engine.create_record(f"bench-{sz}b", data, policy_id="dpdp-consent-30d", actor="bench")
            enc_ms = round((time.perf_counter() - t0) * 1000.0, 3)

            t1 = time.perf_counter()
            pt = engine.read_record(rec["record_id"], actor="bench")
            dec_ms = round((time.perf_counter() - t1) * 1000.0, 3)
            assert pt == data

            t2 = time.perf_counter()
            ver = engine.destroy_record_key(rec["record_id"], reason="bench_erasure", actor="bench")
            erase_ms = round((time.perf_counter() - t2) * 1000.0, 3)
            assert ver["verified"]

            created_ids.append(rec["record_id"])
            size_results.append(
                {
                    "plaintext_bytes": sz,
                    "ciphertext_bytes": rec["ciphertext_size"],
                    "storage_overhead_bytes": rec["ciphertext_size"] - sz,
                    "encrypt_ms": enc_ms,
                    "decrypt_ms": dec_ms,
                    "erase_and_verify_ms": erase_ms,
                    "deletion_verified": ver["verified"],
                }
            )

        chain = engine.audit.verify_chain()
        engine.close()
        return {
            "engine": "HalfLifeFS",
            "audit_chain_valid": chain["valid"],
            "checked_audit_events": chain["checked_events"],
            "payload_benchmarks": size_results,
        }


def _sanitize_paths(obj: Any) -> Any:
    root_prefix = str(ROOT.resolve()) + "/"
    if isinstance(obj, dict):
        return {k: _sanitize_paths(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_paths(v) for v in obj]
    if isinstance(obj, str) and obj.startswith(root_prefix):
        return obj[len(root_prefix):]
    return obj


def run_full_suite(write_output: bool = True) -> dict[str, Any]:
    halflife = run_halflife_benchmarks()
    mirage = run_mirage_benchmarks()
    adversarial = evaluate_adversarial_resilience()
    deobfuscation = evaluate_deobfuscation_corpus()
    combined = _sanitize_paths(
        {
            "generated_at_epoch": time.time(),
            "halflife": halflife,
            "mirage": mirage,
            "adversarial_evaluation": adversarial,
            "deobfuscation_baseline": deobfuscation,
        }
    )
    if write_output:
        out_path = ROOT / "benchmarks" / "latest_results.json"
        out_path.write_text(json.dumps(combined, indent=2))
    return combined


if __name__ == "__main__":
    print(json.dumps(run_full_suite(write_output=True), indent=2))
