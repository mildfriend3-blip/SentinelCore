"""Reproducible end-to-end demonstration for SentinelCore v2.0.0-rc.1."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "halflife-engine") not in sys.path:
    sys.path.insert(0, str(ROOT / "halflife-engine"))
if str(ROOT / "mirage-engine" / "benchmarks") not in sys.path:
    sys.path.insert(0, str(ROOT / "mirage-engine" / "benchmarks"))

from core.engine import HalfLifeEngine, RecordExpiredError
from encryption.crypto import generate_key
from run_benchmarks import benchmark_sample


def main() -> None:
    print("=== SentinelCore v2.0.0-rc.1 Reproducible Demo ===")
    os.environ["SENTINELCORE_MASTER_KEY"] = generate_key().hex()

    with tempfile.TemporaryDirectory() as tmp:
        engine = HalfLifeEngine(tmp)
        print("1. Key & Checkpoint Status:", json.dumps(engine.key_management_status()))

        rec = engine.create_record(
            label="dpdp-demo-user",
            data=b"aadhaar_consent=granted; ttl=10s",
            policy_id="ephemeral-10s",
            actor="demo-runner",
            org_id="demo-org",
        )
        rid = rec["record_id"]
        print(f"2. Created & encrypted record {rid} (ciphertext_size={rec['ciphertext_size']}B)")

        pt = engine.read_record(rid, actor="demo-runner")
        print(f"3. Decrypted record {rid}: {pt.decode('utf-8')}")

        ver = engine.destroy_record_key(rid, reason="demo_erasure", actor="demo-runner")
        print("4. Cryptographic erasure verification:", json.dumps(ver))

        try:
            engine.read_record(rid, actor="demo-runner")
        except RecordExpiredError as exc:
            print(f"5. Post-erasure read blocked as expected: {exc}")

        chain = engine.audit.verify_chain()
        print("6. Audit chain & HMAC verification:", json.dumps(chain))
        engine.close()

    sample = ROOT / "mirage-engine" / "benchmarks" / "samples" / "xorshift_cipher.c"
    mirage_res = benchmark_sample(sample, opt_level="-O2", runs=5)
    print("7. MirageCC live compilation benchmark:", json.dumps(mirage_res, indent=2))


if __name__ == "__main__":
    main()
