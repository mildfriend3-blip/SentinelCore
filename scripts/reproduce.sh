#!/usr/bin/env bash
# Independent end-to-end reproduction script for SentinelCore v2.0.0-rc.1.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "[1/6] Building MirageCC LLVM plugin..."
make -C mirage-engine

echo "[2/6] Running HalfLifeFS unit, crash, resilience, stress, KMS/WORM & API tests..."
python3 halflife-engine/tests/test_halflife.py
python3 halflife-engine/tests/test_crash_subprocess.py
python3 halflife-engine/tests/test_remote_resilience.py
python3 halflife-engine/tests/test_stress_concurrency.py
python3 backend/test_jwks_ssrf.py
python3 halflife-engine/tests/test_kms_and_worm.py
python3 backend/test_api.py

echo "[3/6] Running remote checkpoint disaster-recovery drill..."
python3 scripts/backup_restore_drill.py

echo "[4/6] Running MirageCC LLVM IR semantics, formal translation validation, fuzzing & unit tests..."
python3 mirage-engine/tests/test_llvm_ir_semantics.py
python3 mirage-engine/tests/test_llvm_formal_translation.py
python3 mirage-engine/tests/fuzz_equivalence.py
python3 mirage-engine/tests/test_mirage.py

echo "[5/6] Running canonical benchmark suite, regression gate & doc consistency sync..."
python3 benchmarks/run_suite.py > /dev/null
python3 benchmarks/test_doc_consistency.py
python3 benchmarks/check_regressions.py

echo "[6/6] Verifying Ed25519 manifest, supply-chain SBOM/SAST gate & end-to-end demo..."
python3 benchmarks/verify_artifact.py
python3 scripts/generate_sbom.py >/dev/null
python3 scripts/test_supply_chain_gate.py
python3 scripts/security_scan.py >/dev/null
python3 scripts/demo.py

echo "SentinelCore v2.0.0-rc.1 full reproduction & verification completed successfully."
