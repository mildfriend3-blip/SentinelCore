#!/usr/bin/env bash
# Independent end-to-end reproduction script for SentinelCore v1.0.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "[1/5] Building MirageCC LLVM plugin..."
make -C mirage-engine

echo "[2/5] Running HalfLifeFS unit, subprocess crash, remote resilience, stress & API tests..."
python3 halflife-engine/tests/test_halflife.py
python3 halflife-engine/tests/test_crash_subprocess.py
python3 halflife-engine/tests/test_remote_resilience.py
python3 halflife-engine/tests/test_stress_concurrency.py
python3 backend/test_api.py

echo "[3/5] Running remote checkpoint disaster-recovery drill..."
python3 scripts/backup_restore_drill.py

echo "[4/5] Running MirageCC 100-pair fuzzing, unit tests, and full benchmark suite..."
python3 mirage-engine/tests/fuzz_equivalence.py
python3 mirage-engine/tests/test_mirage.py
python3 benchmarks/run_suite.py > /dev/null

echo "[5/5] Verifying Ed25519 manifest & running end-to-end demo..."
python3 benchmarks/verify_artifact.py
python3 scripts/demo.py

echo "SentinelCore v1.0 full reproduction & verification completed successfully."
