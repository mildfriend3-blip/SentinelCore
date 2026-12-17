#!/usr/bin/env bash
# Independent external verifier for SentinelCore v2.0.0-rc.1 releases & CI provenance attestations.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "[verify 1/3] Checking committed Ed25519 manifest & doc-benchmark consistency..."
python3 benchmarks/verify_artifact.py
python3 benchmarks/test_doc_consistency.py

echo "[verify 2/3] Running full local reproduction & verification suite..."
./scripts/reproduce.sh

if command -v gh >/dev/null 2>&1; then
  echo "[verify 3/3] Downloading latest CI artifact bundle & verifying GitHub OIDC Sigstore attestation..."
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  if gh run download --repo mildfriend3-blip/SentinelCore --branch release/v2.0.0-hardening --name sentinelcore-signed-benchmarks -D "$TMP_DIR"; then
    gh attestation verify "$TMP_DIR/benchmarks/latest_results.json" --repo mildfriend3-blip/SentinelCore
    gh attestation verify "$TMP_DIR/docs/benchmark-report.md" --repo mildfriend3-blip/SentinelCore
    if gh run download --repo mildfriend3-blip/SentinelCore --branch release/v2.0.0-hardening --name sentinelcore-sbom -D "$TMP_DIR"; then
      gh attestation verify "$TMP_DIR/sbom.cdx.json" --repo mildfriend3-blip/SentinelCore
    fi
    echo "GitHub OIDC Sigstore provenance verified cleanly."
  else
    echo "Note: unable to download CI artifact (offline or unauthenticated gh CLI); local verification succeeded."
  fi
else
  echo "[verify 3/3] GitHub CLI (gh) not installed; skipped remote OIDC attestation check."
fi
