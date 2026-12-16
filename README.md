# SentinelCore (v1.2 — Cryptographic Data-Retention & Experimental LLVM Transformation Platform)

> **"A cryptographic data-retention and tamper-evident audit platform paired with an experimental LLVM-based code-transformation research engine."**

**SentinelCore** separates verified storage/audit engineering (**HalfLifeFS**) from experimental compiler transformation research (**MirageCC**) behind a multi-tenant, RBAC-authenticated Control Center (`v1.2.0`):

1. **HalfLifeFS (`halflife-engine/`)** — Thread-safe (`RLock` + SQLite WAL + `PRAGMA secure_delete = ON`) cryptographic retention engine with per-record AES-256-GCM DEKs wrapped via either local HKDF KEK or an isolated external HTTP KMS (`HttpKmsKeyProvider` / `start_reference_kms_server`), `os.fsync()`-backed atomic writes (`DirectorySyncError`), cross-process `fcntl.flock` checkpoint locking, an HMAC-checkpointed SHA-256 audit ledger with `resync_missing_checkpoints()`, a SQLite WAL `IdempotentCheckpointStore` with optional WORM Object-Lock (`403` delete/overwrite rejection) & authenticated hot backup/restore (`POST /checkpoints/backup`), disaster-recovery drills, and concurrency stress tests.
2. **MirageCC (`mirage-engine/`)** — C++ LLVM 21 New Pass Manager plugin (`libMirageCC.so`) implementing semantics-preserving MBA identities (explicitly clearing `nsw`/`nuw` flags to prevent intermediate poison), two-share build-seeded XOR constant blinding (`MIRAGE_SEED`), volatile-backed decoy CFG diamonds, and `DominatorTree` + `LoopInfo` inter-procedural performance budgets (`MIRAGE_PROFILE=full|balanced`), validated with dedicated `nsw`/`nuw`/PHI/loop IR tests (`test_llvm_ir_semantics.py`), 100-pair fuzzing, realistic workloads, 40-kernel stripped-ELF + `dot-cfg` validation, and CI `radare2` + Z3 SSA evaluation.
3. **SentinelCore Control Center (`backend/` + `dashboard/`)** — Bearer-token authenticated REST API (`v1.2.0`) with RBAC, strict `org_id` isolation, `413` body limits, TLS reverse-proxy template (`deploy/Caddyfile`), and a live GitHub Pages console fed from CI-attested artifacts.

<!-- BEGIN_CANONICAL_METRICS:README -->
> **Canonical Snapshot Metrics (`Android` / `aarch64`, commit `ddb21a2`, clean core `True`):**
> - **SHA-256 Merkle Batch (`-O2`):** `+130.81%` (`full`) → **`+0.55%`** (`balanced` loop-aware)
> - **40-Kernel Native CFG & Constant Blinding:** `+86.67%` stripped BB expansion (`r=0.968` vs LLVM `dot-cfg`) | `0/50` (`0.0`) stripped constant exposure
> - **Structural IR (`opt -O3`) & MBA Pattern Oracle:** `+95.85%` stripped insns | `422 → 137` pattern hits post-`O3`
<!-- END_CANONICAL_METRICS:README -->

## Quickstart & Independent Provenance Verification

See [docs/installation.md](docs/installation.md), [docs/security-review.md](docs/security-review.md), [docs/research-paper.md](docs/research-paper.md), and [docs/benchmark-report.md](docs/benchmark-report.md).

```bash
# 1. Initialize persistent keys & independent checkpoint path once
python3 scripts/init_keys.py
set -a && source ~/.config/sentinelcore/sentinelcore.env && set +a

# 2. Run independent end-to-end reproduction, doc-sync & manifest verification
./scripts/reproduce.sh

# 3. Independently verify CI-signed benchmark artifacts via GitHub Sigstore OIDC
gh run download --repo mildfriend3-blip/SentinelCore --name sentinelcore-signed-benchmarks -D /tmp/sc-ci
gh attestation verify /tmp/sc-ci/benchmarks/latest_results.json --repo mildfriend3-blip/SentinelCore

# 4. Launch Control Center
python3 backend/server.py
```

> Signed Benchmark Report: [docs/benchmark-report.md](docs/benchmark-report.md) | Live CI Report & Pages Manifest: [GitHub Pages](https://mildfriend3-blip.github.io/SentinelCore/) | Raw JSON: [benchmarks/latest_results.json](benchmarks/latest_results.json) | Security Review: [docs/security-review.md](docs/security-review.md) | Threat Model: [docs/threat-model.md](docs/threat-model.md).
