# SentinelCore (v1.4 — Soundness & External Verification)

> **"A cryptographic data-retention and tamper-evident audit platform paired with an experimental LLVM-based code-transformation research engine."**

**SentinelCore** separates verified storage/audit engineering (**HalfLifeFS**) from experimental compiler transformation research (**MirageCC**) behind a multi-tenant, RBAC-authenticated Control Center (`v1.4.0`):

1. **HalfLifeFS (`halflife-engine/`)** — Thread-safe (`RLock` + SQLite WAL + `PRAGMA secure_delete = ON`) cryptographic retention engine with per-record AES-256-GCM DEKs wrapped via either local HKDF KEK, **HashiCorp Vault Transit (`VaultTransitKeyProvider`)**, or the TLS-enforced reference daemon (`HttpKmsKeyProvider` / `start_reference_kms_server`), enforcing `https://` for non-loopback endpoints (`tls_transport.py`), `os.fsync()`-backed atomic writes (`DirectorySyncError`), cross-process `fcntl.flock` checkpoint locking, an HMAC-checkpointed SHA-256 audit ledger with `resync_missing_checkpoints()`, **AWS SigV4 S3 Object Lock (`S3ObjectLockCheckpointSink`)** (`COMPLIANCE`/`GOVERNANCE` WORM headers), and the loopback SQLite WAL `IdempotentCheckpointStore` reference server with optional WORM retention simulation (`403` delete/overwrite rejection) & authenticated hot backup/restore (`POST /checkpoints/backup`). CI (`ubuntu-latest`) exercises both live **HashiCorp Vault (`vault server -dev -dev-tls`)** and **HTTPS `moto_server` + `boto3` S3 Object Lock**.
2. **MirageCC (`mirage-engine/`)** — C++ LLVM 21 New Pass Manager plugin (`libMirageCC.so`) implementing semantics-preserving MBA identities (explicitly clearing `nsw`/`nuw` flags to prevent intermediate poison), two-share build-seeded XOR constant blinding (`MIRAGE_SEED`), volatile-backed decoy CFG diamonds, and `DominatorTree` + `LoopInfo` inter-procedural performance budgets (`MIRAGE_PROFILE=full|balanced`), validated for the **restricted loop-free integer IR subset** via fail-closed Alive2-style Z3 refinement + target path coverage proofs (`test_llvm_formal_translation.py`, rejecting any `unknown` solver result as `solver_timeout`), `nsw`/`nuw`/PHI/loop IR tests (`test_llvm_ir_semantics.py`), 100-pair fuzzing, realistic workloads, 40-kernel stripped-ELF + `dot-cfg` + independent `radare2` disassembly cross-validation, and Z3 symbolic recovery checks.
3. **SentinelCore Control Center (`backend/` + `dashboard/`)** — Bearer-token authenticated REST API (`v1.4.0`) with RBAC, strict `org_id` isolation, `413` body limits, TLS reverse-proxy template (`deploy/Caddyfile`), and a live GitHub Pages console fed from CI-attested artifacts.

<!-- BEGIN_CANONICAL_METRICS:README -->
> **Canonical Snapshot Metrics (`Android` / `aarch64`, commit `b7540f9`, `ci_run_id=None`, clean core `True`):**
> *(Note: committed JSON reflects local `Android/aarch64` reproduction; GitHub Actions regenerates & Sigstore-attests live `Linux/x86_64` + `Z3`/`radare2` reports on GitHub Pages. Sub-percent negative balanced deltas reflect timing noise, not speedups.)*
> - **SHA-256 Merkle Batch (`-O2`):** `+131.10%` (`full`) → **`+1.62%`** (`balanced` loop-aware)
> - **40-Kernel Native CFG & Constant Blinding:** `+86.67%` stripped BB expansion (`r=0.968` vs LLVM `dot-cfg`) | `0/50` (`0.0`) stripped constant exposure
> - **Structural IR (`opt -O3`) & MBA Pattern Oracle:** `+95.87%` stripped insns | `422 → 137` pattern hits post-`O3`
<!-- END_CANONICAL_METRICS:README -->

## Quickstart & Independent Provenance Verification

See [docs/installation.md](docs/installation.md), [docs/security-review.md](docs/security-review.md), [docs/research-paper.md](docs/research-paper.md), and [docs/benchmark-report.md](docs/benchmark-report.md).

```bash
# 1. Initialize persistent keys & independent checkpoint path once
python3 scripts/init_keys.py
set -a && source ~/.config/sentinelcore/sentinelcore.env && set +a

# 2. Run one-command independent verification (reproduction + manifest + optional OIDC attestation)
./scripts/verify_release.sh

# Or step-by-step:
./scripts/reproduce.sh
gh run download --repo mildfriend3-blip/SentinelCore --name sentinelcore-signed-benchmarks -D /tmp/sc-ci
gh attestation verify /tmp/sc-ci/benchmarks/latest_results.json --repo mildfriend3-blip/SentinelCore

# 4. Launch Control Center
python3 backend/server.py
```

> Signed Benchmark Report: [docs/benchmark-report.md](docs/benchmark-report.md) | Live CI Report & Pages Manifest: [GitHub Pages](https://mildfriend3-blip.github.io/SentinelCore/) | Raw JSON: [benchmarks/latest_results.json](benchmarks/latest_results.json) | Security Review: [docs/security-review.md](docs/security-review.md) | Threat Model: [docs/threat-model.md](docs/threat-model.md).
