# SentinelCore (v1.5.4 — Verification Controls & ABI Coverage)

> **"A cryptographic data-retention and tamper-evident audit platform paired with an experimental LLVM-based code-transformation research engine."**

**SentinelCore** separates verified storage/audit engineering (**HalfLifeFS**) from experimental compiler transformation research (**MirageCC**) behind a multi-tenant, RBAC-authenticated Control Center (`v1.5.4`):

1. **HalfLifeFS (`halflife-engine/`)** — Thread-safe (`RLock` + SQLite WAL + `PRAGMA secure_delete = ON`) cryptographic retention engine with per-record AES-256-GCM DEKs wrapped via either local HKDF KEK, **HashiCorp Vault Transit (`VaultTransitKeyProvider`)**, or the TLS-enforced reference daemon (`HttpKmsKeyProvider` / `start_reference_kms_server`), supporting zero-downtime resumable **`rotate_kek()`** (tested under child `os._exit(137)` crashes at every checkpoint, DB/audit write failures, concurrent calls, unavailable target KMS, inconsistent rotation-state healing, and hot backup/restore recovery), strict `https://` enforcement (`tls_transport.py`), `os.fsync()`-backed atomic writes (`DirectorySyncError`), cross-process `fcntl.flock` checkpoint locking, an HMAC-checkpointed SHA-256 audit ledger with `resync_missing_checkpoints()`, **AWS SigV4 S3 Object Lock (`S3ObjectLockCheckpointSink`)** (`COMPLIANCE`/`GOVERNANCE` WORM headers), and outage/DB-loss recovery tests (`test_kms_and_worm.py`, `test_remote_resilience.py`). CI (`ubuntu-latest`) exercises live **HashiCorp Vault (`vault server -dev -dev-tls`)** + **HTTPS `moto_server` + `boto3` S3 Object Lock**, while an optional `workflow_dispatch` workflow (`.github/workflows/aws-cloud-integration.yml`) targets real AWS S3 buckets once `AWS_ROLE_ARN` and a test bucket are configured.
2. **MirageCC (`mirage-engine/`)** — C++ LLVM 21 New Pass Manager plugin (`libMirageCC.so`) defaulting to `MIRAGE_PROFILE=balanced` (preserving hot-path latency via natural-loop `LoopInfo` + fixed-point transitive/recursive call-graph analysis + calling-convention/variadic/`StructRet`/`ByVal`/`InAlloca`/return-extension ABI-attribute-scoped indirect-call matching while blinding caller constants and transforming non-loop cold code; `MIRAGE_PROFILE=full` opt-in adds full MBA + decoy CFG expansion), verified with `opt -passes=verify`, validated for the **restricted loop-free integer IR subset** via fail-closed Alive2-style Z3 refinement + target path coverage proofs (`test_llvm_formal_translation.py`, rejecting any `unknown` solver result as `solver_timeout`), `nsw`/`nuw`/PHI/loop IR tests (`test_llvm_ir_semantics.py`), 100-pair fuzzing, **`N=30` randomized interleaved paired `AB`/`BA` trials** with CPU core pinning (`os.sched_setaffinity`), **paired Student-t 95% confidence intervals** (`paired_timing_stats`), explicit `measurement_status` (`pass`/`inconclusive`/`fail`), `cpu_model`+OS+compiler environment compatibility checks & paired statistical regression gates (`check_regressions.py`), 40-kernel stripped-ELF + `dot-cfg` + independent `radare2` disassembly cross-validation, and Z3 symbolic recovery checks.
3. **SentinelCore Control Center (`backend/` + `dashboard/`)** — REST API (`v1.5.4`) with static Bearer tokens, **short-lived expiring tokens (`ttl_seconds`)**, **strict stateless OIDC/JWT verification (`RS256`, raw 64-byte `R||S` `ES256`, & `HS256` with mandatory `issuer`/`audience`/JWK `kid`+`alg`/`accepted_algs` policy, duplicate-`kid` & `>16KB` token rejection, live JWKS rollover, header-spoof immunity, and explicit role/org claim mapping)**, immediate user/`jti` revocation (`/api/users/revoke`), RBAC, adversarial-tested `org_id` isolation (`test_api.py`), `413` body limits, TLS reverse-proxy hardening ([docs/production-deployment.md](docs/production-deployment.md)), [docs/verification-package.md](docs/verification-package.md), and a live GitHub Pages console fed from CI-attested artifacts.

<!-- BEGIN_CANONICAL_METRICS:README -->
> **Canonical Snapshot Metrics (`Android` / `aarch64`, commit `4c6612a`, `ci_run_id=None`, clean core `True`):**
> *(Note: committed JSON reflects local `Android/aarch64` reproduction; GitHub Actions regenerates & Sigstore-attests live `Linux/x86_64` + `Z3`/`radare2` reports on GitHub Pages. Sub-percent negative balanced deltas reflect timing noise, not speedups.)*
> - **SHA-256 Merkle Batch (`-O2`):** `+126.45%` (`full`) → **`-1.32%`** (`balanced` loop-aware)
> - **40-Kernel Native CFG & Constant Blinding:** `+86.67%` stripped BB expansion (`r=0.968` vs LLVM `dot-cfg`) | `0/50` (`0.0`) stripped constant exposure
> - **Structural IR (`opt -O3`) & MBA Pattern Oracle:** `+95.85%` stripped insns | `422 → 137` pattern hits post-`O3`
<!-- END_CANONICAL_METRICS:README -->

## Quickstart & Independent Provenance Verification

See [docs/verification-package.md](docs/verification-package.md), [docs/case-study.md](docs/case-study.md), [docs/production-deployment.md](docs/production-deployment.md), [docs/installation.md](docs/installation.md), [docs/security-review.md](docs/security-review.md), [docs/research-paper.md](docs/research-paper.md), and [docs/benchmark-report.md](docs/benchmark-report.md).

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
