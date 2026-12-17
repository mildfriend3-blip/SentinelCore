# Changelog

## [v2.0.0-rc.1] — Release Candidate (not final)

### Security hardening

- JWKS DNS resolution now fails closed; every DNS answer is checked and mixed public/private answers are rejected.
- JWKS retrieval connects directly to a validated IP address to prevent DNS-rebinding time-of-check/time-of-use gaps, while preserving HTTPS SNI and certificate hostname verification.
- Redirects are not followed, response size is bounded, and malformed/user-info URLs and non-object JSON responses are rejected.
- JWKS TLS now explicitly requires TLS 1.2 or newer; added focused egress/TLS regression tests and made them mandatory in CI.
- Added [v2.0.0 release gates](docs/v2.0.0-release-gates.md), explicitly separating automated checks from live infrastructure and independent-review requirements.

### Release status

This is a release candidate. It is not a final production sign-off. Live AWS Object Lock, multi-node HA Vault, production TLS deployment, multi-region failover, and independent third-party security review remain external gates.

---

# Changelog

## [v1.6.0] — 2026-12-17

### Added & Hardened

- **Supply-Chain & CI Hardening (`.github/workflows/`, `scripts/`):**
  - Pinned every `uses:` step in `ci.yml`, `codeql.yml`, and `aws-cloud-integration.yml` to immutable 40-character GitHub commit SHAs with top-level `permissions: {}` and minimal per-job permissions.
  - Added `.github/workflows/codeql.yml` (Python + C/C++ MirageCC plugin) and `.github/dependabot.yml`.
  - Added `scripts/generate_sbom.py` (`sbom.cdx.json`), `scripts/security_scan.py` (workflow SHA enforcement, Python AST checks for `shell=True`, `pickle.load`/`loads`, f-string SQL `execute()`, secret scanning, SBOM validation, and `evaluate_release_gate()`), and `scripts/test_supply_chain_gate.py`.
  - Added CI `supply-chain-security` job running `pip-audit`, SBOM generation + OIDC Sigstore attestation, and security gate checks before `deploy-pages`.
- **HalfLifeFS Production Custody & DR Scope (`halflife-engine/`, `scripts/backup_restore_drill.py`):**
  - Added `SENTINELCORE_PRODUCTION=1` (`production_mode`) across `resolve_key_provider()` and `HalfLifeEngine`, rejecting explicit/env/co-located KEKs and co-located checkpoints in production mode while exposing `production_mode` and `kek_resident_in_process` in `key_management_status()`.
  - Extended `scripts/backup_restore_drill.py` with measured `rto_elapsed_ms` vs `RTO_TARGET_MS = 10000.0`, `rpo_lost_committed_events` vs `RPO_MAX_LOST_COMMITTED_EVENTS = 0`, SHA-256 corrupted backup rejection (`corrupted_backup_rejected`), and explicit pre-erasure local snapshot boundary testing (`pre_erasure_local_snapshot_still_readable`).
- **Control Center Security (`backend/auth.py`, `backend/server.py`):**
  - Added JWKS URL validation (`validate_jwks_url`, `SSRFBlockedError`), HTTP redirect disabling (`_NoRedirectHandler`), and `MAX_JWKS_BYTES = 262144` body cap.
  - Added `AuthStore(..., production_mode=...)` blocking static bearer tokens and bootstrap admin token issuance in production mode.
  - Added `SlidingWindowRateLimiter` (`429 RATE_LIMITED` + `Retry-After`), `OperationTracker` + `GET /api/operations`, `GET /api/dependencies` (exposing active KEK version and latest rotation), `_validate_safe_id()`, `.is_relative_to()` static path traversal guard, and `redact_sensitive_text()`.
- **MirageCC Alias, Sanitizer & Formal Negative Tests (`mirage-engine/`):**
  - Updated `MiragePass.cpp` `resolveDirectCallee` to unwrap `GlobalAlias` targets and `stripPointerCasts()` chains alongside `switch` CFG edge preservation.
  - Added `-fsanitize=undefined -fno-sanitize-recover=all` fuzz validation, `minimize_failing_case()` ddmin reducer in `fuzz_equivalence.py`, and negative `unsupported_ir` tests (`fadd`, `ptr`, `gep`, `atomicrmw`) in `test_llvm_formal_translation.py`.
- **Dashboard & Documentation (`dashboard/index.html`, `docs/`):**
  - Upgraded `dashboard/index.html` to `v1.6.0` with health/dependency/rotation/operations status panel, explicit Simulated WebCrypto vs External KMS badge, tenant filter, per-record verification, XSS-safe escaping (`esc()`), Full vs Balanced comparison bars with 95% CIs, and Reproducibility commands.
  - Added `SECURITY.md`, `CHANGELOG.md`, `docs/crypto-design.md`, `docs/erasure-guarantees.md`, `docs/formal-verification.md`, `docs/benchmark-methodology.md`, `docs/disaster-recovery.md`, `docs/operations-runbook.md`, and `docs/limitations.md`; expanded `docs/architecture.md` with System, Data-Flow, and Threat-Boundary Mermaid diagrams.

### Remaining External Gates (Unchanged & Explicitly Unclaimed)

- Executing `.github/workflows/aws-cloud-integration.yml` against a real provisioned AWS S3 Object Lock bucket (repository has no `AWS_ROLE_ARN` secret configured).
- Production HA HashiCorp Vault cluster validation, external TLS reverse-proxy (`deploy/Caddyfile`) & multi-region failover validation, and independent third-party human security review.

## [v1.5.4] — 2026-12-16

- Verification controls & ABI coverage milestone (`paired_timing_stats`, `inconclusive` gating, `StructRet`/`ByVal`/`InAlloca` matching, separated `ci-linux-x86_64` vs `local-android-aarch64` release assets).
