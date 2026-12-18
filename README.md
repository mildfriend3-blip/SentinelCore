# SentinelCore (v2.0.0-rc.1 — Security-Hardened Release Candidate)

> **"A cryptographic data-retention and tamper-evident audit platform paired with an experimental LLVM-based code-transformation research engine."**

**SentinelCore** separates verified storage/audit engineering (**HalfLifeFS**) from experimental compiler transformation research (**MirageCC**) behind a multi-tenant, RBAC-authenticated Control Center (v2.0.0 release candidate):

1. **HalfLifeFS (`halflife-engine/`)** — Thread-safe (`RLock` + SQLite WAL + `PRAGMA secure_delete = ON`) cryptographic retention engine with per-record AES-256-GCM DEKs wrapped via local HKDF KEK (dev only), **HashiCorp Vault Transit (`VaultTransitKeyProvider`)**, or TLS-enforced KMS (`HttpKmsKeyProvider`, `require_tls=True`). Setting **`SENTINELCORE_PRODUCTION=1`** rejects in-process/co-located KEKs (`kek_resident_in_process=False`) and co-located checkpoints. Supports resumable `rotate_kek()`, `S3ObjectLockCheckpointSink`, `backup_restore_drill.py` (`RPO=0` committed events, `RTO<=10s` measured recovery, corrupted backup rejection, and explicit pre-erasure snapshot scope boundary).
2. **MirageCC (`mirage-engine/`)** — C++ LLVM 21 New Pass Manager plugin (`libMirageCC.so`) defaulting to `MIRAGE_PROFILE=balanced` with `GlobalAlias`/`stripPointerCasts()` callee resolution, `switch` CFG preservation, `LoopInfo`/call-graph heat analysis, and `isIndirectTargetCompatible` ABI checks; fail-closed Alive2-style Z3 validation over the **restricted loop-free integer IR subset** (explicit negative `unsupported_ir` tests for `fadd`, `ptr`, `getelementptr`, `atomicrmw`); `-fsanitize=undefined` + `minimize_failing_case()` ddmin fuzzing; `N=30` randomized interleaved paired `AB`/`BA` trials + paired Student-t 95% CIs (`check_regressions.py`).
3. **SentinelCore Control Center & Supply Chain (`backend/`, `dashboard/`, `.github/`)** — REST API (`v2.0.0-rc.1`) with `AuthStore(production_mode=...)` (blocking static/bootstrap tokens in prod), SSRF/redirect/256KB-capped IP-pinned JWKS fetching (`_resolve_jwks_target`, `_fetch_jwks_document`, blocking IPv4-mapped IPv6/CGNAT & 300s cache TTL, `math.isfinite` on `exp`/`nbf`), bounded `SlidingWindowRateLimiter` (`429 RATE_LIMITED`), strict security headers (`nosniff`, `DENY`, `no-referrer`, `no-store`, `CSP`), non-object JSON validation, `redact_sensitive_text()`, tenant-scoped `OperationTracker` in `/api/dependencies`, `.is_relative_to()` static traversal guard, `v2.0.0-rc.1` GitHub Pages console with explicit Simulated WebCrypto badge, SHA-pinned CI workflows, **CodeQL (`python` + `c-cpp`)**, `pip-audit`, CycloneDX SBOM (`sbom.cdx.json`), and Sigstore OIDC attestations.

<!-- BEGIN_CANONICAL_METRICS:README -->
> **Canonical Snapshot Metrics (`Android` / `aarch64`, commit `c803c92`, `ci_run_id=None`, clean core `True`):**
> *(Note: committed JSON reflects local `Android/aarch64` reproduction; GitHub Actions regenerates & Sigstore-attests live `Linux/x86_64` + `Z3`/`radare2` reports on GitHub Pages. Sub-percent negative balanced deltas reflect timing noise, not speedups.)*
> - **SHA-256 Merkle Batch (`-O2`):** `+117.60%` (`full`) → **`+0.52%`** (`balanced` loop-aware)
> - **40-Kernel Native CFG & Constant Blinding:** `+86.67%` stripped BB expansion (`r=0.968` vs LLVM `dot-cfg`) | `0/50` (`0.0`) stripped constant exposure
> - **Structural IR (`opt -O3`) & MBA Pattern Oracle:** `+95.87%` stripped insns | `422 → 137` pattern hits post-`O3`
<!-- END_CANONICAL_METRICS:README -->

## v2.0.0 Candidate Status

This is a release candidate, not a production certification. See [the v2.0.0 release gates](docs/v2.0.0-release-gates.md) for repository checks and external verification still required. The JWKS fetch path now fails closed on DNS errors, pins outbound connections to validated IP addresses, retains TLS hostname verification, and requires TLS 1.2 or newer.

## Quickstart & Independent Provenance Verification

- **v2.0.0 Release Gates:** [docs/v2.0.0-release-gates.md](docs/v2.0.0-release-gates.md)
- **Architecture & Threat Boundaries:** [docs/architecture.md](docs/architecture.md) | [docs/threat-model.md](docs/threat-model.md) | [docs/limitations.md](docs/limitations.md)
- **Engineering & Security Deep Dives:** [docs/api-reference.md](docs/api-reference.md) | [docs/configuration.md](docs/configuration.md) | [docs/crypto-design.md](docs/crypto-design.md) | [docs/erasure-guarantees.md](docs/erasure-guarantees.md) | [docs/formal-verification.md](docs/formal-verification.md) | [docs/benchmark-methodology.md](docs/benchmark-methodology.md) | [docs/disaster-recovery.md](docs/disaster-recovery.md) | [docs/operations-runbook.md](docs/operations-runbook.md)
- **Governance & Release Records:** [SECURITY.md](SECURITY.md) | [CHANGELOG.md](CHANGELOG.md) | [docs/verification-package.md](docs/verification-package.md) | [docs/security-review.md](docs/security-review.md) | [docs/production-deployment.md](docs/production-deployment.md) | [docs/installation.md](docs/installation.md) | [docs/case-study.md](docs/case-study.md) | [docs/research-paper.md](docs/research-paper.md)

**Supported Reproduction Matrix:** Linux `x86_64` / `aarch64` (`clang++ 18–21`, LLVM New Pass Manager, Python `>= 3.12`, optional `z3-solver` & `radare2`).

```bash
# 1. Initialize local dev keys & independent checkpoint path once
python3 scripts/init_keys.py
set -a && source ~/.config/sentinelcore/sentinelcore.env && set +a

# 2. Run one-command independent verification (tests + supply-chain scan + SBOM + N=30 suite + manifest)
./scripts/verify_release.sh

# 3. Verify CI-attested benchmarks & CycloneDX SBOM from GitHub OIDC Sigstore
gh run download --repo mildfriend3-blip/SentinelCore --branch release/v2.0.0-hardening --name sentinelcore-signed-benchmarks -D /tmp/sc-ci
gh run download --repo mildfriend3-blip/SentinelCore --branch release/v2.0.0-hardening --name sentinelcore-sbom -D /tmp/sc-ci
gh attestation verify /tmp/sc-ci/benchmarks/latest_results.json --repo mildfriend3-blip/SentinelCore
gh attestation verify /tmp/sc-ci/sbom.cdx.json --repo mildfriend3-blip/SentinelCore

# 4. Launch Control Center (set SENTINELCORE_PRODUCTION=1 with external Vault/OIDC/TLS for prod)
python3 backend/server.py
```

> Signed Benchmark Report: [docs/benchmark-report.md](docs/benchmark-report.md) | Live CI Report & Pages Manifest: [GitHub Pages](https://mildfriend3-blip.github.io/SentinelCore/) | Raw JSON: [benchmarks/latest_results.json](benchmarks/latest_results.json) | Security Review: [docs/security-review.md](docs/security-review.md) | Threat Model: [docs/threat-model.md](docs/threat-model.md).
