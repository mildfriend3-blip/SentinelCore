# Security Policy (`SentinelCore`)

## Supported Versions

| Release / Branch | Status | Support Scope |
| --- | --- | --- |
| `v2.0.0-rc.1` / `release/v2.0.0-hardening` | Preview | Candidate hardening under review; not production-certified or finally released |
| `v1.6.0` / `main` | Active | Full security fixes, CI attestation, CodeQL & SBOM gates |
| `< v1.6.0` | End-of-life | Upgrade to `v1.6.0` |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately rather than opening public GitHub issues with exploit payloads:

1. Open a **GitHub Security Advisory** draft (`Security -> Advisories -> Report a vulnerability`) on `mildfriend3-blip/SentinelCore`.
2. Include affected file path(s), reproduction steps, deployment mode (`SENTINELCORE_PRODUCTION=1` vs local development), and impact assessment.
3. Initial triage acknowledgment target: **72 hours**.

## Production Security Boundary (`SENTINELCORE_PRODUCTION=1`)

SentinelCore separates **local/developer evaluation defaults** from **fail-closed production enforcement**:

- Setting `SENTINELCORE_PRODUCTION=1` causes `resolve_key_provider()` (`halflife-engine/encryption/key_provider.py`), `HalfLifeEngine` (`halflife-engine/core/engine.py`), `AuthStore` (`backend/auth.py`), and `validate_startup_security_config()` (`backend/server.py`) to **refuse startup** if any of the following insecure settings are present:
  - Plaintext local `SENTINELCORE_MASTER_KEY`, `SENTINELCORE_KEY_PATH`, `explicit_master_key`, or co-located `.master.key` fallback (`kek_resident_in_process` is forced `False`).
  - Missing HTTPS Vault Transit (`VAULT_ADDR` / `SENTINELCORE_VAULT_ADDR`) or HTTPS KMS (`SENTINELCORE_KMS_URL`).
  - Co-located local file checkpoints instead of TLS remote WORM / S3 Object Lock sinks.
  - Non-loopback `backend/server.py` bind without `SENTINELCORE_TLS_TERMINATED=1`.
  - OIDC JWT validation not configured (`SENTINELCORE_OIDC_ISSUER`, `SENTINELCORE_OIDC_AUDIENCE`, `SENTINELCORE_OIDC_JWKS_URL` or `SENTINELCORE_OIDC_HS256_SECRET`).
  - Static bearer tokens or static bootstrap admin tokens (`create_user()` / `AuthStore(production_mode=True)`).
- See [docs/limitations.md](docs/limitations.md) for external deployment prerequisites not exercised by repository CI alone (real AWS S3 Object Lock account buckets, HA Vault clusters, TLS reverse proxy deployment, and independent human audit).

## Supply-Chain Controls

- All GitHub Actions in `.github/workflows/` are pinned to immutable 40-character commit SHAs with top-level `permissions: {}` and least-privilege job permissions.
- Pushes and pull requests run CodeQL SAST (`python` & `c-cpp`), `pip-audit`, Python AST SAST / secret scanning (`scripts/security_scan.py`), and CycloneDX SBOM generation (`scripts/generate_sbom.py`). Pushes to `main` and `release/v2.0.0-hardening` also produce Sigstore OIDC artifact attestations (`actions/attest-build-provenance`). Dependabot supplies dependency update proposals.
