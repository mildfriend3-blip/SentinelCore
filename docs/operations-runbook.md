# SentinelCore Operations Runbook (`v2.0.0-rc.1`)

## 0. v2.0.0 Candidate JWKS Egress Requirement

The candidate resolves the configured JWKS hostname, rejects DNS failures and any non-global address (except explicitly permitted loopback development endpoints), then connects directly to a validated IP. HTTPS certificate verification and SNI use the configured hostname, with TLS 1.2 or newer required. Do not disable certificate verification or weaken the production SSRF policy. Network egress controls should independently restrict the API process to the identity provider endpoints it requires.

## 1. Strict Production Startup Checklist (`SENTINELCORE_PRODUCTION=1`)

Before exposing `backend/server.py` outside loopback development:

1. **Production Mode & KMS Custody:**
   - Set `SENTINELCORE_PRODUCTION=1`.
   - Configure `VAULT_ADDR` (`https://...`) or `SENTINELCORE_KMS_URL` (`https://...`) plus `SENTINELCORE_KMS_CA`.
   - Unset `SENTINELCORE_MASTER_KEY` and `SENTINELCORE_KEY_PATH` (forbidden in production mode by `resolve_key_provider()`).
   - `require_tls=True` rejects plaintext HTTP even if `SENTINELCORE_ALLOW_INSECURE_HTTP=1` is set; that override cannot weaken strict-mode KMS/Vault transport.
2. **External Immutable Audit Sink:**
   - Configure remote TLS checkpointing or AWS S3 Object Lock (`S3ObjectLockCheckpointSink`, `COMPLIANCE` mode, `require_tls=True`). Co-located local checkpoint paths are rejected when `SENTINELCORE_PRODUCTION=1`.
3. **OIDC Authentication & TLS Proxy:**
   - Set `SENTINELCORE_OIDC_ISSUER`, `SENTINELCORE_OIDC_AUDIENCE`, `SENTINELCORE_OIDC_ALLOWED_ALGS` (default `ES256,RS256`), and HTTPS `SENTINELCORE_OIDC_JWKS_URL`.
   - Note: `validate_jwks_url()` blocks private/link-local SSRF targets, non-HTTPS schemes (outside loopback tests), HTTP redirects (non-200 responses are rejected by `_fetch_jwks_document()`), and `>256KB` JWKS payloads (`MAX_JWKS_BYTES = 262144`).
   - Place `deploy/Caddyfile` (or Envoy/NGINX) in front of `backend/server.py` and set `SENTINELCORE_TLS_TERMINATED=1` when binding non-loopback interfaces.

## 2. Health, Dependency & Operations Telemetry

- `GET /api/health` — Returns service version (`2.0.0-rc.1`), `release_channel` (`release-candidate`), status, and runtime checks.
- `GET /api/dependencies` — Reports storage/KMS readiness (`production_mode`, `kek_resident_in_process`, active KEK version, latest rotation status, checkpoint sink state) and tenant-scoped `OperationTracker` counters.

## 3. Rate Limiting & Token Revocation

- Control Center enforces bounded sliding-window per-client rate limiting (`SlidingWindowRateLimiter`, ignoring untrusted `X-Forwarded-For` unless `SENTINELCORE_TLS_TERMINATED=1` and direct peer is in `SENTINELCORE_TRUSTED_PROXIES`), returning HTTP `429` (`RATE_LIMITED`) with `Retry-After`. In multi-instance deployments, enforce distributed rate limits at the ingress proxy/gateway.
- Emergency credential invalidation: revoke static/issued users or JWT `jti` claims via `POST /api/users/revoke`, or revoke wrapping keys at HashiCorp Vault / external KMS (`/v1/revoke`).

## 4. Incident Playbook

1. **Suspected Token Compromise:** Call `POST /api/users/revoke` for affected username/`jti`; verify rejection (`401`) on subsequent API requests; rotate IdP signing key (`kid`) in Vault/IdP JWKS.
2. **KEK Compromise / Scheduled Rotation:** Invoke `HalfLifeEngine.rotate_kek()`; inspect `/api/dependencies` (`latest_rotation`); run `verify_chain()` to confirm zero broken links.
3. **Database Corruption / Node Loss:** Halt writers, restore latest verified hot backup with SHA-256 verification (`IdempotentCheckpointStore.restore_from()`), run `resync_missing_checkpoints()`, run `verify_chain()`, and check `scripts/backup_restore_drill.py`.
4. **Release Supply-Chain Failure:** `python3 scripts/security_scan.py` and `python3 scripts/test_supply_chain_gate.py` diagnose workflow SHA pinning issues, AST SAST patterns, secret matches, or stale/invalid `sbom.cdx.json` (`python3 scripts/generate_sbom.py`).
