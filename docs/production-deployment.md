# SentinelCore v2.0.0-rc.1 Production Deployment & Recovery Guide

This guide documents production configuration for **HalfLifeFS**, **Control Center Auth**, and **MirageCC**. Always verify TLS termination, key custody boundaries, and backup/recovery procedures before deploying outside local development.

---

## 1. Managed HashiCorp Vault Transit (KEK Custody & Rotation)

1. Enable strict production enforcement (`SENTINELCORE_PRODUCTION=1`) alongside HTTPS Vault Transit / KMS (`SENTINELCORE_MASTER_KEY`, `.master.key`, and co-located checkpoints are refused in production mode). See [docs/operations-runbook.md](operations-runbook.md) for the full startup checklist and [docs/disaster-recovery.md](disaster-recovery.md) for RPO/RTO verification.
2. Enable Transit engine and create a **derived** AES-256-GCM96 key (required so HalfLifeFS binds `aad` via Vault `context`):
   ```bash
   vault secrets enable transit
   vault write -f transit/keys/halflifefs-kek type=aes256-gcm96 derived=true
   ```
2. Configure environment variables (HTTPS TLS + CA pinning required on non-loopback endpoints):
   ```bash
   export SENTINELCORE_VAULT_ADDR="https://vault.internal.example:8200"
   export SENTINELCORE_VAULT_KEY="halflifefs-kek"
   export SENTINELCORE_KMS_CA="/etc/sentinelcore/certs/vault-ca.pem"
   export SENTINELCORE_VAULT_TOKEN="<short-lived-vault-token>"
   ```
3. **Zero-Downtime KEK Rotation:** Call `HalfLifeEngine.rotate_kek()` periodically (backed by `/v1/transit/keys/halflifefs-kek/rotate` and `/v1/transit/rewrap/...`). All active records re-wrap their DEKs cleanly without re-encrypting payload blobs; destroyed records remain erased.

---

## 2. AWS S3 Object Lock (COMPLIANCE Immutability)

1. Provision an S3 bucket with Object Lock **at bucket creation time** (`COMPLIANCE` default retention + versioning required):
   ```bash
   aws s3api create-bucket --bucket sentinelcore-worm-audit --object-lock-enabled-for-bucket
   aws s3api put-object-lock-configuration --bucket sentinelcore-worm-audit \
     --object-lock-configuration '{"ObjectLockEnabled":"Enabled","Rule":{"DefaultRetention":{"Mode":"COMPLIANCE","Days":365}}}'
   ```
2. Use `S3ObjectLockCheckpointSink(..., lock_mode="COMPLIANCE", retention_days=365, require_tls=True)` and verify live integration with `.github/workflows/aws-cloud-integration.yml` (`workflow_dispatch`).

---

## 3. OIDC / Short-Lived Authentication & TLS Reverse Proxy

1. Configure mandatory OIDC JWT verification (`ISSUER` and `AUDIENCE` are required at startup) and optional IdP claim mapping on `backend/server.py`:
   ```bash
   export SENTINELCORE_OIDC_JWKS_URL="https://idp.internal.example/.well-known/jwks.json"
   export SENTINELCORE_OIDC_ISSUER="https://idp.internal.example/"
   export SENTINELCORE_OIDC_AUDIENCE="sentinelcore-api"
   export SENTINELCORE_OIDC_ALLOWED_ALGS="ES256,RS256"
   export SENTINELCORE_OIDC_ROLE_CLAIM="groups"
   export SENTINELCORE_OIDC_ORG_CLAIM="tenant"
   export SENTINELCORE_OIDC_CLAIM_MAP_JSON='{"roles":{"sec-admins":"admin","sec-ops":"operator"},"orgs":{"ext-acme":"acme"}}'
   ```
2. Issue short-lived local tokens via `POST /api/users` with `"ttl_seconds": 3600`, and immediately revoke compromised users or JWT `jti` values via `POST /api/users/revoke`.
3. Terminate HTTPS externally using [deploy/Caddyfile](../deploy/Caddyfile) (`SENTINELCORE_TLS_TERMINATED=1` required for non-loopback binds).

---

## 4. Incident & Failure Recovery Playbook

- **Transient KMS / Vault Outage:** Operations fail safely without corrupting SQLite (`test_kms_temporary_outage_and_recovery_preserves_integrity`). Restore KMS/Vault reachability with persistent key storage and resume reads.
- **Transient Checkpoint Service Outage:** Audit events remain queued inside SQLite `checkpoint_outbox`. Once the endpoint recovers, call `engine.audit.reconcile_checkpoints()` or wait for the next event flush.
- **Database Loss / Corruption:** Restore authenticated hot SQLite backup via `IdempotentCheckpointStore.restore_from(..., expected_sha256=...)`, run `engine.audit.resync_missing_checkpoints()`, and verify `engine.audit.verify_chain()["valid"] == True`.
