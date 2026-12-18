# SentinelCore Control Center REST API Reference (`v2.0.0-rc.1`)

All endpoints under `/api/*` (except `GET /api/health`) require `Authorization: Bearer <token>` and enforce server-side RBAC (`reader`, `operator`, `auditor`, `admin`), tenant isolation (`org_id`), JSON object body validation (`400`), `MAX_BODY_BYTES` payload limits (`413`), and sliding-window rate limiting (`429 RATE_LIMITED` + `Retry-After`).

Every response emits strict security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on `/api/*` JSON responses).

---

## 1. Authentication Examples

### Local Development / Expiring Bearer Token
```bash
export API="http://127.0.0.1:8080"
export TOKEN="<admin-or-user-bearer-token>"

curl -sS -H "Authorization: Bearer $TOKEN" "$API/api/whoami"
```

### Provision a Short-Lived Tenant Operator Token (Dev/Non-Production Mode)
*(Disabled automatically when `SENTINELCORE_PRODUCTION=1`; production uses external OIDC/JWT issuers.)*
```bash
curl -sS -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"username":"ops-acme","org_id":"acme","role":"operator","ttl_seconds":3600}' \
  "$API/api/users"
```

### Production OIDC/JWT Bearer Token
```bash
curl -sS -H "Authorization: Bearer $OIDC_ACCESS_TOKEN" "$API/api/dependencies"
```

---

## 2. Endpoint Reference

| Method & Path | Permission | Org Isolation | Purpose |
| --- | --- | --- | --- |
| `GET /api/health` | Public (rate-limited) | N/A | Returns `status`, `version` (`2.0.0-rc.1`), `release_channel`, `production_mode`, `oidc_configured` |
| `GET /api/whoami` | Any valid token | Caller principal | Returns authenticated `username`, `org_id`, `role`, `auth_mode`, and `key_management` status |
| `GET /api/dependencies` | `audit:read` or `records:list` | Scoped to caller `org_id` unless `admin` | Component health (`halflife_db`, `key_management`, `audit_checkpoints`, `oidc_auth`, `mirage_pass_plugin`) & tenant-scoped recent operations |
| `GET /api/policies` | `policies:list` | Shared catalog | Lists retention policies (`ephemeral-10s`, etc.) |
| `GET /api/records` | `records:list` | Scoped to caller `org_id` unless `admin` | Lists encrypted metadata records |
| `POST /api/records` | `records:create` | Caller `org_id` enforced (`403` cross-org unless `admin`) | Encrypts payload (`content` or strict base64 `content_b64`), stores wrapped DEK |
| `POST /api/records/{id}/read` | `records:read` | `403` on cross-org access unless `admin` | Decrypts live record (`410 RECORD_EXPIRED` if erased/expired) |
| `POST /api/records/{id}/hold` | `records:hold` | `403` on cross-org access unless `admin` | Sets/clears legal hold (`{"hold": true}` boolean) |
| `POST /api/records/{id}/destroy` | `records:destroy` | `403` on cross-org access unless `admin` | Destroys record DEK (`verify_deletion()`, `409 LEGAL_HOLD_ACTIVE` if held) |
| `POST /api/records/{id}/verify` | `records:verify` | `403` on cross-org access unless `admin` | Verifies DEK keystore scrubbing + `InvalidTag` unwrap rejection |
| `POST /api/expire` | `records:expire` | Scoped to caller `org_id` unless `admin` | Sweeps and destroys due expired records |
| `GET /api/audit` | `audit:read` | Scoped to caller `org_id` unless `admin` | Lists hash-chained audit events and chain verification result |
| `GET /api/report?format=json\|csv\|markdown` | `report:export` | Scoped to caller `org_id` unless `admin` | Exports tamper-evident audit report |
| `GET /api/benchmarks` | `benchmarks:view` | Shared read-only | Returns committed `benchmarks/latest_results.json` telemetry |
| `POST /api/benchmarks/run` | `benchmarks:run` | Admin only | Re-runs `run_full_suite(write_output=True)` |
| `POST /api/recovery` | `recovery:audit` | Admin only | Audits WAL/outbox crash recovery (`audit_crash_recovery()`) |
| `GET /api/users` | `users:manage` | Admin only | Lists users without `token_hash` |
| `POST /api/users` | `users:manage` | Admin only | Creates short-lived local token (`403` in `SENTINELCORE_PRODUCTION=1`) |
| `POST /api/users/revoke` | `users:manage` | Admin only | Revokes local user or OIDC JWT `jti` immediately |

## 3. Common Error Codes

- `400`: Malformed JSON, non-object JSON payload, invalid scalar type (`bool` for `int`, bad `content_b64`), or invalid ID pattern (`[A-Za-z0-9_.:@-]{1,96}`).
- `401`: Missing/expired/revoked token, failed OIDC signature/claims check, or removed JWKS key.
- `403`: Missing RBAC permission or cross-tenant `org_id` access attempt.
- `409`: `LEGAL_HOLD_ACTIVE` preventing destruction or checkpoint hash conflict (`409`).
- `410`: `RECORD_EXPIRED` (cryptographically erased record).
- `413`: Request exceeds `SENTINELCORE_MAX_BODY_BYTES`.
- `429`: `RATE_LIMITED` (`Retry-After` header included).
