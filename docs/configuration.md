# SentinelCore Configuration & Security Implications (`v2.0.0-rc.1`)

## 1. Production Mode & Key Custody (`halflife-engine/`)

| Variable | Default | Production Requirement (`SENTINELCORE_PRODUCTION=1`) | Security Implication |
| --- | --- | --- | --- |
| `SENTINELCORE_PRODUCTION` | unset (`0`) | Set to `1` | Fail-closed switch: disables in-process KEKs, `.master.key`, co-located checkpoints, static/bootstrap tokens, un-proxied external binds, and loopback JWKS HTTP |
| `SENTINELCORE_VAULT_ADDR` / `VAULT_ADDR` | unset | HTTPS URL (`https://...`) | Routes DEK wrap/unwrap/rotate to HashiCorp Vault Transit (`_kek == b""`). Non-loopback HTTP blocked |
| `SENTINELCORE_VAULT_TOKEN` / `VAULT_TOKEN` | unset | Required with Vault | Vault authentication secret; scrubbed from logs via `redact_sensitive_text()` (`hvs.*`) |
| `SENTINELCORE_VAULT_KEY` / `SENTINELCORE_VAULT_MOUNT` | `halflifefs-kek` / `transit` | Configured Transit key (`derived=true`) | Derived flag binds AES-256-GCM AAD `context` |
| `SENTINELCORE_KMS_URL` | unset | HTTPS KMS URL (if not using Vault) | External TLS KMS (`require_tls=True` enforced in prod) |
| `SENTINELCORE_KMS_TOKEN` | `""` | Strong bearer secret | Authenticates KMS requests; redacted in logs |
| `SENTINELCORE_KMS_CA` / `VAULT_CACERT` | system CA | Pin private/enterprise CA path | Prevents MITM with rogue system CAs in internal Vault/KMS clusters |
| `SENTINELCORE_KMS_CLIENT_CERT` / `_KEY` | unset | Recommended mTLS pair | Mutual TLS authentication to internal KMS/Vault |
| `SENTINELCORE_REQUIRE_TLS` | unset (`0`) | Forced `1` in prod | Blocks plaintext `http://` KMS connections |
| `SENTINELCORE_MASTER_KEY` | unset | **Forbidden (`PermissionError`)** | Holds master KEK in process memory (dev/reproduction only) |
| `SENTINELCORE_KEY_PATH` | unset | **Forbidden (`PermissionError`)** | Local master keyfile on disk (dev/reproduction only) |
| `SENTINELCORE_AUDIT_KEY` | derived from KEK | Recommended independent 256-bit hex secret | Separates audit-chain HMAC signing key from DEK wrapping key |
| `SENTINELCORE_DATA_DIR` | `./data` | Isolated encrypted volume | SQLite WAL DB path |
| `SENTINELCORE_CHECKPOINT_PATH` | co-located dev fallback | Outside `DATA_DIR` (or remote/S3 sink; **co-located forbidden in prod**) | Prevents single-directory overwrite erasing DB and local checkpoints together |
| `SENTINELCORE_STRICT_CHECKPOINTS` | unset (`0`) | Optional (`1`) | Compensates/rolls back SQLite commit on remote checkpoint failure |
| `SENTINELCORE_ALLOW_UNSYNCED_DIR` | unset (`0`) | Keep `0` in prod | Bypasses `DirectorySyncError` only on filesystems returning `EINVAL`/`ENOTSUP` on `O_DIRECTORY` `fsync` |

## 2. Control Center Auth, SSRF & Network (`backend/`)

| Variable | Default | Production Requirement | Security Implication |
| --- | --- | --- | --- |
| `SENTINELCORE_OIDC_ISSUER` | unset | **Mandatory in prod** | Exact `iss` claim required in every verified JWT |
| `SENTINELCORE_OIDC_AUDIENCE` | unset | **Mandatory in prod** | Exact `aud` claim required |
| `SENTINELCORE_OIDC_JWKS_URL` | unset | Public HTTPS IdP JWKS URL | DNS-pinned per fetch (no TOCTOU rebinding), HTTP redirects blocked, private/CGNAT/IPv4-mapped IPv6 blocked, 256KB max response, 300s cache TTL |
| `SENTINELCORE_OIDC_JWKS_JSON` / `_HS256_SECRET` | unset | Prefer remote JWKS over static HS256 | Static key material alternative for offline/test verifiers |
| `SENTINELCORE_OIDC_ALLOWED_ALGS` | `RS256,ES256` (+`HS256` if set) | Restrict to asymmetric algs (`ES256,RS256`) | Prevents algorithm confusion even if multiple key types exist |
| `SENTINELCORE_OIDC_ROLE_CLAIM` / `_ORG_CLAIM` / `_CLAIM_MAP_JSON` | `role` / `org_id` | Explicit `role_map` & `org_map` | Fail-closed IdP claim translation |
| `SENTINELCORE_STRICT_SSRF` | `0` (`1` when prod) | `1` in prod | Disables loopback IP/HTTP exceptions in JWKS URL validation |
| `SENTINELCORE_HOST` / `SENTINELCORE_PORT` | `127.0.0.1` / `8080` | `127.0.0.1` behind `deploy/Caddyfile` | Non-loopback refused in prod without `SENTINELCORE_TLS_TERMINATED=1` |
| `SENTINELCORE_TLS_TERMINATED` | `0` | `1` only behind TLS reverse proxy | Confirms external HTTPS termination before non-loopback bind |
| `SENTINELCORE_TRUSTED_PROXIES` | `""` | Exact proxy IP(s), e.g. `127.0.0.1` | Controls whether `X-Forwarded-For` is trusted for rate limiting; untrusted headers are ignored |
| `SENTINELCORE_CORS_ORIGINS` | `http://127.0.0.1:8080,http://localhost:8080` | Exact console origin(s) | Tightens browser cross-origin access |
| `SENTINELCORE_RATE_LIMIT_RPM` | `300` | Tune per API SLA | Bounded sliding-window per-client RPM cap (`429 RATE_LIMITED`). Note: single-instance memory limiter; multi-instance clusters also enforce distributed limits at L7 proxy |
| `SENTINELCORE_MAX_BODY_BYTES` | `1048576` (1 MiB) | Bounded | Enforces `413 Payload Too Large` against memory exhaustion |
| `SENTINELCORE_ADMIN_TOKEN` | random dev token | **Disabled (`None`) in prod** | Static local bootstrap admin secret (dev only) |

## 3. MirageCC Compiler Pass (`mirage-engine/`)

| Variable | Default | Purpose | Security / Correctness Implication |
| --- | --- | --- | --- |
| `MIRAGE_PROFILE` | `balanced` | `balanced` vs `full` | `balanced` skips hot natural-loop & ABI-compatible hot-callee overhead; `full` maximizes static transforms |
| `MIRAGE_SEED` | random non-zero 64-bit | Deterministic reproducible blinding | Only resists static literal scanning; recoverable dynamically/symbolically |
| `MIRAGE_MBA_BUDGET` | `32` (`balanced`) / `192` (`full`) | Per-module MBA cap | Bounds code bloat and compile latency |
| `MIRAGE_BLIND_CONSTANTS` | `1` | Toggle 2-share constant blinding | Set `0` to disable for ablation benchmarks |
| `MIRAGE_REPORT_PATH` | unset | JSONL metrics output | Used by benchmark/verification harnesses |
