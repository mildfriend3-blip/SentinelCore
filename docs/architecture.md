# SentinelCore v2.0.0-rc.1 Architecture

SentinelCore pairs a cryptographic data-retention and tamper-evident audit platform (**HalfLifeFS**) with an experimental LLVM code-transformation research platform (**MirageCC**) behind a multi-tenant, RBAC/OIDC-authenticated **Control Center**:

## 1. System Topology

```mermaid
flowchart TB
    Client["Admin / Tenant Client / Browser"] -->|"HTTPS (Caddy TLS Proxy)"| Auth["Control Center Auth & RBAC (backend/server.py)"]
    Auth -->|"IP-Pinned JWKS / Rate Limiter / Redaction"| Ops["OperationTracker (embedded in /api/dependencies) & /api/health"]
    Auth -->|"Authenticated Tenant Calls (org_id)"| HL["HalfLifeFS Engine (halflife-engine/)"]
    Auth -->|"Benchmark & Analysis API"| MC["MirageCC Engine (mirage-engine/)"]
    HL -->|"AES-256-GCM DEK Wrap / Rewrap"| KMS["HashiCorp Vault Transit / HTTPS KMS"]
    HL -->|"SHA-256 Chain + Outbox"| WORM["AWS S3 Object Lock (COMPLIANCE) / Remote WORM"]
    MC -->|"Opt Pipeline + ABI Checks"| Z3["Alive2-Style Z3 Validator & Radare2 Cross-Check"]
```

## 2. Cryptographic & Audit Data Flow

```mermaid
flowchart LR
    Plain["Plaintext Payload + (record_id, policy_id)"] -->|"256-bit Random DEK (AES-256-GCM + AAD)"| CT["Ciphertext Stored in SQLite WAL"]
    DEK["Per-Record DEK"] -->|"Envelope Wrap (https:// Vault / KMS)"| WDEK["Wrapped DEK + nonce + kek_version"]
    WDEK -->|"destroy_record_key() + secure_delete=ON"| Scrub["Scrubbed Keystore (InvalidTag on unwrap)"]
    HL_Ev["Mutation Event"] -->|"Same SQLite Tx"| Outbox["audit_events + checkpoint_outbox"]
    Outbox -->|"Idempotent (seq, entry_hash)"| Sink["S3 Object Lock / Remote Checkpoint Store"]
```

## 3. Trust & Threat Boundaries

```mermaid
flowchart TD
    Internet["Untrusted Network / Tenant Requests"] -->|"Boundary 1: External TLS Proxy + Caddy Headers"| API["Control Center API (127.0.0.1 / TLS Terminated)"]
    API -->|"Boundary 2: OIDC JWT + IP-Pinned JWKS + SSRF Block"| Tenant["Isolated Tenant Context (org_id)"]
    Tenant -->|"Boundary 3: SENTINELCORE_PRODUCTION=1"| NonExpKMS["Non-Exportable External KMS / Vault (Zero In-Process KEK)"]
    API -->|"Boundary 4: Pipeline Supply Chain"| CI["SHA-Pinned Workflows + CodeQL + pip-audit + CycloneDX SBOM + Sigstore"]
    Snapshot["Pre-Erasure Disk/VM Snapshot Boundary"] -.->|"Mitigated by External KMS Revocation, Not Retroactive on Local KEK"| ScrubNote["Live DB Erasure Verified (verify_deletion)"]
```

## 4. Component Overview

- **HalfLifeFS (`halflife-engine/`)** — See [docs/crypto-design.md](crypto-design.md), [docs/erasure-guarantees.md](erasure-guarantees.md), and [docs/disaster-recovery.md](disaster-recovery.md).
  - Enforces `SENTINELCORE_PRODUCTION=1` via `resolve_key_provider()` and `HalfLifeEngine`, rejecting explicit/env/co-located KEKs and co-located checkpoints while surfacing `production_mode` and `kek_resident_in_process`.
  - Executes resumable `rotate_kek()` across `VaultTransitKeyProvider`, `HttpKmsKeyProvider`, and `S3ObjectLockCheckpointSink`, plus `scripts/backup_restore_drill.py` (`rpo_lost_committed_events == 0`, `rto_elapsed_ms <= 10000 ms`, corrupted backup rejection, pre-erasure snapshot scope test).
- **MirageCC (`mirage-engine/`)** — See [docs/formal-verification.md](formal-verification.md) and [docs/benchmark-methodology.md](benchmark-methodology.md).
  - `libMirageCC.so` supports `GlobalAlias` + `stripPointerCasts()` resolution (`resolveDirectCallee`), `switch` CFG preservation, `LoopInfo`/callgraph heat analysis (`MIRAGE_PROFILE=balanced|full`), `isIndirectTargetCompatible`, fail-closed Alive2-style Z3 translation proofs (`fadd`/`ptr`/`gep`/`atomicrmw` -> `unsupported_ir`), and `-fsanitize=undefined` + `minimize_failing_case()` ddmin fuzzing.
- **Control Center & Supply Chain (`backend/`, `dashboard/`, `.github/`)** — See [docs/api-reference.md](api-reference.md), [docs/configuration.md](configuration.md), [docs/operations-runbook.md](operations-runbook.md), [SECURITY.md](../SECURITY.md), and [docs/limitations.md](limitations.md).
  - Enforces JWKS SSRF/redirect/size caps (`_resolve_jwks_target`, IP-pinned `_fetch_jwks_document`, `MAX_JWKS_BYTES`, IPv4-mapped IPv6/CGNAT block, 300s cache TTL), bounded `SlidingWindowRateLimiter` (`429 RATE_LIMITED`), strict security headers (`X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`, `CSP`), non-object JSON validation, `redact_sensitive_text()`, `.is_relative_to()` path traversal blocking, tenant-scoped `OperationTracker` inside `/api/dependencies`, SHA-pinned CI workflows with CodeQL + `pip-audit` + CycloneDX SBOM (`sbom.cdx.json`) + OIDC Sigstore provenance attestations.
