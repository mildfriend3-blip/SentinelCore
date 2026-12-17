# SentinelCore v1.5 Architecture

SentinelCore pairs a cryptographic data-retention engine with an experimental LLVM code-transformation research platform behind a multi-tenant, RBAC-authenticated control plane:

```
                   +---------------------------------------+
                   |     SentinelCore Control Center       |
                   |  Bearer Auth / RBAC / Tenant Isolation |
                   +-------------------+-------------------+
                                       |
                 +---------------------+---------------------+
                 |                                           |
                 v                                           v
+---------------------------------+     +---------------------------------+
|         HalfLifeFS Engine       |     |         MirageCC Engine         |
|  - AES-256-GCM per-record DEKs  |     |  - LLVM 21 New Pass Manager     |
|  - Persistent KeyProvider       |     |  - MBA rewrites (add/sub/xor)   |
|  - SQLite WAL + secure_delete   |     |  - Algebraic opaque predicates  |
|  - explicit fsync_dir + flock     |     |  - LoopInfo + decoy CFG diamond |
+---------------------------------+     +---------------------------------+
```

## 1. HalfLifeFS (`halflife-engine/`)
- **Encryption & Key Management**: Every record gets a random 256-bit DEK wrapped via `KeyProvider` (`VaultTransitKeyProvider` via `VAULT_ADDR`/`SENTINELCORE_VAULT_ADDR`, TLS-enforced `HttpKmsKeyProvider` via `SENTINELCORE_KMS_URL`, `SENTINELCORE_MASTER_KEY` / HKDF subkeys, or file). Non-loopback endpoints refuse plain `http://` unless explicitly overridden, and self-signed/private CAs are pinned via `ca_file`/`SENTINELCORE_KMS_CA`. Metadata (`record_id`, `policy_id`) is bound via AES-256-GCM AAD.
- **Cryptographic Erasure**: Destroying a record scrubs `wrap_nonce` and `wrapped_dek` under `PRAGMA secure_delete = ON`, then `verify_deletion()` asserts keystore scrubbing, KEK unwrap failure (`InvalidTag`), and `secure_delete`.
- **Audit Ledger & Checkpoints**: Events are SHA-256 hash-chained, HMAC-SHA256 signed, and anchored via idempotent `(seq, entry_hash)` `CheckpointSink` (`FileCheckpointSink` with `fcntl.flock` + `os.fsync()` + `DirectorySyncError`, **AWS SigV4 `S3ObjectLockCheckpointSink`** for external S3 Object Lock `COMPLIANCE`/`GOVERNANCE` storage, or TLS-capable `RemoteAppendCheckpointSink` tested against the loopback SQLite WAL `IdempotentCheckpointStore` reference server) with `checkpoint_outbox` + `resync_missing_checkpoints()` gap recovery.

## 2. MirageCC (`mirage-engine/`)
- **LLVM Pass Plugin (`libMirageCC.so`)**: Hooks into `PassBuilder::registerPipelineParsingCallback` (`mirage-cc`) and `registerOptimizerLastEPCallback`.
- **Transformations**: Mixed Boolean-Arithmetic identities (`add`, `sub`, `xor` clearing `nsw`/`nuw` poison flags), two-share build-seeded constant blinding (`MIRAGE_SEED`), volatile-backed decoy CFG diamonds (`((v*(v+1))&1)==0`), and `DominatorTree`/`LoopInfo` inter-procedural heat analysis (defaulting to `MIRAGE_PROFILE=balanced`, with `MIRAGE_PROFILE=full` as explicit opt-in).
- **Evaluation**: Fail-closed Alive2-style Z3 LLVM IR formal refinement & target path-coverage proofs over the restricted loop-free integer IR subset (`test_llvm_formal_translation.py`, never accepting `unknown` as `proven`), LLVM IR `nsw`/`nuw`/PHI/loop tests (`test_llvm_ir_semantics.py`), 100-pair randomized fuzzing, `full` vs `balanced` realistic workloads, 40-kernel stripped-ELF CFG validated against `opt -passes=dot-cfg` and independent `radare2` disassembly, Z3 symbolic recovery checks, and canonical doc-sync guard (`test_doc_consistency.py`).

## 3. Control Center (`backend/` + `dashboard/`)
- **Backend API (`v1.5.0`)**: Enforces Bearer tokens (static & expiring `ttl_seconds`) plus stateless OIDC/JWT verification (`RS256`/`ES256` JWKS & `HS256`), `/api/users/revoke`, role permissions (`reader`, `operator`, `auditor`, `admin`), adversarial-tested `org_id` isolation, expiry sweeps, report exports (`JSON`/`CSV`/`Markdown`), strict CORS, and `413` body limits.
- **Dashboard (`v1.5`)**: Interactive web console supporting authenticated live backend mode and static WebCrypto preview mode on GitHub Pages (fed directly from OIDC-attested CI benchmark artifacts).
