# SentinelCore v1.2 Architecture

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
- **Encryption & Key Management**: Every record gets a random 256-bit DEK wrapped via `KeyProvider` (`SENTINELCORE_KMS_URL` external HTTP KMS `HttpKmsKeyProvider`, `SENTINELCORE_MASTER_KEY` / HKDF subkeys, or file). Metadata (`record_id`, `policy_id`) is bound via AES-256-GCM AAD.
- **Cryptographic Erasure**: Destroying a record scrubs `wrap_nonce` and `wrapped_dek` under `PRAGMA secure_delete = ON`, then `verify_deletion()` asserts keystore scrubbing, KEK unwrap failure (`InvalidTag`), and `secure_delete`.
- **Audit Ledger & Checkpoints**: Events are SHA-256 hash-chained, HMAC-SHA256 signed, and anchored via idempotent `(seq, entry_hash)` `CheckpointSink` (`FileCheckpointSink` with cross-process `fcntl.flock` locking, `os.fsync()`, and explicit `DirectorySyncError` propagation; or `RemoteAppendCheckpointSink` backed by the SQLite WAL `IdempotentCheckpointStore` reference server supporting Bearer auth, `413` body limits, and `POST /checkpoints/backup` hot backup/restore) with `checkpoint_outbox` + `resync_missing_checkpoints()` gap recovery and compensating strict rollback (`SENTINELCORE_STRICT_CHECKPOINTS=1`). Ciphertext blobs are written atomically via temp-file `fsync` + `os.replace()`.

## 2. MirageCC (`mirage-engine/`)
- **LLVM Pass Plugin (`libMirageCC.so`)**: Hooks into `PassBuilder::registerPipelineParsingCallback` (`mirage-cc`) and `registerOptimizerLastEPCallback`.
- **Transformations**: Mixed Boolean-Arithmetic identities (`add`, `sub`, `xor` clearing `nsw`/`nuw` poison flags), two-share build-seeded constant blinding (`MIRAGE_SEED`), volatile-backed decoy CFG diamonds (`((v*(v+1))&1)==0`), and `DominatorTree`/`LoopInfo` inter-procedural heat analysis (`MIRAGE_PROFILE=full|balanced`).
- **Evaluation**: Dedicated LLVM IR `nsw`/`nuw`/PHI/loop tests (`test_llvm_ir_semantics.py`), 100-pair randomized fuzzing, `full` vs `balanced` realistic workloads, 40-kernel stripped-ELF CFG validated against `opt -passes=dot-cfg`, Z3 symbolic recovery checks, `radare2` CI evaluation, and canonical doc-sync guard (`test_doc_consistency.py`).

## 3. Control Center (`backend/` + `dashboard/`)
- **Backend API (`v1.2.0`)**: Enforces Bearer token auth, role permissions (`reader`, `operator`, `auditor`, `admin`), strict `org_id` isolation across records, audit metadata, expiry sweeps, and report exports (`JSON`/`CSV`/`Markdown`), plus strict CORS and `413` body limits.
- **Dashboard (`v1.2`)**: Interactive web console supporting authenticated live backend mode and static WebCrypto preview mode on GitHub Pages (fed directly from OIDC-attested CI benchmark artifacts).
