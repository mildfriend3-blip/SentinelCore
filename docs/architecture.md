# SentinelCore v0.9 Architecture

SentinelCore unifies two independent security engines behind a multi-tenant, RBAC-authenticated control plane:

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
|  - explicit fsync_dir + flock     |     |  - 40-kernel & stripped-ELF RE   |
+---------------------------------+     +---------------------------------+
```

## 1. HalfLifeFS (`halflife-engine/`)
- **Encryption & Key Management**: Every record gets a random 256-bit DEK wrapped by `KeyProvider` (`SENTINELCORE_MASTER_KEY` / HKDF subkeys). Metadata (`record_id`, `policy_id`) is bound via AES-256-GCM AAD.
- **Cryptographic Erasure**: Destroying a record scrubs `wrap_nonce` and `wrapped_dek` under `PRAGMA secure_delete = ON`, then `verify_deletion()` asserts keystore scrubbing, KEK unwrap failure (`InvalidTag`), and `secure_delete`.
- **Audit Ledger & Checkpoints**: Events are SHA-256 hash-chained, HMAC-SHA256 signed, and anchored via idempotent `(seq, entry_hash)` `CheckpointSink` (`FileCheckpointSink` with cross-process `fcntl.flock` locking, `os.fsync()`, and explicit `DirectorySyncError` propagation; or `RemoteAppendCheckpointSink` backed by the SQLite WAL `IdempotentCheckpointStore` reference server supporting Bearer auth, `413` body limits, and `POST /checkpoints/backup` hot backup/restore) with `checkpoint_outbox` reconciliation and compensating strict rollback (`SENTINELCORE_STRICT_CHECKPOINTS=1`). Ciphertext blobs are written atomically via temp-file `fsync` + `os.replace()`.

## 2. MirageCC (`mirage-engine/`)
- **LLVM Pass Plugin (`libMirageCC.so`)**: Hooks into `PassBuilder::registerPipelineParsingCallback` (`mirage-cc`) and `registerOptimizerLastEPCallback`.
- **Transformations**: Mixed Boolean-Arithmetic identities for `add`, `sub`, and `xor` plus algebraic opaque predicates (`((v * (v + 1)) & 1) == 0`).
- **Evaluation**: 100-pair randomized equivalence fuzzing (`-O0/-O1/-O2/-O3`), reconciled `N=15` repeated workload benchmarks distinguishing `internal_clock_monotonic` and `subprocess_wall_median`, stripped-ELF native CFG recovery, a structural SSA MBA pattern-deobfuscation oracle, and a 40-kernel corpus evaluated against LLVM `opt -O3` and 3 structural classifiers.

## 3. Control Center (`backend/` + `dashboard/`)
- **Backend API (`v0.9.0`)**: Enforces Bearer token auth, role permissions (`reader`, `operator`, `auditor`, `admin`), strict `org_id` isolation across records, audit metadata, expiry sweeps, and report exports (`JSON`/`CSV`/`Markdown`), plus strict CORS and `413` body limits.
- **Dashboard (`v0.9`)**: Interactive web console supporting authenticated live backend mode and static WebCrypto preview mode on GitHub Pages.
