# SentinelCore Architecture

SentinelCore unifies two independent security engines behind a single control plane and benchmark suite:

```
                   +-----------------------------------+
                   |     SentinelCore Control Center   |
                   |   Dashboard (UI) + REST API       |
                   +-----------------+-----------------+
                                     |
                 +-------------------+-------------------+
                 |                                       |
                 v                                       v
+---------------------------------+     +---------------------------------+
|         HalfLifeFS Engine       |     |         MirageCC Engine         |
|  - AES-256-GCM per-record DEKs  |     |  - LLVM 21 New Pass Manager     |
|  - Retention policies & TTL     |     |  - MBA arithmetic rewrites      |
|  - Legal hold & key destruction |     |  - Algebraic opaque predicates  |
|  - SHA-256 hash-chained audit   |     |  - IR/binary/latency benchmarks |
+---------------------------------+     +---------------------------------+
```

## 1. HalfLifeFS (`halflife-engine/`)
- **Encryption**: Every data record gets a random 256-bit Data Encryption Key (DEK) and fresh 96-bit nonce (`AES-256-GCM`). Metadata (`record_id`, `policy_id`) is bound via Additional Authenticated Data (AAD).
- **Keystore Separation**: Wrapped DEKs are isolated in the `keystore` table separate from ciphertext blobs (`vault/*.bin`).
- **Cryptographic Erasure**: Expiring or deleting a record overwrites and destroys the wrapped DEK, then executes `verify_deletion()` to prove both key unwrapping and ciphertext decryption fail with `InvalidTag`.
- **Audit Ledger**: Every lifecycle event is chained via `SHA-256(canonical_json(event) + prev_hash)` to make post-hoc tampering detectable.

## 2. MirageCC (`mirage-engine/`)
- **LLVM Pass Plugin (`libMirageCC.so`)**: Hooks into `PassBuilder::registerPipelineParsingCallback` (`mirage-cc`) and `registerOptimizerLastEPCallback`.
- **Transformations**:
  - Mixed Boolean-Arithmetic (MBA) identities for 2's-complement `add` and `xor` instructions.
  - Algebraic opaque predicates (`((v * (v + 1)) & 1) == 0`) with volatile-seeded decoy basic blocks.
- **Verification**: Automated benchmark harness verifies 100% identical runtime output between baseline `-O2` and `-O2 -fpass-plugin=libMirageCC.so`, alongside binary-size, latency, and IR complexity overhead.

## 3. Control Center (`backend/` + `dashboard/`)
- **Backend API**: Serves policy management, record creation/reading, legal-hold toggles, live TTL expiry sweeps, deletion verification, MirageCC benchmark triggers, and audit chain integrity checks.
- **Dashboard**: Interactive web console with a live HalfLifeFS vault demo, cryptographic erasure verifier, audit log explorer, and MirageCC benchmark charts.
