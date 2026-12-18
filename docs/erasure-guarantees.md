# Cryptographic Erasure Guarantees & Scope Boundaries

## 1. What `destroy_record_key()` Guarantees

When a record is destroyed (`destroy_record_key()` / TTL expiration sweep in [`halflife-engine/core/engine.py`](../halflife-engine/core/engine.py)):

1. SQLite executes under `PRAGMA secure_delete = ON` so freed B-tree pages storing the wrapped DEK and wrap nonce are overwritten on delete.
2. `wrap_nonce` and `wrapped_dek` columns in the keystore are scrubbed so subsequent unwrapping raises `InvalidTag` (cryptographic unwrap failure).
3. `verify_deletion()` asserts keystore scrubbing, `InvalidTag` unwrap failure, and active `secure_delete` configuration.
4. Destroying the record emits a tamper-evident audit event into the hash-chained ledger.

Under external KMS custody (`VaultTransitKeyProvider` / `HttpKmsKeyProvider`), revoking or destroying the wrapping key / DEK without exporting the KEK ensures no copy of the unwrapping key resides inside the application database.

## 2. Explicit Boundaries & Honest Non-Claims

Cryptographic erasure does **not** erase copies made outside the live database/keystore:

| Scenario | Outcome | Verified by Test / Drill |
| --- | --- | --- |
| Live DB record after `destroy_record_key()` | Permanently unreadable (`verify_deletion()` passes) | `test_halflife.py`, `backup_restore_drill.py` (`erased_record_still_unreadable=True`) |
| Hot backup taken **after** erasure | Restored DB cannot decrypt erased record | `backup_restore_drill.py`, `test_kms_and_worm.py` |
| Local DB/VM/filesystem snapshot taken **before** erasure + local KEK | Pre-erasure local snapshot **can still decrypt** the record until KEK is revoked/rotated out of HSM/Vault | `backup_restore_drill.py` (`pre_erasure_local_snapshot_still_readable=True`) |
| Host root / kernel page cache / Python immutable `bytes` | `secure_zero()` wipes mutable `bytearray` buffers; OS page caches and immutable Python objects are reclaimed asynchronously | Documented architectural boundary |
| **SSD wear levelling & physical media remanence** | SQLite `PRAGMA secure_delete = ON` zeroes logical B-tree pages | **Hardware FTL / SSD wear levelling** remaps physical NAND blocks rather than overwriting in-place; physical block remanence before TRIM/discard or media encryption revocation is outside software DB guarantees |
| S3 / remote immutable audit logs | Audit events remain immutable (WORM holds metadata proof of erasure, not plaintext) | `test_kms_and_worm.py` |

See [docs/disaster-recovery.md](disaster-recovery.md) for backup integrity and RPO/RTO verification.
