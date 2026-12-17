# Disaster Recovery & RPO / RTO Verification

## 1. Recovery Objectives & Drill Verification

[`scripts/backup_restore_drill.py`](../scripts/backup_restore_drill.py) measures recovery objectives end-to-end on every CI run and local verification pass:

| Metric | Target | Enforcement in `backup_restore_drill.py` |
| --- | --- | --- |
| **RPO (`rpo_lost_committed_events`)** | `0` lost committed events (`RPO_MAX_LOST_COMMITTED_EVENTS = 0`) | Verifies every committed record and audit sequence before catastrophic DB deletion is intact post-restore and ledger reconciliation succeeds |
| **RTO (`rto_elapsed_ms`)** | `<= 10,000.0 ms` (`RTO_TARGET_MS = 10000.0`) | Wall-clock timing across `restore_from()` + `HalfLifeEngine` reopen + `resync_missing_checkpoints()` + `verify_chain()` + surviving record decryption |
| **Corrupted Backup Detection** | Fail closed (`corrupted_backup_rejected = True`) | Flips bytes in backup SQLite/checksum and asserts SHA-256 verification rejects restoration cleanly |
| **Pre-Erasure Snapshot Boundary** | Explicitly surfaced (`pre_erasure_local_snapshot_still_readable = True`, `erased_record_still_unreadable = True`) | Proves post-erasure DB backups cannot decrypt erased records while local pre-erasure snapshots under local KEK retain prior decryptability |

## 2. Online Hot Backup & Outbox Resync Mechanism

1. `IdempotentCheckpointStore.backup_to()` / `POST /checkpoints/backup` executes SQLite's online `sqlite3.Connection.backup()` API under WAL mode (`synchronous = FULL`) and writes an accompanying SHA-256 checksum.
2. On restore, `IdempotentCheckpointStore.restore_from(..., expected_sha256=...)` checks the SHA-256 digest before touching recovery targets.
3. Reopening `HalfLifeEngine` executes `audit.resync_missing_checkpoints()` over `checkpoint_outbox` so any committed local audit entries missing from remote checkpoints are delivered idempotently via `(seq, entry_hash)` without duplicates or hash conflicts (`409`).
4. Resumable KEK rotation (`kek_rotations`) is verified post-backup/restore in `halflife-engine/tests/test_kms_and_worm.py`.

## 3. External Recovery Non-Goals (Local/Single-Region Scope)

- Single-node SQLite WAL + hot backup drills do **not** establish multi-region automated failover across cloud regions.
- Vault high-availability cluster Raft snapshot restore and AWS S3 Cross-Region Replication (CRR) remain operator infrastructure responsibilities outside repository tests.
