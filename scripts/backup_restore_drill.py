"""Automated disaster-recovery drill for the remote SQLite WAL checkpoint server."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENGINE_ROOT = ROOT / "halflife-engine"
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from audit.checkpoints import RemoteAppendCheckpointSink
from audit.remote_server import IdempotentCheckpointStore, start_reference_checkpoint_server
from core.engine import HalfLifeEngine
from encryption.crypto import generate_key

RPO_MAX_LOST_COMMITTED_EVENTS = 0
RTO_TARGET_MS = 10000.0


def run_drill() -> dict:
    token = "drill-remote-bearer-secret"
    master_hex = generate_key().hex()
    old_key = os.environ.get("SENTINELCORE_MASTER_KEY")
    os.environ["SENTINELCORE_MASTER_KEY"] = master_hex

    try:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = root / "remote_checkpoints.db"
            bkp_dir = root / "backups"
            local_data = root / "engine_data"

            # Phase 1: Live workload + hot online SQLite backup
            srv1, store1, _ = start_reference_checkpoint_server(token, db_path=db_path, backup_dir=bkp_dir)
            try:
                url1 = f"http://127.0.0.1:{srv1.server_address[1]}/checkpoints"
                sink1 = RemoteAppendCheckpointSink(url1, auth_token=token)
                eng = HalfLifeEngine(local_data, checkpoint_sink=sink1)
                rec_a = eng.create_record("drill-a", b"sensitive-payload-a", actor="drill")
                rec_b = eng.create_record("drill-b", b"sensitive-payload-b", actor="drill")

                # Snapshot local DB BEFORE erasure to verify pre-erasure snapshot exposure boundaries explicitly
                pre_erasure_local_snap = root / "pre_erasure_local_snapshot"
                shutil.copytree(local_data, pre_erasure_local_snap)

                eng.destroy_record_key(rec_a["record_id"], reason="ttl_expired", actor="drill")
                pre_backup_count = len(store1.list_all())

                req = urllib.request.Request(
                    f"{url1}/backup",
                    data=b"",
                    headers={"Authorization": f"Bearer {token}"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    bkp_meta = json.loads(resp.read().decode("utf-8"))
                assert resp.status == 201 and bkp_meta["checkpoint_count"] == pre_backup_count

                # Verify corrupted backup rejection (checksum mismatch + corrupt SQLite payload)
                bad_bkp = root / "corrupt_backup.db"
                bad_bkp.write_bytes(b"CORRUPTED_TRUNCATED_SQLITE_IMAGE")
                corrupted_rejected = False
                try:
                    IdempotentCheckpointStore.restore_from(
                        str(bad_bkp), root / "should_not_exist.db", expected_sha256=bkp_meta["sha256"]
                    )
                except ValueError:
                    corrupted_rejected = True
                assert corrupted_rejected and not (root / "should_not_exist.db").exists()

                # Phase 2: Post-backup write followed by sudden remote server loss & DB corruption
                eng.create_record("drill-c-post-backup", b"sensitive-payload-c", actor="drill")
                srv1.shutdown()
                srv1.server_close()
                store1.close()

                # Simulate catastrophic remote DB wipe / corruption (post-backup seq lost on remote)
                db_path.write_bytes(b"CORRUPT_HEADER")
                for suffix in ("-wal", "-shm"):
                    p = Path(f"{db_path}{suffix}")
                    if p.exists():
                        p.unlink()

                # Also simulate local crash / outage window producing one more unshipped local event
                eng.create_record("drill-d-during-outage", b"sensitive-payload-d", actor="drill")
                eng.close()
            finally:
                try:
                    srv1.shutdown()
                    srv1.server_close()
                    store1.close()
                except Exception:  # noqa: BLE001
                    pass

            # Phase 3: Timed RTO/RPO recovery from verified backup + outbox reconciliation
            recovery_t0 = time.perf_counter()
            restored = IdempotentCheckpointStore.restore_from(
                bkp_meta["backup_path"], db_path, expected_sha256=bkp_meta["sha256"]
            )
            restored_count = len(restored.list_all())
            restored.close()
            assert restored_count == pre_backup_count

            srv2, store2, _ = start_reference_checkpoint_server(token, db_path=db_path, backup_dir=bkp_dir)
            try:
                url2 = f"http://127.0.0.1:{srv2.server_address[1]}/checkpoints"
                sink2 = RemoteAppendCheckpointSink(url2, auth_token=token)
                eng2 = HalfLifeEngine(local_data, checkpoint_sink=sink2)

                pending_before = eng2.audit.pending_checkpoint_count()
                reconciled = eng2.audit.resync_missing_checkpoints()
                assert eng2.audit.verify_chain()["valid"]
                assert eng2.read_record(rec_b["record_id"], actor="drill") == b"sensitive-payload-b"
                erasure_ok = False
                try:
                    eng2.read_record(rec_a["record_id"], actor="drill")
                except PermissionError:
                    erasure_ok = True
                assert erasure_ok

                # Verify contiguous seq 1..N & duplicate idempotent replay without corruption
                sink2.append(store2.list_all()[0])
                remote_all = store2.list_all()
                seqs = [int(e["seq"]) for e in remote_all]
                local_max_seq = eng2.conn.execute("SELECT MAX(seq) FROM audit_events").fetchone()[0]
                assert seqs == list(range(1, local_max_seq + 1))
                rpo_lost_events = max(0, int(local_max_seq) - len(seqs))
                rto_elapsed_ms = round((time.perf_counter() - recovery_t0) * 1000.0, 2)
                assert rpo_lost_events <= RPO_MAX_LOST_COMMITTED_EVENTS
                assert rto_elapsed_ms <= RTO_TARGET_MS

                # Verify retained pre-erasure snapshot scope explicitly (local snapshot retains old DEK + ciphertext)
                snap_eng = HalfLifeEngine(pre_erasure_local_snap, checkpoint_path=root / "snap_cp.jsonl")
                snap_recoverable = snap_eng.read_record(rec_a["record_id"], actor="audit") == b"sensitive-payload-a"
                snap_eng.close()

                eng2.close()
                return {
                    "drill": "remote_checkpoint_backup_and_restore",
                    "passed": True,
                    "pre_backup_checkpoints": pre_backup_count,
                    "restored_checkpoints": restored_count,
                    "corrupted_backup_rejected": corrupted_rejected,
                    "pending_outbox_before_reconcile": pending_before,
                    "flushed_on_recovery": reconciled["flushed"],
                    "backfilled_post_backup_gap": reconciled["backfilled"],
                    "post_recovery_contiguous_seqs": len(seqs),
                    "backup_sha256": bkp_meta["sha256"],
                    "erased_record_still_unreadable": erasure_ok,
                    "pre_erasure_local_snapshot_still_readable": snap_recoverable,
                    "rpo_lost_committed_events": rpo_lost_events,
                    "rpo_target_events": RPO_MAX_LOST_COMMITTED_EVENTS,
                    "rto_elapsed_ms": rto_elapsed_ms,
                    "rto_target_ms": RTO_TARGET_MS,
                }
            finally:
                srv2.shutdown()
                srv2.server_close()
                store2.close()
    finally:
        if old_key is None:
            os.environ.pop("SENTINELCORE_MASTER_KEY", None)
        else:
            os.environ["SENTINELCORE_MASTER_KEY"] = old_key


if __name__ == "__main__":
    print(json.dumps(run_drill(), indent=2))
