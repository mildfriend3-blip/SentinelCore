"""Real subprocess crash-injection & reference remote idempotency tests for HalfLifeFS."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ENGINE_ROOT = Path(__file__).resolve().parents[1]
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from audit.checkpoints import CheckpointConflictError, FileCheckpointSink, RemoteAppendCheckpointSink
from audit.remote_server import start_reference_checkpoint_server
from core.engine import HalfLifeEngine
from encryption.crypto import generate_key


def _run_crashing_child(data_dir: str, master_hex: str, hook: str, cp_url: str | None = None, cp_token: str | None = None, cp_path: str | None = None) -> subprocess.CompletedProcess[str]:
    script = f"""
import os, sys
sys.path.insert(0, {str(ENGINE_ROOT)!r})
from core.engine import HalfLifeEngine
eng = HalfLifeEngine({data_dir!r}, checkpoint_path={cp_path!r})
eng.create_record("crash-target", b"durable-secret-payload", policy_id="ephemeral-10s", actor="child")
"""
    if cp_url:
        script = f"""
import os, sys
sys.path.insert(0, {str(ENGINE_ROOT)!r})
from audit.checkpoints import RemoteAppendCheckpointSink
from core.engine import HalfLifeEngine
sink = RemoteAppendCheckpointSink({cp_url!r}, auth_token={cp_token!r})
eng = HalfLifeEngine({data_dir!r}, checkpoint_sink=sink)
eng.create_record("crash-target", b"durable-secret-payload", policy_id="ephemeral-10s", actor="child")
"""
    env = os.environ.copy()
    env["SENTINELCORE_MASTER_KEY"] = master_hex
    env["SENTINELCORE_CRASH_HOOK"] = hook
    return subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, check=False)


class TestSubprocessCrashAndRemoteIdempotency(unittest.TestCase):
    def test_remote_server_enforces_idempotency_and_conflict_rejection(self) -> None:
        token = "ref-sink-token"
        srv, store, _ = start_reference_checkpoint_server(token)
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/checkpoints"
            sink = RemoteAppendCheckpointSink(url=url, auth_token=token)
            cp = {"seq": 1, "entry_hash": "a" * 64, "hmac_tag": "b" * 64, "timestamp": "2026-12-16T00:00:00Z"}

            sink.append(cp)
            sink.append(cp)  # Idempotent replay must NOT duplicate
            self.assertEqual(len(store.list_all()), 1)

            # Same seq with conflicting entry_hash must be rejected with 409 -> CheckpointConflictError
            with self.assertRaises(CheckpointConflictError):
                sink.append({**cp, "entry_hash": "c" * 64})
            self.assertEqual(len(store.list_all()), 1)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_subprocess_crash_after_sqlite_commit_before_remote_append(self) -> None:
        token = "crash-test-token-1"
        srv, store, _ = start_reference_checkpoint_server(token)
        master_hex = generate_key().hex()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/checkpoints"
            with tempfile.TemporaryDirectory() as td:
                proc = _run_crashing_child(td, master_hex, hook="after_sqlite_commit", cp_url=url, cp_token=token)
                self.assertEqual(proc.returncode, 137)
                # Remote sink did NOT receive anything before crash
                self.assertEqual(len(store.list_all()), 0)

                # Fresh process restarts, detects pending outbox, reconciles & verifies
                old_key = os.environ.get("SENTINELCORE_MASTER_KEY")
                os.environ["SENTINELCORE_MASTER_KEY"] = master_hex
                try:
                    sink = RemoteAppendCheckpointSink(url=url, auth_token=token)
                    eng = HalfLifeEngine(td, checkpoint_sink=sink)
                    self.assertEqual(eng.audit.pending_checkpoint_count(), 1)
                    self.assertFalse(eng.audit.verify_chain()["valid"])

                    rec = eng.audit.reconcile_checkpoints()
                    self.assertEqual(rec["flushed"], 1)
                    self.assertEqual(rec["pending"], 0)
                    self.assertEqual(len(store.list_all()), 1)
                    self.assertTrue(eng.audit.verify_chain()["valid"])

                    recs = eng.list_records()
                    self.assertEqual(len(recs), 1)
                    self.assertEqual(eng.read_record(recs[0]["record_id"]), b"durable-secret-payload")
                    eng.close()
                finally:
                    if old_key is None:
                        os.environ.pop("SENTINELCORE_MASTER_KEY", None)
                    else:
                        os.environ["SENTINELCORE_MASTER_KEY"] = old_key
        finally:
            srv.shutdown()
            srv.server_close()

    def test_subprocess_crash_after_remote_append_before_outbox_delete(self) -> None:
        token = "crash-test-token-2"
        srv, store, _ = start_reference_checkpoint_server(token)
        master_hex = generate_key().hex()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/checkpoints"
            with tempfile.TemporaryDirectory() as td:
                proc = _run_crashing_child(td, master_hex, hook="after_sink_append", cp_url=url, cp_token=token)
                self.assertEqual(proc.returncode, 137)
                # Remote sink ALREADY received seq=1 before crash
                self.assertEqual(len(store.list_all()), 1)

                old_key = os.environ.get("SENTINELCORE_MASTER_KEY")
                os.environ["SENTINELCORE_MASTER_KEY"] = master_hex
                try:
                    sink = RemoteAppendCheckpointSink(url=url, auth_token=token)
                    eng = HalfLifeEngine(td, checkpoint_sink=sink)
                    # Outbox still thinks seq=1 is pending
                    self.assertEqual(eng.audit.pending_checkpoint_count(), 1)
                    rec = eng.audit.reconcile_checkpoints()
                    self.assertEqual(rec["flushed"], 1)
                    self.assertEqual(rec["pending"], 0)
                    # Server enforced idempotency: STILL only 1 entry, zero duplicates!
                    self.assertEqual(len(store.list_all()), 1)
                    self.assertTrue(eng.audit.verify_chain()["valid"])
                    eng.close()
                finally:
                    if old_key is None:
                        os.environ.pop("SENTINELCORE_MASTER_KEY", None)
                    else:
                        os.environ["SENTINELCORE_MASTER_KEY"] = old_key
        finally:
            srv.shutdown()
            srv.server_close()

    def test_subprocess_crash_during_temp_blob_write_and_local_fsync_persistence(self) -> None:
        master_hex = generate_key().hex()
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as cp_td:
            cp_path = str(Path(cp_td) / "local.checkpoints.jsonl")
            old_key = os.environ.get("SENTINELCORE_MASTER_KEY")
            os.environ["SENTINELCORE_MASTER_KEY"] = master_hex
            try:
                # 1. Write a valid committed record before crash
                eng0 = HalfLifeEngine(td, checkpoint_path=cp_path)
                committed = eng0.create_record("pre-crash", b"safe-bytes")
                eng0.close()

                # 2. Spawn child that crashes mid-write after fsyncing temp blob, before os.replace/DB commit
                proc = _run_crashing_child(td, master_hex, hook="after_blob_temp_write", cp_path=cp_path)
                self.assertEqual(proc.returncode, 137)

                # 3. Verify pre-crash record & local fsynced checkpoint persist intact and temp file is flagged
                eng1 = HalfLifeEngine(td, checkpoint_path=cp_path)
                self.assertEqual(eng1.read_record(committed["record_id"]), b"safe-bytes")
                self.assertTrue(eng1.audit.verify_chain()["valid"])
                recovery = eng1.audit_crash_recovery()
                self.assertFalse(recovery["healthy"])
                self.assertEqual(len(recovery["uncommitted_temp_files"]), 1)
                eng1.close()
            finally:
                if old_key is None:
                    os.environ.pop("SENTINELCORE_MASTER_KEY", None)
                else:
                    os.environ["SENTINELCORE_MASTER_KEY"] = old_key

    def test_persistent_remote_checkpoint_server_survives_restart(self) -> None:
        token = "persistent-remote-tok"
        with tempfile.TemporaryDirectory() as td:
            remote_db = Path(td) / "remote_checkpoints.db"
            cp1 = {"seq": 1, "entry_hash": "1" * 64, "hmac_tag": "a" * 64, "timestamp": "2026-12-16T00:00:01Z"}
            cp2 = {"seq": 2, "entry_hash": "2" * 64, "hmac_tag": "b" * 64, "timestamp": "2026-12-16T00:00:02Z"}
            cp3 = {"seq": 3, "entry_hash": "3" * 64, "hmac_tag": "c" * 64, "timestamp": "2026-12-16T00:00:03Z"}

            srv1, store1, _ = start_reference_checkpoint_server(token, db_path=remote_db)
            try:
                sink1 = RemoteAppendCheckpointSink(f"http://127.0.0.1:{srv1.server_address[1]}/checkpoints", auth_token=token)
                sink1.append(cp1)
                sink1.append(cp2)
                self.assertEqual(len(store1.list_all()), 2)
            finally:
                srv1.shutdown()
                srv1.server_close()
                store1.close()

            # Restart a brand-new server instance against the same SQLite persistence file
            srv2, store2, _ = start_reference_checkpoint_server(token, db_path=remote_db)
            try:
                sink2 = RemoteAppendCheckpointSink(f"http://127.0.0.1:{srv2.server_address[1]}/checkpoints", auth_token=token)
                self.assertEqual(len(sink2.fetch_all()), 2)
                # Idempotent replay after server restart must not duplicate
                sink2.append(cp1)
                self.assertEqual(len(store2.list_all()), 2)
                # Conflicting hash for existing seq=2 after restart must still fail
                with self.assertRaises(CheckpointConflictError):
                    sink2.append({**cp2, "entry_hash": "f" * 64})
                # Appending new seq=3 succeeds
                sink2.append(cp3)
                self.assertEqual(len(store2.list_all()), 3)
            finally:
                srv2.shutdown()
                srv2.server_close()
                store2.close()

    def test_cross_process_concurrent_local_checkpoint_writes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cp_path = str(Path(td) / "shared.checkpoints.jsonl")
            procs = []
            for worker_id in range(4):
                script = f"""
import sys
from pathlib import Path
sys.path.insert(0, {str(ENGINE_ROOT)!r})
from audit.checkpoints import FileCheckpointSink
sink = FileCheckpointSink(Path({cp_path!r}))
for k in range(6):
    seq = {worker_id} * 6 + k + 1
    cp = {{"seq": seq, "entry_hash": f"{{seq:064x}}", "hmac_tag": "0"*64, "timestamp": "t"}}
    sink.append(cp)
    sink.append(cp)  # Intentional duplicate retry under concurrent load
"""
                procs.append(subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))

            for p in procs:
                out, err = p.communicate(timeout=15)
                self.assertEqual(p.returncode, 0, msg=f"Worker failed: {out}\n{err}")

            sink = FileCheckpointSink(Path(cp_path))
            entries = sink.fetch_all()
            self.assertEqual(len(entries), 24)
            self.assertEqual(sorted(int(e["seq"]) for e in entries), list(range(1, 25)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
