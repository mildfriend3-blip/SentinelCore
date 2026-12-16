"""Longer-running multi-thread and multi-process concurrency & stress tests for HalfLifeFS."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ENGINE_ROOT = Path(__file__).resolve().parents[1]
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from audit.checkpoints import FileCheckpointSink, RemoteAppendCheckpointSink
from audit.remote_server import start_reference_checkpoint_server
from core.engine import HalfLifeEngine
from encryption.crypto import generate_key


class TestHalfLifeConcurrencyStress(unittest.TestCase):
    def test_multithread_engine_lifecycle_and_remote_checkpoint_stress(self) -> None:
        token = "mt-stress-token"
        master_hex = generate_key().hex()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            srv, store, _ = start_reference_checkpoint_server(token, db_path=root / "remote_stress.db")
            old_key = os.environ.get("SENTINELCORE_MASTER_KEY")
            os.environ["SENTINELCORE_MASTER_KEY"] = master_hex
            try:
                url = f"http://127.0.0.1:{srv.server_address[1]}/checkpoints"
                sink = RemoteAppendCheckpointSink(url, auth_token=token)
                eng = HalfLifeEngine(root / "engine_data", checkpoint_sink=sink)

                errors: list[str] = []
                survived_ids: list[str] = []
                erased_ids: list[str] = []
                list_lock = threading.Lock()

                def worker(wid: int) -> None:
                    try:
                        for idx in range(15):
                            payload = f"worker-{wid}-iter-{idx}".encode("utf-8")
                            rec = eng.create_record(
                                f"stress-{wid}-{idx}",
                                payload,
                                policy_id="dpdp-consent-30d",
                                actor=f"thread-{wid}",
                                org_id=f"org-{wid % 2}",
                            )
                            got = eng.read_record(rec["record_id"], actor=f"thread-{wid}")
                            if got != payload:
                                raise AssertionError(f"Payload mismatch for {rec['record_id']}")
                            if idx % 2 == 0:
                                res = eng.destroy_record_key(
                                    rec["record_id"], reason="stress_erasure", actor=f"thread-{wid}"
                                )
                                if not res["verified"]:
                                    raise AssertionError(f"Erasure verification failed for {rec['record_id']}")
                                with list_lock:
                                    erased_ids.append(rec["record_id"])
                            else:
                                with list_lock:
                                    survived_ids.append(rec["record_id"])
                            if idx % 5 == 0:
                                eng.list_records(org_id=f"org-{wid % 2}")
                                eng.expire_due_records(actor=f"thread-{wid}", org_id=f"org-{wid % 2}")
                    except Exception as exc:  # noqa: BLE001
                        with list_lock:
                            errors.append(f"worker {wid}: {type(exc).__name__}: {exc}")

                threads = [threading.Thread(target=worker, args=(w,)) for w in range(8)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=60)
                    self.assertFalse(t.is_alive(), "Stress worker timed out")

                self.assertEqual(errors, [])
                self.assertEqual(len(survived_ids) + len(erased_ids), 120)

                chain = eng.audit.verify_chain()
                self.assertTrue(chain["valid"], msg=f"Broken chain under stress: {chain}")
                remote_all = store.list_all()
                self.assertEqual(len(remote_all), chain["checked_events"])
                self.assertEqual(
                    [int(e["seq"]) for e in remote_all],
                    list(range(1, len(remote_all) + 1)),
                )

                for rid in erased_ids[:20]:
                    with self.assertRaises((PermissionError, ValueError)):
                        eng.read_record(rid, actor="verifier")
                eng.close()
            finally:
                srv.shutdown()
                srv.server_close()
                store.close()
                if old_key is None:
                    os.environ.pop("SENTINELCORE_MASTER_KEY", None)
                else:
                    os.environ["SENTINELCORE_MASTER_KEY"] = old_key

    def test_multiprocess_checkpoint_contention_local_and_remote_with_live_backup(self) -> None:
        token = "mp-stress-token"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            local_cp = root / "concurrent.checkpoints.jsonl"
            remote_db = root / "remote_mp.db"
            srv, store, _ = start_reference_checkpoint_server(token, db_path=remote_db)
            try:
                url = f"http://127.0.0.1:{srv.server_address[1]}/checkpoints"
                procs = []
                for worker_id in range(6):
                    script = f"""
import sys
from pathlib import Path
sys.path.insert(0, {str(ENGINE_ROOT)!r})
from audit.checkpoints import FileCheckpointSink, RemoteAppendCheckpointSink

local_sink = FileCheckpointSink(Path({str(local_cp)!r}))
remote_sink = RemoteAppendCheckpointSink({url!r}, auth_token={token!r})
for k in range(25):
    seq = {worker_id} * 25 + k + 1
    cp = {{"seq": seq, "entry_hash": f"{{seq:064x}}", "hmac_tag": "a" * 64, "timestamp": "2026-12-16T00:00:00Z"}}
    local_sink.append(cp)
    local_sink.append(cp)   # Duplicate retry under multi-process contention
    remote_sink.append(cp)
    remote_sink.append(cp)  # Duplicate retry under HTTP contention
    if k % 10 == 0:
        _ = local_sink.fetch_all()
"""
                    procs.append(
                        subprocess.Popen(
                            [sys.executable, "-c", script],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                        )
                    )

                # Exercise live hot backup concurrently while worker processes hammer the remote server
                bkp_mid = store.backup_to(root / "mid_flight_backup.db")
                self.assertGreaterEqual(bkp_mid["checkpoint_count"], 0)

                for p in procs:
                    out, err = p.communicate(timeout=45)
                    self.assertEqual(p.returncode, 0, msg=f"Worker process failed: {out}\n{err}")

                local_entries = FileCheckpointSink(local_cp).fetch_all()
                remote_entries = store.list_all()
                self.assertEqual(len(local_entries), 150)
                self.assertEqual(len(remote_entries), 150)
                self.assertEqual(sorted(int(e["seq"]) for e in local_entries), list(range(1, 151)))
                self.assertEqual([int(e["seq"]) for e in remote_entries], list(range(1, 151)))

                bkp_final = store.backup_to(root / "final_backup.db")
                self.assertEqual(bkp_final["checkpoint_count"], 150)
                self.assertEqual(bkp_final["latest_seq"], 150)
            finally:
                srv.shutdown()
                srv.server_close()
                store.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)