"""Remote checkpoint authentication, SQLite hot backup/restore, and failure-recovery tests."""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ENGINE_ROOT = Path(__file__).resolve().parents[1]
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from audit.checkpoints import CheckpointConflictError, RemoteAppendCheckpointSink
from audit.remote_server import IdempotentCheckpointStore, start_reference_checkpoint_server
from core.engine import HalfLifeEngine
from encryption.crypto import generate_key
from encryption.kms import HttpKmsKeyProvider, start_reference_kms_server


def _http_call(url: str, method: str = "GET", headers: dict[str, str] | None = None, body: bytes | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        err.close()
        return err.code, json.loads(raw)


class TestRemoteServerResilience(unittest.TestCase):
    def test_authentication_and_input_validation_boundaries(self) -> None:
        token = "strict-bearer-secret"
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "remote.db"
            bkp_dir = Path(td) / "backups"
            srv, store, _ = start_reference_checkpoint_server(
                token, db_path=db_path, backup_dir=bkp_dir, max_body_bytes=512
            )
            base_url = f"http://127.0.0.1:{srv.server_address[1]}/checkpoints"
            try:
                # 1. Authentication failures across GET, POST, and backup endpoints
                for hdrs in ({}, {"Authorization": "Bearer wrong-token"}, {"Authorization": f"Basic {token}"}):
                    code_get, _ = _http_call(base_url, method="GET", headers=hdrs)
                    code_post, _ = _http_call(base_url, method="POST", headers=hdrs, body=b"{}")
                    code_bkp, _ = _http_call(f"{base_url}/backup", method="POST", headers=hdrs, body=b"")
                    self.assertEqual(code_get, 401)
                    self.assertEqual(code_post, 401)
                    self.assertEqual(code_bkp, 401)

                auth_hdr = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
                # 2. Malformed JSON & missing Idempotency-Key -> 400
                code_bad_json, _ = _http_call(base_url, method="POST", headers=auth_hdr, body=b"{not-json")
                self.assertEqual(code_bad_json, 400)

                code_missing_idem, _ = _http_call(
                    base_url,
                    method="POST",
                    headers=auth_hdr,
                    body=json.dumps({"seq": 1, "entry_hash": "a" * 64}).encode("utf-8"),
                )
                self.assertEqual(code_missing_idem, 400)

                # 3. Oversized payload -> 413
                big_payload = json.dumps({"seq": 1, "entry_hash": "a" * 64, "pad": "x" * 1024}).encode("utf-8")
                code_big, _ = _http_call(
                    base_url,
                    method="POST",
                    headers={**auth_hdr, "Idempotency-Key": "k-big"},
                    body=big_payload,
                )
                self.assertEqual(code_big, 413)
            finally:
                srv.shutdown()
                srv.server_close()
                store.close()

    def test_hot_backup_integrity_and_catastrophic_db_restore(self) -> None:
        token = "backup-restore-token"
        master_hex = generate_key().hex()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = root / "remote.db"
            bkp_dir = root / "backups"
            local_dir = root / "engine_data"

            srv1, store1, _ = start_reference_checkpoint_server(token, db_path=db_path, backup_dir=bkp_dir)
            old_key = os.environ.get("SENTINELCORE_MASTER_KEY")
            os.environ["SENTINELCORE_MASTER_KEY"] = master_hex
            try:
                url1 = f"http://127.0.0.1:{srv1.server_address[1]}/checkpoints"
                sink1 = RemoteAppendCheckpointSink(url1, auth_token=token)
                eng = HalfLifeEngine(local_dir, checkpoint_sink=sink1)

                r1 = eng.create_record("rec-1", b"alpha-secret", actor="ops")
                r2 = eng.create_record("rec-2", b"beta-secret", actor="ops")
                eng.destroy_record_key(r1["record_id"], reason="expired", actor="ops")
                before_count = len(store1.list_all())
                self.assertGreaterEqual(before_count, 3)

                # Trigger live SQLite hot backup via authenticated HTTP endpoint
                code_bkp, bkp_info = _http_call(
                    f"{url1}/backup",
                    method="POST",
                    headers={"Authorization": f"Bearer {token}"},
                    body=b"",
                )
                self.assertEqual(code_bkp, 201)
                self.assertEqual(bkp_info["checkpoint_count"], before_count)
                backup_file = Path(bkp_info["backup_path"])
                self.assertTrue(backup_file.exists())

                # Simulate catastrophic DB wipe/corruption after server crash
                srv1.shutdown()
                srv1.server_close()
                store1.close()
                db_path.write_bytes(b"corrupted-sqlite-header-bytes")
                for suffix in ("-wal", "-shm"):
                    p = Path(f"{db_path}{suffix}")
                    if p.exists():
                        p.unlink()

                # Checksum tamper detection on restore_from
                tampered_copy = root / "tampered_backup.db"
                tampered_copy.write_bytes(backup_file.read_bytes() + b"tamper")
                with self.assertRaises(ValueError):
                    IdempotentCheckpointStore.restore_from(
                        tampered_copy, db_path, expected_sha256=bkp_info["sha256"]
                    )

                # Authentic restore succeeds and preserves idempotency + conflict protection
                restored_store = IdempotentCheckpointStore.restore_from(
                    backup_file, db_path, expected_sha256=bkp_info["sha256"]
                )
                restored_items = restored_store.list_all()
                self.assertEqual(len(restored_items), before_count)
                restored_store.close()

                # Boot replacement server using restored SQLite DB
                srv2, store2, _ = start_reference_checkpoint_server(token, db_path=db_path, backup_dir=bkp_dir)
                try:
                    url2 = f"http://127.0.0.1:{srv2.server_address[1]}/checkpoints"
                    sink2 = RemoteAppendCheckpointSink(url2, auth_token=token)

                    # Replay of already-backed-up seq=1 is idempotent (no duplicate)
                    sink2.append(restored_items[0])
                    self.assertEqual(len(store2.list_all()), before_count)

                    # Conflict at seq=1 raises CheckpointConflictError
                    with self.assertRaises(CheckpointConflictError):
                        sink2.append({**restored_items[0], "entry_hash": "f" * 64})

                    # Engine continues operating cleanly against restored server
                    eng2 = HalfLifeEngine(local_dir, checkpoint_sink=sink2)
                    self.assertEqual(eng2.read_record(r2["record_id"], actor="ops"), b"beta-secret")
                    eng2.create_record("rec-3", b"gamma-secret", actor="ops")
                    # read_record + create_record emit 2 additional audited events
                    self.assertEqual(len(store2.list_all()), before_count + 2)
                    chain_info = eng2.audit.verify_chain()
                    self.assertTrue(chain_info["valid"])
                    self.assertEqual(chain_info["checked_events"], len(store2.list_all()))
                    eng2.close()
                finally:
                    srv2.shutdown()
                    srv2.server_close()
                    store2.close()
                eng.close()
            finally:
                if old_key is None:
                    os.environ.pop("SENTINELCORE_MASTER_KEY", None)
                else:
                    os.environ["SENTINELCORE_MASTER_KEY"] = old_key

    def test_transient_outage_503_and_client_reconciliation_recovery(self) -> None:
        token = "outage-recovery-token"
        master_hex = generate_key().hex()

        class Flaky503Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                pass

            def do_GET(self) -> None:
                self.send_response(503)
                self.end_headers()

            def do_POST(self) -> None:
                self.send_response(503)
                self.end_headers()

        flaky = ThreadingHTTPServer(("127.0.0.1", 0), Flaky503Handler)
        threading.Thread(target=flaky.serve_forever, daemon=True).start()

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            old_key = os.environ.get("SENTINELCORE_MASTER_KEY")
            os.environ["SENTINELCORE_MASTER_KEY"] = master_hex
            try:
                flaky_url = f"http://127.0.0.1:{flaky.server_address[1]}/checkpoints"
                flaky_sink = RemoteAppendCheckpointSink(flaky_url, auth_token=token)
                eng_outage = HalfLifeEngine(root / "data", checkpoint_sink=flaky_sink)
                r1 = eng_outage.create_record("during-outage-1", b"payload-1", actor="ops")
                r2 = eng_outage.create_record("during-outage-2", b"payload-2", actor="ops")
                self.assertEqual(eng_outage.audit.pending_checkpoint_count(), 2)
                self.assertFalse(eng_outage.audit.verify_chain()["valid"])
                eng_outage.close()
                flaky.shutdown()
                flaky.server_close()

                # Recovery phase: healthy SQLite remote checkpoint server comes online
                srv, store, _ = start_reference_checkpoint_server(token, db_path=root / "recovered_remote.db")
                try:
                    good_url = f"http://127.0.0.1:{srv.server_address[1]}/checkpoints"
                    good_sink = RemoteAppendCheckpointSink(good_url, auth_token=token)
                    eng_rec = HalfLifeEngine(root / "data", checkpoint_sink=good_sink)
                    self.assertEqual(eng_rec.audit.pending_checkpoint_count(), 2)
                    res = eng_rec.audit.reconcile_checkpoints()
                    self.assertEqual(res["flushed"], 2)
                    self.assertEqual(res["pending"], 0)
                    self.assertEqual(len(store.list_all()), 2)
                    self.assertTrue(eng_rec.audit.verify_chain()["valid"])
                    self.assertEqual(eng_rec.read_record(r1["record_id"], actor="ops"), b"payload-1")
                    self.assertEqual(eng_rec.read_record(r2["record_id"], actor="ops"), b"payload-2")
                    eng_rec.close()
                finally:
                    srv.shutdown()
                    srv.server_close()
                    store.close()
            finally:
                if old_key is None:
                    os.environ.pop("SENTINELCORE_MASTER_KEY", None)
                else:
                    os.environ["SENTINELCORE_MASTER_KEY"] = old_key

    def test_kms_temporary_outage_and_recovery_preserves_integrity(self) -> None:
        kek = generate_key()
        audit_key = generate_key()
        kms_token = "kms-resilience-tok"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            kms_srv1, _, _ = start_reference_kms_server(kms_token, kek=kek)
            url1 = f"http://127.0.0.1:{kms_srv1.server_address[1]}"
            provider1 = HttpKmsKeyProvider(kms_url=url1, auth_token=kms_token, audit_key=audit_key)
            eng = HalfLifeEngine(root / "kms_outage_db", key_provider=provider1)
            rec = eng.create_record("kms-rec", b"kms-outage-payload", actor="ops")
            self.assertEqual(eng.read_record(rec["record_id"], actor="ops"), b"kms-outage-payload")

            # Simulate KMS crash/outage
            kms_srv1.shutdown()
            kms_srv1.server_close()
            with self.assertRaises(urllib.error.URLError):
                eng.read_record(rec["record_id"], actor="ops")
            with self.assertRaises(urllib.error.URLError):
                eng.create_record("during-kms-outage", b"blocked", actor="ops")
            eng.close()

            # Restart KMS with same master KEK and reconnect HalfLifeEngine cleanly
            kms_srv2, _, _ = start_reference_kms_server(kms_token, kek=kek)
            try:
                provider2 = HttpKmsKeyProvider(
                    kms_url=f"http://127.0.0.1:{kms_srv2.server_address[1]}",
                    auth_token=kms_token,
                    audit_key=audit_key,
                )
                eng2 = HalfLifeEngine(root / "kms_outage_db", key_provider=provider2)
                self.assertEqual(eng2.read_record(rec["record_id"], actor="ops"), b"kms-outage-payload")
                self.assertTrue(eng2.audit.verify_chain()["valid"])
                eng2.close()
            finally:
                kms_srv2.shutdown()
                kms_srv2.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)