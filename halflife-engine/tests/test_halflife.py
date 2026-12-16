"""Unit tests for HalfLifeFS cryptographic retention, key provider & audit hardening."""

import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ENGINE_ROOT = Path(__file__).resolve().parents[1]
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from cryptography.exceptions import InvalidTag

from core.engine import HalfLifeEngine, LegalHoldActiveError, RecordExpiredError
from encryption.crypto import decrypt_bytes, encrypt_bytes, generate_key
from retention.policies import RetentionPolicy


class TestHalfLifeEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cp_tmp = tempfile.TemporaryDirectory()
        self.engine = HalfLifeEngine(
            self.tmp.name,
            checkpoint_path=Path(self.cp_tmp.name) / "audit_checkpoints.jsonl",
        )

    def tearDown(self) -> None:
        self.engine.close()
        self.tmp.cleanup()
        self.cp_tmp.cleanup()

    def test_encrypt_decrypt_roundtrip_and_aad_tamper(self) -> None:
        key = generate_key()
        blob = encrypt_bytes(key, b"top-secret-dpdp-record", aad=b"rec1")
        self.assertEqual(decrypt_bytes(key, blob.nonce, blob.ciphertext, aad=b"rec1"), b"top-secret-dpdp-record")
        with self.assertRaises(InvalidTag):
            decrypt_bytes(key, blob.nonce, blob.ciphertext, aad=b"wrong-aad")

    def test_env_key_provider_avoids_colocated_master_key(self) -> None:
        key_hex = generate_key().hex()
        with tempfile.TemporaryDirectory() as env_tmp:
            old_val = os.environ.get("SENTINELCORE_MASTER_KEY")
            os.environ["SENTINELCORE_MASTER_KEY"] = key_hex
            try:
                eng = HalfLifeEngine(env_tmp)
                status = eng.key_management_status()
                self.assertEqual(status["provider_type"], "env")
                self.assertFalse(status["co_located_with_db"])
                self.assertTrue(status["sqlite_secure_delete"])
                self.assertFalse((Path(env_tmp) / ".master.key").exists())
                eng.close()
            finally:
                if old_val is None:
                    os.environ.pop("SENTINELCORE_MASTER_KEY", None)
                else:
                    os.environ["SENTINELCORE_MASTER_KEY"] = old_val

    def test_record_lifecycle_and_cryptographic_erasure(self) -> None:
        payload = b"sensitive customer record #42"
        rec = self.engine.create_record("customer-42", payload, policy_id="ephemeral-10s", actor="pytest", org_id="org-alpha")
        rid = rec["record_id"]

        self.assertEqual(self.engine.read_record(rid, actor="pytest"), payload)

        # Capture pre-erasure wrapped DEK to confirm keystore no longer contains it post-erasure
        pre_row = self.engine.conn.execute(
            "SELECT wrap_nonce, wrapped_dek FROM keystore WHERE record_id = ?", (rid,)
        ).fetchone()

        verification = self.engine.destroy_record_key(rid, reason="user_erasure_request", actor="pytest")
        self.assertTrue(verification["verified"])
        self.assertTrue(verification["keystore_scrubbed"])
        self.assertTrue(verification["kek_unwrap_rejected"])
        self.assertTrue(verification["sqlite_secure_delete"])
        self.assertTrue(verification["ciphertext_present"])

        post_row = self.engine.conn.execute(
            "SELECT wrap_nonce, wrapped_dek FROM keystore WHERE record_id = ?", (rid,)
        ).fetchone()
        self.assertNotEqual(post_row[0], pre_row[0])
        self.assertNotEqual(post_row[1], pre_row[1])

        with self.assertRaises(RecordExpiredError):
            self.engine.read_record(rid)

        chain = self.engine.audit.verify_chain()
        self.assertTrue(chain["valid"])
        self.assertTrue(chain["hmac_verified"])
        self.assertGreaterEqual(chain["checked_events"], 4)

    def test_ttl_expiry_and_legal_hold(self) -> None:
        self.engine.create_policy(
            RetentionPolicy("fast-1s", "Fast 1s", 1, "Expires in 1s", allow_legal_hold=True)
        )
        r1 = self.engine.create_record("auto-expire", b"ephemeral", policy_id="fast-1s")
        r2 = self.engine.create_record("held-record", b"preserve-me", policy_id="fast-1s")
        self.engine.set_legal_hold(r2["record_id"], True, actor="legal")

        time.sleep(1.15)
        erased = self.engine.expire_due_records()
        erased_ids = {e["record_id"] for e in erased}
        self.assertIn(r1["record_id"], erased_ids)
        self.assertNotIn(r2["record_id"], erased_ids)

        with self.assertRaises(LegalHoldActiveError):
            self.engine.destroy_record_key(r2["record_id"])

        self.engine.set_legal_hold(r2["record_id"], False, actor="legal")
        erased2 = self.engine.expire_due_records()
        self.assertIn(r2["record_id"], {e["record_id"] for e in erased2})

    def test_audit_chain_detects_single_edit_and_full_db_rewrite(self) -> None:
        self.engine.create_record("tamper-target", b"hello")
        self.assertTrue(self.engine.audit.verify_chain()["valid"])

        # Recompute SHA-256 hash chain as if an attacker rewrote the entire SQLite DB
        row = self.engine.conn.execute(
            "SELECT seq, timestamp, event_type, record_id, details_json, prev_hash FROM audit_events WHERE seq = 1"
        ).fetchone()
        forged_body = {
            "timestamp": row[1],
            "event_type": row[2],
            "record_id": row[3],
            "actor": "evil_attacker",
            "details": json.loads(row[4]),
            "prev_hash": row[5],
        }
        forged_hash = hashlib.sha256(
            json.dumps(forged_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.engine.conn.execute(
            "UPDATE audit_events SET actor = 'evil_attacker', entry_hash = ? WHERE seq = 1",
            (forged_hash,),
        )
        self.engine.conn.commit()
        check = self.engine.audit.verify_chain()
        self.assertFalse(check["valid"])
        self.assertEqual(check["broken_at_seq"], 1)

    def test_crash_recovery_and_report_exports(self) -> None:
        rec = self.engine.create_record("crash-target", b"important-bytes", org_id="org-beta")
        self.assertTrue(self.engine.audit_crash_recovery()["healthy"])

        for fmt, expected_ct in [("json", "application/json"), ("csv", "text/csv"), ("markdown", "text/markdown")]:
            body, ctype = self.engine.export_audit_report(fmt=fmt, org_id="org-beta")
            self.assertIn(expected_ct, ctype)
            self.assertIn(rec["record_id"], body)

        orphan = Path(self.tmp.name) / "vault" / "rec_orphan999.bin"
        orphan.write_bytes(b"stale-ciphertext")
        Path(rec["blob_path"]).unlink()
        recovery = self.engine.audit_crash_recovery()
        self.assertFalse(recovery["healthy"])
        self.assertIn("rec_orphan999.bin", recovery["orphaned_blobs"])
        self.assertIn(rec["record_id"], recovery["missing_active_blobs"])

    def test_checkpoint_completeness_required(self) -> None:
        self.engine.create_record("cp-1", b"one")
        self.engine.create_record("cp-2", b"two")
        self.assertTrue(self.engine.audit.verify_chain()["valid"])

        # Truncate checkpoint file to drop latest seq -> must fail completeness check
        lines = self.engine.checkpoint_path.read_text(encoding="utf-8").splitlines()
        self.engine.checkpoint_path.write_text(lines[0] + "\n", encoding="utf-8")
        res_truncated = self.engine.audit.verify_chain()
        self.assertFalse(res_truncated["valid"])
        self.assertIn("incomplete checkpoint coverage", res_truncated["reason"])

        # Delete checkpoint file altogether -> must fail
        self.engine.checkpoint_path.unlink()
        res_missing = self.engine.audit.verify_chain()
        self.assertFalse(res_missing["valid"])
        self.assertIn("missing", res_missing["reason"])

    def test_concurrent_reads_writes_and_erasure(self) -> None:
        import concurrent.futures

        errors: list[Exception] = []

        def worker(idx: int) -> None:
            try:
                rec = self.engine.create_record(f"conc-{idx}", f"payload-{idx}".encode(), org_id=f"org-{idx % 2}")
                pt = self.engine.read_record(rec["record_id"])
                assert pt == f"payload-{idx}".encode()
                ver = self.engine.destroy_record_key(rec["record_id"])
                assert ver["verified"]
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(worker, range(18)))

        self.assertEqual(errors, [])
        chain = self.engine.audit.verify_chain()
        self.assertTrue(chain["valid"])
        self.assertEqual(chain["checked_events"], 18 * 4)

    def test_remote_append_checkpoint_sink_with_independent_auth(self) -> None:
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from audit.checkpoints import RemoteAppendCheckpointSink

        stored_checkpoints: list[dict] = []
        sink_secret = "remote-sink-only-secret"

        class MockRemoteSinkHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                pass

            def _authed(self) -> bool:
                return self.headers.get("Authorization") == f"Bearer {sink_secret}"

            def do_GET(self):  # noqa: N802
                if not self._authed():
                    self.send_response(401)
                    self.end_headers()
                    return
                body = json.dumps({"checkpoints": stored_checkpoints}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):  # noqa: N802
                if not self._authed():
                    self.send_response(401)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0"))
                cp = json.loads(self.rfile.read(length).decode("utf-8"))
                stored_checkpoints.append(cp)
                self.send_response(201)
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), MockRemoteSinkHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/checkpoints"
            bad_sink = RemoteAppendCheckpointSink(url=url, auth_token="wrong-token")
            self.assertFalse(bad_sink.exists())

            good_sink = RemoteAppendCheckpointSink(url=url, auth_token=sink_secret)
            with tempfile.TemporaryDirectory() as r_tmp:
                eng = HalfLifeEngine(r_tmp, checkpoint_sink=good_sink)
                self.assertEqual(eng.key_management_status()["checkpoint_sink_type"], "remote-append-http")
                self.assertTrue(eng.key_management_status()["checkpoints_independent"])

                rec = eng.create_record("remote-cp-rec", b"remote-anchored-secret")
                eng.destroy_record_key(rec["record_id"])
                self.assertEqual(len(stored_checkpoints), 3)
                self.assertTrue(eng.audit.verify_chain()["valid"])

                # Simulate attacker rewriting DB without access to remote append-only store
                eng.conn.execute("UPDATE audit_events SET actor = 'forged' WHERE seq = 1")
                eng.conn.commit()
                self.assertFalse(eng.audit.verify_chain()["valid"])
                eng.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_interrupted_write_recovery_consistency(self) -> None:
        good = self.engine.create_record("committed-before-crash", b"intact-data")
        # Simulate crash mid-write: partial blob written, DB row never committed
        partial_blob = Path(self.tmp.name) / "vault" / "rec_interrupted.bin"
        partial_blob.write_bytes(b"partial-uncommitted-bytes")

        recovery = self.engine.audit_crash_recovery()
        self.assertFalse(recovery["healthy"])
        self.assertIn("rec_interrupted.bin", recovery["orphaned_blobs"])
        self.assertEqual(recovery["missing_active_blobs"], [])
        # Previously committed records remain intact and decryptable
        self.assertEqual(self.engine.read_record(good["record_id"]), b"intact-data")

    def test_checkpoint_outbox_retry_reconciliation_and_strict_mode(self) -> None:
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from audit.checkpoints import RemoteAppendCheckpointSink

        stored: list[dict] = []
        state = {"down": True}

        class FlakySinkHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                pass

            def do_GET(self):  # noqa: N802
                if state["down"]:
                    self.send_response(503)
                    self.end_headers()
                    return
                body = json.dumps({"checkpoints": stored}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):  # noqa: N802
                if state["down"]:
                    self.send_response(503)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0"))
                stored.append(json.loads(self.rfile.read(length).decode("utf-8")))
                self.send_response(201)
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), FlakySinkHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/checkpoints"
            sink = RemoteAppendCheckpointSink(url=url)

            # 1. Outbox mode queues during outage and reconciles upon recovery
            with tempfile.TemporaryDirectory() as td1:
                eng1 = HalfLifeEngine(td1, checkpoint_sink=sink, strict_checkpoints=False)
                eng1.create_record("queued-during-outage", b"payload")
                self.assertEqual(eng1.audit.pending_checkpoint_count(), 1)
                self.assertFalse(eng1.audit.verify_chain()["valid"])

                state["down"] = False
                rec_res = eng1.audit.reconcile_checkpoints()
                self.assertEqual(rec_res["flushed"], 1)
                self.assertEqual(rec_res["pending"], 0)
                self.assertTrue(eng1.audit.verify_chain()["valid"])
                eng1.close()

            # 2. Strict mode compensates local SQLite on remote sink failure (no phantom DB/sink drift)
            state["down"] = True
            with tempfile.TemporaryDirectory() as td2:
                eng2 = HalfLifeEngine(td2, checkpoint_sink=sink, strict_checkpoints=True)
                with self.assertRaises(RuntimeError):
                    eng2.audit.append("STRICT_TEST", "rec_1", "tester", {})
                self.assertEqual(len(eng2.audit.list_events()), 0)
                self.assertEqual(eng2.audit.pending_checkpoint_count(), 0)
                self.assertEqual(len(stored), 1)  # Previous successful run only; no phantom entry
                eng2.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_crash_injection_boundaries_and_idempotent_checkpoints(self) -> None:
        from audit.checkpoints import CheckpointConflictError, FileCheckpointSink

        with tempfile.TemporaryDirectory() as db_dir, tempfile.TemporaryDirectory() as cp_dir:
            cp_file = Path(cp_dir) / "idempotent.checkpoints.jsonl"
            sink = FileCheckpointSink(cp_file)
            eng = HalfLifeEngine(db_dir, checkpoint_sink=sink, strict_checkpoints=False)

            # 1. Crash after external sink append, BEFORE deleting from checkpoint_outbox
            ev = eng.audit.append("CRASH_WINDOW_1", "rec_a", "tester", {})
            cp_payload = {
                "seq": ev["seq"],
                "entry_hash": ev["entry_hash"],
                "hmac_tag": ev["hmac_tag"],
                "timestamp": ev["timestamp"],
            }
            # Re-inject row into outbox to simulate process crash before DELETE FROM checkpoint_outbox
            eng.conn.execute(
                "INSERT INTO checkpoint_outbox (seq, payload_json, attempts, last_error) VALUES (?, ?, 0, '')",
                (ev["seq"], json.dumps(cp_payload)),
            )
            eng.conn.commit()
            rec_res = eng.audit.reconcile_checkpoints()
            self.assertEqual(rec_res["flushed"], 1)
            self.assertEqual(rec_res["pending"], 0)
            # Sink must remain idempotent: still exactly 1 line, no duplicate!
            self.assertEqual(len(sink.fetch_all()), 1)
            self.assertTrue(eng.audit.verify_chain()["valid"])

            # 2. Conflicting entry_hash for same seq must be rejected
            with self.assertRaises(CheckpointConflictError):
                sink.append({**cp_payload, "entry_hash": "f" * 64})

            # 3. Simulated phantom checkpoint in external store when DB has no matching seq
            sink.append({**cp_payload, "seq": 99, "entry_hash": "a" * 64})
            check = eng.audit.verify_chain()
            self.assertFalse(check["valid"])
            self.assertIn("phantom", check["reason"])
            eng.close()

    def test_directory_sync_failure_raises_explicit_error(self) -> None:
        import errno
        from unittest.mock import patch
        from audit.checkpoints import FileCheckpointSink
        from core.fs_utils import DirectorySyncError, atomic_write_bytes, fsync_dir

        real_fsync = os.fsync

        def failing_dir_fsync(fd: int) -> None:
            # Fail only on directory descriptors (fstat S_ISDIR)
            import stat
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.EIO, "Simulated I/O error on directory fsync")
            return real_fsync(fd)

        with tempfile.TemporaryDirectory() as td:
            with patch("core.fs_utils.os.fsync", side_effect=failing_dir_fsync):
                with self.assertRaises(DirectorySyncError):
                    fsync_dir(Path(td))
                with self.assertRaises(DirectorySyncError):
                    atomic_write_bytes(Path(td) / "blob.bin", b"data")
                sink = FileCheckpointSink(Path(td) / "cp.jsonl")
                with self.assertRaises(DirectorySyncError):
                    sink.append({"seq": 1, "entry_hash": "a" * 64, "hmac_tag": "b" * 64, "timestamp": "t"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
