"""Unit tests for HalfLifeFS cryptographic retention & erasure verification."""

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
        self.engine = HalfLifeEngine(self.tmp.name)

    def tearDown(self) -> None:
        self.engine.close()
        self.tmp.cleanup()

    def test_encrypt_decrypt_roundtrip_and_aad_tamper(self) -> None:
        key = generate_key()
        blob = encrypt_bytes(key, b"top-secret-dpdp-record", aad=b"rec1")
        self.assertEqual(decrypt_bytes(key, blob.nonce, blob.ciphertext, aad=b"rec1"), b"top-secret-dpdp-record")
        with self.assertRaises(InvalidTag):
            decrypt_bytes(key, blob.nonce, blob.ciphertext, aad=b"wrong-aad")

    def test_record_lifecycle_and_cryptographic_erasure(self) -> None:
        payload = b"sensitive customer record #42"
        rec = self.engine.create_record("customer-42", payload, policy_id="ephemeral-10s", actor="pytest")
        rid = rec["record_id"]

        self.assertEqual(self.engine.read_record(rid, actor="pytest"), payload)

        verification = self.engine.destroy_record_key(rid, reason="user_erasure_request", actor="pytest")
        self.assertTrue(verification["verified"])
        self.assertTrue(verification["unwrap_failed"])
        self.assertTrue(verification["ciphertext_present"])
        self.assertTrue(verification["ciphertext_unrecoverable"])

        with self.assertRaises(RecordExpiredError):
            self.engine.read_record(rid)

        chain = self.engine.audit.verify_chain()
        self.assertTrue(chain["valid"])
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

        # Release hold and confirm expiry sweep cleans it up.
        self.engine.set_legal_hold(r2["record_id"], False, actor="legal")
        erased2 = self.engine.expire_due_records()
        self.assertIn(r2["record_id"], {e["record_id"] for e in erased2})

    def test_audit_chain_detects_tampering(self) -> None:
        self.engine.create_record("tamper-target", b"hello")
        self.assertTrue(self.engine.audit.verify_chain()["valid"])

        # Tamper directly with an audit row in SQLite.
        self.engine.conn.execute("UPDATE audit_events SET actor = 'evil_attacker' WHERE seq = 1")
        self.engine.conn.commit()
        check = self.engine.audit.verify_chain()
        self.assertFalse(check["valid"])
        self.assertEqual(check["broken_at_seq"], 1)

    def test_crash_recovery_audit_detects_orphaned_and_missing_blobs(self) -> None:
        rec = self.engine.create_record("crash-target", b"important-bytes")
        healthy = self.engine.audit_crash_recovery()
        self.assertTrue(healthy["healthy"])

        # Simulate orphan ciphertext blob left behind by an interrupted write
        orphan = Path(self.tmp.name) / "vault" / "rec_orphan999.bin"
        orphan.write_bytes(b"stale-ciphertext")
        # Simulate missing active ciphertext blob
        Path(rec["blob_path"]).unlink()

        recovery = self.engine.audit_crash_recovery()
        self.assertFalse(recovery["healthy"])
        self.assertIn("rec_orphan999.bin", recovery["orphaned_blobs"])
        self.assertIn(rec["record_id"], recovery["missing_active_blobs"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
