"""Tests for external HTTP KMS KeyProvider & WORM Object-Lock checkpoint immutability."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ENGINE_ROOT = Path(__file__).resolve().parents[1]
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from audit.checkpoints import CheckpointConflictError, RemoteAppendCheckpointSink
from audit.remote_server import start_reference_checkpoint_server
from core.engine import HalfLifeEngine
from encryption.kms import HttpKmsKeyProvider, KmsOperationError, start_reference_kms_server


def _raw_http(url: str, method: str, headers: dict[str, str], body: bytes | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        err.close()
        return err.code, json.loads(raw)


class TestKmsAndWormCompliance(unittest.TestCase):
    def test_external_http_kms_isolates_kek_and_enforces_revocation(self) -> None:
        kms_token = "kms-secret-token"
        cp_token = "worm-cp-token"
        kms_srv, kms_store, _ = start_reference_kms_server(kms_token)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cp_srv, cp_store, _ = start_reference_checkpoint_server(
                cp_token, db_path=root / "worm.db", worm_retention_seconds=3600
            )
            try:
                kms_url = f"http://127.0.0.1:{kms_srv.server_address[1]}"
                cp_url = f"http://127.0.0.1:{cp_srv.server_address[1]}/checkpoints"
                kms_provider = HttpKmsKeyProvider(kms_url=kms_url, auth_token=kms_token)
                worm_sink = RemoteAppendCheckpointSink(cp_url, auth_token=cp_token)

                eng = HalfLifeEngine(root / "engine", checkpoint_sink=worm_sink, key_provider=kms_provider)
                status = eng.key_management_status()
                self.assertEqual(status["provider_type"], "external-http-kms")
                self.assertEqual(eng._kek, b"")  # Zero KEK material inside HalfLifeEngine process

                rec_keep = eng.create_record("kms-keep", b"classified-kms-data", actor="ops")
                rec_erase = eng.create_record("kms-erase", b"short-lived-data", actor="ops")
                self.assertEqual(eng.read_record(rec_keep["record_id"], actor="ops"), b"classified-kms-data")

                # Erasure scrubs wrapped DEK and verifies remote KMS unwrap rejection
                erased = eng.destroy_record_key(rec_erase["record_id"], reason="ttl", actor="ops")
                self.assertTrue(erased["verified"])
                self.assertTrue(erased["kek_unwrap_rejected"])
                self.assertTrue(eng.audit.verify_chain()["valid"])

                # Global KMS master key revocation blocks decrypting even active records immediately
                code_rev, _ = _raw_http(
                    f"{kms_url}/v1/revoke",
                    "POST",
                    headers={"Authorization": f"Bearer {kms_token}"},
                )
                self.assertEqual(code_rev, 200)
                with self.assertRaises(KmsOperationError):
                    eng.read_record(rec_keep["record_id"], actor="ops")
                eng.close()
            finally:
                kms_srv.shutdown()
                kms_srv.server_close()
                cp_srv.shutdown()
                cp_srv.server_close()
                cp_store.close()

    def test_worm_object_lock_rejects_deletes_and_overwrites(self) -> None:
        cp_token = "worm-lock-secret"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            srv, store, _ = start_reference_checkpoint_server(
                cp_token, db_path=root / "worm_lock.db", worm_retention_seconds=7200
            )
            url = f"http://127.0.0.1:{srv.server_address[1]}/checkpoints"
            hdrs = {"Authorization": f"Bearer {cp_token}"}
            try:
                sink = RemoteAppendCheckpointSink(url, auth_token=cp_token)
                cp1 = {"seq": 1, "entry_hash": "a" * 64, "hmac_tag": "b" * 64, "timestamp": "2026-12-16T00:00:00Z"}
                sink.append(cp1)

                code_del, body_del = _raw_http(url, "DELETE", hdrs)
                self.assertEqual(code_del, 403)
                self.assertTrue(body_del.get("immutable"))

                code_put, _ = _raw_http(url, "PUT", hdrs, body=b"{}")
                self.assertEqual(code_put, 403)

                with self.assertRaises(CheckpointConflictError):
                    sink.append({**cp1, "entry_hash": "c" * 64})
            finally:
                srv.shutdown()
                srv.server_close()
                store.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
