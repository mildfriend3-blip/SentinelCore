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

from audit.checkpoints import (
    CheckpointConflictError,
    RemoteAppendCheckpointSink,
    S3ObjectLockCheckpointSink,
)
from audit.remote_server import (
    start_reference_checkpoint_server,
    start_reference_s3_object_lock_server,
)
from core.engine import HalfLifeEngine, RecordExpiredError
from core.tls_transport import generate_ephemeral_loopback_cert
from encryption.crypto import generate_key
from encryption.key_provider import KeyProvider, KeyProviderInfo
from encryption.kms import (
    HttpKmsKeyProvider,
    KmsOperationError,
    VaultTransitKeyProvider,
    start_reference_kms_server,
)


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

    def test_tls_enforcement_vault_transit_and_s3_object_lock_over_https(self) -> None:
        # 1. Plain HTTP rejected on non-loopback endpoints & whenever require_tls=True
        for remote_url in ("http://kms.internal.example:8200", "http://10.0.0.5:9000"):
            with self.assertRaises(ValueError):
                HttpKmsKeyProvider(kms_url=remote_url, auth_token="t")
            with self.assertRaises(ValueError):
                VaultTransitKeyProvider(vault_addr=remote_url, vault_token="t")
            with self.assertRaises(ValueError):
                RemoteAppendCheckpointSink(remote_url, auth_token="t")
            with self.assertRaises(ValueError):
                S3ObjectLockCheckpointSink(
                    endpoint_url=remote_url,
                    bucket="audit-worm",
                    access_key="ak",
                    secret_key="sk",
                )
        with self.assertRaises(ValueError):
            HttpKmsKeyProvider(kms_url="http://127.0.0.1:8200", auth_token="t", require_tls=True)

        # 2. Live HTTPS TLS with CA-pinned Vault Transit + S3 Object Lock COMPLIANCE
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cert_path, key_path = generate_ephemeral_loopback_cert(root / "certs")
            vault_token = "hvs.CAESIFaultTransitTestToken"
            ak, sk = "AKIATESTSENTINEL", "secret-key-sentinel-v13"

            kms_srv, kms_store, _ = start_reference_kms_server(
                vault_token, tls_cert=cert_path, tls_key=key_path
            )
            s3_srv, s3_store, _ = start_reference_s3_object_lock_server(
                bucket="sentinel-worm-bucket",
                access_key=ak,
                secret_key=sk,
                db_path=root / "s3_worm.db",
                tls_cert=cert_path,
                tls_key=key_path,
            )
            try:
                kms_https = f"https://127.0.0.1:{kms_srv.server_address[1]}"
                s3_https = f"https://127.0.0.1:{s3_srv.server_address[1]}"

                # Without CA pinning, self-signed TLS server MUST fail certificate verification
                unpinned = VaultTransitKeyProvider(
                    vault_addr=kms_https, vault_token=vault_token, require_tls=True
                )
                with self.assertRaises(urllib.error.URLError):
                    unpinned.wrap_dek(os.urandom(32), b"aad")

                # With CA pinning, full Vault Transit + S3 Object Lock COMPLIANCE lifecycle works over TLS
                vault_provider = VaultTransitKeyProvider(
                    vault_addr=kms_https,
                    vault_token=vault_token,
                    key_name="halflifefs-kek",
                    ca_file=cert_path,
                    require_tls=True,
                )
                s3_sink = S3ObjectLockCheckpointSink(
                    endpoint_url=s3_https,
                    bucket="sentinel-worm-bucket",
                    access_key=ak,
                    secret_key=sk,
                    lock_mode="COMPLIANCE",
                    retention_days=365,
                    ca_file=cert_path,
                    require_tls=True,
                )
                eng = HalfLifeEngine(root / "vault_engine", checkpoint_sink=s3_sink, key_provider=vault_provider)
                status = eng.key_management_status()
                self.assertEqual(status["provider_type"], "vault-transit-kms")
                self.assertEqual(eng._kek, b"")

                rec = eng.create_record("vault-s3", b"tls-encrypted-worm-record", actor="secops")
                self.assertEqual(eng.read_record(rec["record_id"], actor="secops"), b"tls-encrypted-worm-record")

                # S3 sink persisted immutable checkpoint & rejects conflicting overwrite + DELETE
                fetched = s3_sink.fetch_all()
                self.assertGreaterEqual(len(fetched), 1)
                with self.assertRaises(CheckpointConflictError):
                    s3_sink.append({**fetched[0], "entry_hash": "f" * 64})
                erased = eng.destroy_record_key(rec["record_id"], reason="compliance-erase", actor="secops")
                self.assertTrue(erased["verified"])
                self.assertTrue(eng.audit.verify_chain()["valid"])
                eng.close()

                # Also verify HttpKmsKeyProvider + RemoteAppendCheckpointSink work strictly over TLS
                cp_srv_tls, cp_store_tls, _ = start_reference_checkpoint_server(
                    "tls-cp-token", db_path=root / "tls_cp.db", worm_retention_seconds=3600, tls_cert=cert_path, tls_key=key_path
                )
                try:
                    tls_kms = HttpKmsKeyProvider(kms_url=kms_https, auth_token=vault_token, ca_file=cert_path, require_tls=True)
                    tls_cp = RemoteAppendCheckpointSink(
                        f"https://127.0.0.1:{cp_srv_tls.server_address[1]}/checkpoints",
                        auth_token="tls-cp-token",
                        ca_file=cert_path,
                        require_tls=True,
                    )
                    eng_tls = HalfLifeEngine(root / "tls_engine", checkpoint_sink=tls_cp, key_provider=tls_kms)
                    rec2 = eng_tls.create_record("tls-http", b"https-kms-worm", actor="secops")
                    self.assertEqual(eng_tls.read_record(rec2["record_id"], actor="secops"), b"https-kms-worm")
                    self.assertTrue(eng_tls.audit.verify_chain()["valid"])
                    eng_tls.close()
                finally:
                    cp_srv_tls.shutdown()
                    cp_srv_tls.server_close()
                    cp_store_tls.close()
            finally:
                kms_srv.shutdown()
                kms_srv.server_close()
                s3_srv.shutdown()
                s3_srv.server_close()
                s3_store.close()

    def test_live_external_vault_and_s3_object_lock_services(self) -> None:
        vault_addr = os.environ.get("SENTINELCORE_LIVE_VAULT_ADDR")
        vault_token = os.environ.get("SENTINELCORE_LIVE_VAULT_TOKEN")
        vault_ca = os.environ.get("SENTINELCORE_LIVE_VAULT_CA")
        s3_endpoint = os.environ.get("SENTINELCORE_LIVE_S3_ENDPOINT")
        s3_bucket = os.environ.get("SENTINELCORE_LIVE_S3_BUCKET")
        s3_ak = os.environ.get("SENTINELCORE_LIVE_S3_ACCESS_KEY", "test")
        s3_sk = os.environ.get("SENTINELCORE_LIVE_S3_SECRET_KEY", "test")
        s3_ca = os.environ.get("SENTINELCORE_LIVE_S3_CA")

        if not (vault_addr and vault_token and s3_endpoint and s3_bucket):
            self.skipTest("External live Vault + S3 Object Lock environment variables not set on this host")

        import boto3  # type: ignore
        from botocore.exceptions import ClientError  # type: ignore

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault_kms = VaultTransitKeyProvider(
                vault_addr=vault_addr,
                vault_token=vault_token,
                key_name=os.environ.get("SENTINELCORE_LIVE_VAULT_KEY", "halflifefs-kek"),
                ca_file=vault_ca,
                require_tls=True,
            )
            s3_sink = S3ObjectLockCheckpointSink(
                endpoint_url=s3_endpoint,
                bucket=s3_bucket,
                access_key=s3_ak,
                secret_key=s3_sk,
                lock_mode="COMPLIANCE",
                retention_days=30,
                ca_file=s3_ca,
                require_tls=s3_endpoint.startswith("https://"),
            )
            eng = HalfLifeEngine(root / "live_cloud", checkpoint_sink=s3_sink, key_provider=vault_kms)
            self.assertEqual(eng.key_management_status()["provider_type"], "vault-transit-kms")
            self.assertEqual(eng._kek, b"")

            rec = eng.create_record("live-vault-s3", b"real-vault-and-s3-object-lock", actor="ci")
            self.assertEqual(eng.read_record(rec["record_id"], actor="ci"), b"real-vault-and-s3-object-lock")
            rot = eng.rotate_kek(actor="ci")
            self.assertEqual(rot["rotated_records"], 1)
            self.assertEqual(eng.read_record(rec["record_id"], actor="ci"), b"real-vault-and-s3-object-lock")
            erased = eng.destroy_record_key(rec["record_id"], reason="ttl", actor="ci")
            self.assertTrue(erased["verified"])
            self.assertTrue(eng.audit.verify_chain()["valid"])

            checkpoints = s3_sink.fetch_all()
            self.assertGreaterEqual(len(checkpoints), 2)
            with self.assertRaises(CheckpointConflictError):
                s3_sink.append({**checkpoints[0], "entry_hash": "e" * 64})
            eng.close()

            # Cross-verify WORM retention & DELETE rejection with official AWS boto3 SDK
            s3_client = boto3.client(
                "s3",
                endpoint_url=s3_endpoint,
                aws_access_key_id=s3_ak,
                aws_secret_access_key=s3_sk,
                region_name="us-east-1",
                verify=s3_ca if s3_ca else True,
            )
            obj_key = f"{s3_sink.prefix}seq_{int(checkpoints[0]['seq']):012d}.json"
            head = s3_client.head_object(Bucket=s3_bucket, Key=obj_key)
            self.assertEqual(head.get("ObjectLockMode"), "COMPLIANCE")
            self.assertIn("ObjectLockRetainUntilDate", head)
            ver_id = head["VersionId"]
            with self.assertRaises(ClientError) as ctx:
                s3_client.delete_object(Bucket=s3_bucket, Key=obj_key, VersionId=ver_id)
            self.assertEqual(ctx.exception.response["ResponseMetadata"]["HTTPStatusCode"], 403)

    def test_kek_rotation_preserves_active_records_and_isolates_old_kek(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. Local KeyProvider KEK rotation
            k1 = KeyProvider(generate_key(), KeyProviderInfo("explicit-k1", "mem://k1", False))
            k2 = KeyProvider(generate_key(), KeyProviderInfo("explicit-k2", "mem://k2", False))
            eng = HalfLifeEngine(root / "local_rot", key_provider=k1)
            r_active = eng.create_record("rot-active", b"secret-before-rotation", actor="ops")
            r_erased = eng.create_record("rot-erased", b"erased-before-rotation", actor="ops")
            eng.destroy_record_key(r_erased["record_id"], reason="expired", actor="ops")

            rot_res = eng.rotate_kek(new_key_provider=k2, actor="secops")
            self.assertEqual(rot_res["rotated_records"], 1)
            self.assertEqual(rot_res["max_kek_version"], 2)
            # Active record still decrypts under k2, erased record stays destroyed, audit chain valid
            self.assertEqual(eng.read_record(r_active["record_id"], actor="ops"), b"secret-before-rotation")
            with self.assertRaises(RecordExpiredError):
                eng.read_record(r_erased["record_id"], actor="ops")
            # Confirm old KEK k1 can no longer unwrap rotated ciphertext stored in SQLite
            row = eng.conn.execute(
                "SELECT policy_id, wrap_nonce, wrapped_dek FROM keystore k JOIN records r ON k.record_id = r.record_id WHERE k.record_id = ?",
                (r_active["record_id"],),
            ).fetchone()
            with self.assertRaises(Exception):
                k1.unwrap_dek(row[1], row[2], eng._aad(r_active["record_id"], row[0]))
            self.assertTrue(eng.audit.verify_chain()["valid"])
            eng.close()

            # 2. HTTPS Vault Transit in-place KEK rotation (vault:v1 -> vault:v2)
            cert_path, key_path = generate_ephemeral_loopback_cert(root / "rot_certs")
            vault_tok = "vault-rot-token"
            srv, store, _ = start_reference_kms_server(vault_tok, tls_cert=cert_path, tls_key=key_path)
            try:
                vp = VaultTransitKeyProvider(
                    vault_addr=f"https://127.0.0.1:{srv.server_address[1]}",
                    vault_token=vault_tok,
                    key_name="halflifefs-kek",
                    ca_file=cert_path,
                    require_tls=True,
                )
                eng_v = HalfLifeEngine(root / "vault_rot", key_provider=vp)
                rv = eng_v.create_record("vault-rot", b"vault-v1-data", actor="secops")
                rot_v = eng_v.rotate_kek(actor="secops")
                self.assertEqual(rot_v["rotated_records"], 1)
                self.assertEqual(store.key_version, 2)
                w_dek = eng_v.conn.execute(
                    "SELECT wrapped_dek FROM keystore WHERE record_id = ?", (rv["record_id"],)
                ).fetchone()[0]
                self.assertTrue(w_dek.startswith(b"vault:v2:"))
                self.assertEqual(eng_v.read_record(rv["record_id"], actor="secops"), b"vault-v1-data")
                self.assertTrue(eng_v.audit.verify_chain()["valid"])
                eng_v.close()
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
