"""Tests for external HTTP KMS KeyProvider & WORM Object-Lock checkpoint immutability."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import ssl
import sys
import tempfile
import unittest
from unittest import mock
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
from core.tls_transport import build_client_ssl_context, generate_ephemeral_loopback_cert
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
    def test_client_ssl_context_enforces_tls12_and_certificate_verification(self) -> None:
        context = build_client_ssl_context()
        self.assertGreaterEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)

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

        # The development override must never bypass an explicit TLS requirement.
        with mock.patch.dict(os.environ, {"SENTINELCORE_ALLOW_INSECURE_HTTP": "1"}):
            with self.assertRaises(ValueError):
                HttpKmsKeyProvider(
                    kms_url="http://127.0.0.1:8200",
                    auth_token="t",
                    require_tls=True,
                )
            with self.assertRaises(ValueError):
                VaultTransitKeyProvider(
                    vault_addr="http://127.0.0.1:8200",
                    vault_token="t",
                    require_tls=True,
                )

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

    def test_interrupted_kek_rotation_recovery_and_backup_restore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            storage_dir = root / "engine_data"
            cp_path = root / "checkpoints.jsonl"
            audit_key_hex = generate_key().hex()
            prev_audit_env = os.environ.get("SENTINELCORE_AUDIT_KEY")
            os.environ["SENTINELCORE_AUDIT_KEY"] = audit_key_hex
            try:
                k1 = KeyProvider(generate_key(), KeyProviderInfo("explicit-k1", "mem://k1", False))
                k2 = KeyProvider(generate_key(), KeyProviderInfo("explicit-k2", "mem://k2", False))

                eng = HalfLifeEngine(storage_dir, key_provider=k1, checkpoint_path=cp_path)
                recs = [
                    eng.create_record("r1", b"payload-1", actor="ops"),
                    eng.create_record("r2", b"payload-2", actor="ops"),
                    eng.create_record("r3", b"payload-3", actor="ops"),
                ]

                # Inject failure partway through KEK rotation after record #1 is rewrapped
                orig_wrap = k2.wrap_dek
                wrap_calls = 0

                def flaky_wrap(dek: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
                    nonlocal wrap_calls
                    wrap_calls += 1
                    if wrap_calls == 2:
                        raise RuntimeError("Simulated KMS transient failure during KEK rotation")
                    return orig_wrap(dek, aad)

                k2.wrap_dek = flaky_wrap  # type: ignore[method-assign]
                with self.assertRaises(RuntimeError):
                    eng.rotate_kek(new_key_provider=k2, actor="secops")
                k2.wrap_dek = orig_wrap  # type: ignore[method-assign]

                # Verify FAILED rotation state & durable KEK_ROTATION_FAILED audit event
                rot_row = eng.conn.execute(
                    "SELECT status, target_version, rotated_records FROM kek_rotations ORDER BY started_at DESC LIMIT 1"
                ).fetchone()
                self.assertEqual(rot_row, ("FAILED", 2, 1))
                events = eng.audit.list_events(limit=20)
                self.assertTrue(any(ev["event_type"] == "KEK_ROTATION_FAILED" for ev in events))
                self.assertTrue(eng.audit.verify_chain()["valid"])
                eng.close()

                # Reopen engine after crash/restart in half-rotated state:
                # 1 record already at kek_version=2 (k2), 2 records still at kek_version=1 (k1).
                reopened = HalfLifeEngine(
                    storage_dir,
                    key_provider=k1,
                    previous_key_providers={2: k2},
                    checkpoint_path=cp_path,
                )
                self.assertEqual(reopened.read_record(recs[0]["record_id"], actor="ops"), b"payload-1")
                self.assertEqual(reopened.read_record(recs[1]["record_id"], actor="ops"), b"payload-2")
                self.assertEqual(reopened.read_record(recs[2]["record_id"], actor="ops"), b"payload-3")

                # Resume interrupted rotation -> only remaining 2 records rewrapped cleanly
                resumed = reopened.rotate_kek(new_key_provider=k2, actor="secops", resume=True)
                self.assertTrue(resumed["resumed"])
                self.assertEqual(resumed["rotated_records"], 2)
                self.assertEqual(resumed["total_rotated_in_cycle"], 3)
                self.assertEqual(resumed["max_kek_version"], 2)
                for idx, rec in enumerate(recs, start=1):
                    self.assertEqual(reopened.read_record(rec["record_id"], actor="ops"), f"payload-{idx}".encode())

                # Post-rotation created record inherits kek_version=2
                r4 = reopened.create_record("r4-post-rot", b"payload-4", actor="ops")
                r4_ver = reopened.conn.execute(
                    "SELECT kek_version FROM keystore WHERE record_id = ?", (r4["record_id"],)
                ).fetchone()[0]
                self.assertEqual(r4_ver, 2)
                self.assertTrue(reopened.audit.verify_chain()["valid"])

                # Hot SQLite backup & restore after rotation
                backup_dir = root / "restored_engine"
                (backup_dir / "vault").mkdir(parents=True, exist_ok=True)
                dst_conn = sqlite3.connect(str(backup_dir / "halflife.db"))
                try:
                    reopened.conn.backup(dst_conn)
                finally:
                    dst_conn.close()
                for blob_file in (storage_dir / "vault").glob("*.bin"):
                    shutil.copy2(blob_file, backup_dir / "vault" / blob_file.name)
                reopened.close()

                # Restored DB works purely with k2 (without k1!), passes audit chain, and isolates k1
                restored = HalfLifeEngine(backup_dir, key_provider=k2, checkpoint_path=cp_path)
                for idx, rec in enumerate(recs, start=1):
                    self.assertEqual(restored.read_record(rec["record_id"], actor="auditor"), f"payload-{idx}".encode())
                self.assertEqual(restored.read_record(r4["record_id"], actor="auditor"), b"payload-4")
                chain_check = restored.audit.verify_chain()
                self.assertTrue(chain_check["valid"])
                self.assertTrue(chain_check["hmac_verified"])
                restored.close()
            finally:
                if prev_audit_env is None:
                    os.environ.pop("SENTINELCORE_AUDIT_KEY", None)
                else:
                    os.environ["SENTINELCORE_AUDIT_KEY"] = prev_audit_env

    def test_hardened_kek_rotation_crash_checkpoints_concurrency_and_failures(self) -> None:
        import concurrent.futures

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            audit_hex = generate_key().hex()
            prev_audit_env = os.environ.get("SENTINELCORE_AUDIT_KEY")
            os.environ["SENTINELCORE_AUDIT_KEY"] = audit_hex
            try:
                # 1. Real child-process termination (os._exit(137)) at every checkpoint stage
                for stage in ("after_start", "after_record_1", "before_complete"):
                    sdir = root / f"crash_{stage}"
                    cpath = root / f"cp_{stage}.jsonl"
                    k1_bytes = generate_key()
                    k2_bytes = generate_key()
                    k1 = KeyProvider(k1_bytes, KeyProviderInfo("explicit-k1", "mem://k1", False))
                    k2 = KeyProvider(k2_bytes, KeyProviderInfo("explicit-k2", "mem://k2", False))
                    eng = HalfLifeEngine(sdir, key_provider=k1, checkpoint_path=cpath)
                    active_ids = [
                        eng.create_record(f"a{i}", f"data-{i}".encode(), actor="ops")["record_id"]
                        for i in range(3)
                    ]
                    erased_id = eng.create_record("e0", b"erased-secret", actor="ops")["record_id"]
                    eng.destroy_record_key(erased_id, reason="expired", actor="ops")
                    eng.close()

                    child_code = f"""
import os, sys
sys.path.insert(0, {json.dumps(str(ENGINE_ROOT))})
from encryption.key_provider import KeyProvider, KeyProviderInfo
from core.engine import HalfLifeEngine
k1 = KeyProvider(bytes.fromhex({json.dumps(k1_bytes.hex())}), KeyProviderInfo("explicit-k1", "mem://k1", False))
k2 = KeyProvider(bytes.fromhex({json.dumps(k2_bytes.hex())}), KeyProviderInfo("explicit-k2", "mem://k2", False))
eng = HalfLifeEngine({json.dumps(str(sdir))}, key_provider=k1, checkpoint_path={json.dumps(str(cpath))})
def _crash(st):
    if st == {json.dumps(stage)}:
        os._exit(137)
eng.rotate_kek(new_key_provider=k2, actor="crash-child", on_checkpoint=_crash)
"""
                    proc = subprocess.run([sys.executable, "-c", child_code], capture_output=True)
                    self.assertEqual(proc.returncode, 137, msg=f"Stage {stage} did not crash with 137")

                    # Unavailable target provider during resume must fail explicitly without losing records
                    unavail_k2 = KeyProvider(k2_bytes, KeyProviderInfo("explicit-k2", "mem://k2", False))

                    def _down(_dek: bytes, _aad: bytes = b"") -> tuple[bytes, bytes]:
                        raise ConnectionError("Target KMS offline during recovery")

                    unavail_k2.wrap_dek = _down  # type: ignore[method-assign]
                    reopened = HalfLifeEngine(
                        sdir,
                        key_provider=k1,
                        previous_key_providers={2: k2},
                        checkpoint_path=cpath,
                    )
                    if stage != "before_complete":
                        with self.assertRaises(ConnectionError):
                            reopened.rotate_kek(new_key_provider=unavail_k2, actor="rec", resume=True)

                    # All 3 active records readable mid-outage; erased record never becomes readable
                    for idx, rid in enumerate(active_ids):
                        self.assertEqual(reopened.read_record(rid, actor="ops"), f"data-{idx}".encode())
                    with self.assertRaises(RecordExpiredError):
                        reopened.read_record(erased_id, actor="ops")

                    # Resume with healthy k2 succeeds idempotently
                    res = reopened.rotate_kek(new_key_provider=k2, actor="rec", resume=True)
                    self.assertTrue(res["resumed"])
                    self.assertEqual(res["max_kek_version"], 2)
                    self.assertEqual(res["total_rotated_in_cycle"], 3)
                    self.assertTrue(reopened.audit.verify_chain()["valid"])
                    reopened.close()

                # 2. DB write failure + Audit-ledger failure + Inconsistent state row + Concurrent requests
                sdir2 = root / "failures_and_conc"
                cp2 = root / "cp_conc.jsonl"
                k1 = KeyProvider(generate_key(), KeyProviderInfo("explicit-k1", "mem://k1", False))
                k2 = KeyProvider(generate_key(), KeyProviderInfo("explicit-k2", "mem://k2", False))
                k3 = KeyProvider(generate_key(), KeyProviderInfo("explicit-k3", "mem://k3", False))

                class _FlakySink:
                    sink_type = "flaky-test"
                    is_independent = True
                    location = "mem://flaky"

                    def __init__(self) -> None:
                        self.fail = False
                        self.events: list[dict] = []

                    def append(self, event: dict) -> None:
                        if self.fail:
                            raise RuntimeError("Checkpoint ledger unavailable")
                        self.events.append(event)

                    def fetch_all(self) -> list[dict]:
                        return list(self.events)

                    def exists(self) -> bool:
                        return len(self.events) > 0

                fsink = _FlakySink()
                eng2 = HalfLifeEngine(sdir2, key_provider=k1, checkpoint_sink=fsink, strict_checkpoints=True)
                ids2 = [eng2.create_record(f"x{i}", f"v-{i}".encode(), actor="ops")["record_id"] for i in range(3)]

                # 2a. Database write failure via PRAGMA query_only = ON
                eng2.conn.execute("PRAGMA query_only = ON;")
                with self.assertRaises(sqlite3.OperationalError):
                    eng2.rotate_kek(new_key_provider=k2, actor="secops")
                eng2.conn.execute("PRAGMA query_only = OFF;")
                for idx, rid in enumerate(ids2):
                    self.assertEqual(eng2.read_record(rid, actor="ops"), f"v-{idx}".encode())

                # 2b. Concurrent duplicate rotation requests (v1 -> v2 using k2)
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    f1 = pool.submit(eng2.rotate_kek, k2, "thread-1")
                    f2 = pool.submit(eng2.rotate_kek, k2, "thread-2")
                    r_a, r_b = f1.result(), f2.result()
                self.assertTrue(r_a.get("already_at_target") or r_b.get("already_at_target"))
                self.assertEqual(max(r_a["max_kek_version"], r_b["max_kek_version"]), 2)

                # 2c. Audit-ledger failure during KEK_ROTATED must fail rotation & recover idempotently
                fsink.fail = True
                with self.assertRaises(RuntimeError):
                    eng2.rotate_kek(new_key_provider=k3, actor="secops")
                row_f = eng2.conn.execute(
                    "SELECT status, target_version FROM kek_rotations ORDER BY started_at DESC LIMIT 1"
                ).fetchone()
                self.assertEqual(row_f, ("FAILED", 3))

                # 2d. Corrupt/inconsistent state row (wrong rotated_records=0) heals on resume once sink is up
                eng2.conn.execute("UPDATE kek_rotations SET status = 'IN_PROGRESS', rotated_records = 0 WHERE target_version = 3")
                eng2.conn.commit()
                fsink.fail = False
                res_k3 = eng2.rotate_kek(new_key_provider=k3, actor="secops", resume=True)
                self.assertTrue(res_k3["resumed"])
                self.assertEqual(res_k3["total_rotated_in_cycle"], 3)
                final_state = eng2.conn.execute(
                    "SELECT status, rotated_records FROM kek_rotations WHERE target_version = 3"
                ).fetchone()
                self.assertEqual(final_state, ("COMPLETED", 3))
                for idx, rid in enumerate(ids2):
                    self.assertEqual(eng2.read_record(rid, actor="auditor"), f"v-{idx}".encode())
                self.assertTrue(eng2.audit.verify_chain()["valid"])
                eng2.close()
            finally:
                if prev_audit_env is None:
                    os.environ.pop("SENTINELCORE_AUDIT_KEY", None)
                else:
                    os.environ["SENTINELCORE_AUDIT_KEY"] = prev_audit_env

    def test_production_mode_key_custody_wal_erasure_and_corrupted_restore(self) -> None:
        from encryption.kms import start_reference_kms_server
        from core.tls_transport import generate_ephemeral_loopback_cert

        env_keys = (
            "VAULT_ADDR",
            "VAULT_TOKEN",
            "VAULT_CACERT",
            "SENTINELCORE_VAULT_ADDR",
            "SENTINELCORE_VAULT_TOKEN",
            "SENTINELCORE_KMS_URL",
            "SENTINELCORE_KMS_TOKEN",
            "SENTINELCORE_KMS_CA",
            "SENTINELCORE_MASTER_KEY",
            "SENTINELCORE_KEY_PATH",
            "SENTINELCORE_AUDIT_KEY",
        )
        saved_env = {k: os.environ.pop(k, None) for k in env_keys}
        kms_srv = None
        try:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                cp = root / "prod_cp.jsonl"
                # 1) Production mode forbids local master key, co-located .master.key, and co-located checkpoints
                with self.assertRaises(PermissionError):
                    HalfLifeEngine(root / "bad_local", master_key=generate_key(), checkpoint_path=cp, production_mode=True)
                with self.assertRaises(PermissionError):
                    HalfLifeEngine(root / "bad_fallback", checkpoint_path=cp, production_mode=True)

                # 2) Valid external HTTPS KMS + independent checkpoint satisfies production_mode=True with _kek=b""
                cert_dir = root / "certs"
                cert_dir.mkdir()
                cert_path, key_path = generate_ephemeral_loopback_cert(cert_dir, prefix="kms")
                kms_srv, _, _ = start_reference_kms_server(
                    "prod-kms-tok",
                    tls_cert=cert_path,
                    tls_key=key_path,
                )
                os.environ["SENTINELCORE_KMS_URL"] = f"https://127.0.0.1:{kms_srv.server_address[1]}"
                os.environ["SENTINELCORE_KMS_TOKEN"] = "prod-kms-tok"
                os.environ["SENTINELCORE_KMS_CA"] = str(cert_path)
                os.environ["SENTINELCORE_AUDIT_KEY"] = generate_key().hex()

                eng = HalfLifeEngine(root / "prod_ok", checkpoint_path=cp, production_mode=True)
                status = eng.key_management_status()
                self.assertTrue(status["production_mode"])
                self.assertFalse(status["kek_resident_in_process"])
                self.assertEqual(eng._kek, b"")

                rec = eng.create_record("secret", b"classified-blob", actor="svc")
                self.assertEqual(eng.read_record(rec["record_id"], actor="svc"), b"classified-blob")

                # Audit integrity: detect altered, deleted, and conflicting duplicate checkpoint lines
                cp_orig = cp.read_text(encoding="utf-8")
                eng.conn.execute("UPDATE audit_events SET actor = 'spoofed' WHERE seq = 1")
                self.assertFalse(eng.audit.verify_chain()["valid"])
                eng.conn.execute("UPDATE audit_events SET actor = 'svc' WHERE seq = 1")
                self.assertTrue(eng.audit.verify_chain()["valid"])

                # Conflicting duplicate seq in checkpoint log rejected
                lines = [ln for ln in cp_orig.splitlines() if ln.strip()]
                dup = json.loads(lines[0])
                dup["entry_hash"] = "f" * 64
                cp.write_text("\n".join(lines + [json.dumps(dup)]) + "\n", encoding="utf-8")
                self.assertFalse(eng.audit.verify_chain()["valid"])
                cp.write_text(cp_orig, encoding="utf-8")
                self.assertTrue(eng.audit.verify_chain()["valid"])

                # Cryptographic erasure invalidates live DB + WAL even if ciphertext remains
                ver = eng.destroy_record_key(rec["record_id"], reason="gdpr_erasure", actor="svc")
                self.assertTrue(ver["verified"])
                with self.assertRaises(PermissionError):
                    eng.read_record(rec["record_id"], actor="svc")
                eng.close()

                # Truncated and malformed SQLite backup files are rejected cleanly
                from audit.remote_server import IdempotentCheckpointStore

                bad_trunc = root / "trunc.sqlite"
                bad_trunc.write_bytes(b"SQLite format 3\x00"[:10])
                with self.assertRaises(Exception):
                    IdempotentCheckpointStore.restore_from(
                        bad_trunc,
                        root / "restore_target.sqlite",
                        expected_sha256=sha256_hex(bad_trunc.read_bytes()),
                    )
                with self.assertRaises(ValueError):
                    IdempotentCheckpointStore.restore_from(
                        bad_trunc,
                        root / "restore_target2.sqlite",
                        expected_sha256="0" * 64,
                    )

                # Strict TLS cannot be bypassed via SENTINELCORE_ALLOW_INSECURE_HTTP=1 or CERT_NONE SSLContext
                import ssl
                from encryption.kms import HttpKmsKeyProvider, VaultTransitKeyProvider
                from audit.checkpoints import S3ObjectLockCheckpointSink

                prev_insecure = os.environ.get("SENTINELCORE_ALLOW_INSECURE_HTTP")
                prev_prod = os.environ.get("SENTINELCORE_PRODUCTION")
                os.environ["SENTINELCORE_ALLOW_INSECURE_HTTP"] = "1"
                try:
                    with self.assertRaises(ValueError):
                        HttpKmsKeyProvider("http://kms.internal.example:8200", "tok", require_tls=True)
                    with self.assertRaises(ValueError):
                        VaultTransitKeyProvider("http://vault.internal.example:8200", "tok", require_tls=True)
                    with self.assertRaises(ValueError):
                        S3ObjectLockCheckpointSink("http://s3.internal.example:9000", "b", "ak", "sk", require_tls=True)
                    os.environ["SENTINELCORE_PRODUCTION"] = "1"
                    with self.assertRaises(ValueError):
                        HttpKmsKeyProvider("http://127.0.0.1:8200", "tok", require_tls=False)
                finally:
                    if prev_insecure is None:
                        os.environ.pop("SENTINELCORE_ALLOW_INSECURE_HTTP", None)
                    else:
                        os.environ["SENTINELCORE_ALLOW_INSECURE_HTTP"] = prev_insecure
                    if prev_prod is None:
                        os.environ.pop("SENTINELCORE_PRODUCTION", None)
                    else:
                        os.environ["SENTINELCORE_PRODUCTION"] = prev_prod

                bad_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                bad_ctx.check_hostname = False
                bad_ctx.verify_mode = ssl.CERT_NONE
                with self.assertRaises(ValueError):
                    VaultTransitKeyProvider("https://127.0.0.1:8200", "tok", ssl_context=bad_ctx)
        finally:
            if kms_srv is not None:
                kms_srv.shutdown()
                kms_srv.server_close()
            for k, v in saved_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


if __name__ == "__main__":
    unittest.main(verbosity=2)
