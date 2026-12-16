"""Backend API security, RBAC, org-isolation, CORS, and lifecycle tests."""

import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TMP_DATA = tempfile.TemporaryDirectory()
TMP_CP = tempfile.TemporaryDirectory()
os.environ["SENTINELCORE_DATA_DIR"] = TMP_DATA.name
os.environ["SENTINELCORE_CHECKPOINT_PATH"] = str(Path(TMP_CP.name) / "audit_checkpoints.jsonl")
os.environ["SENTINELCORE_QUIET"] = "1"
os.environ["SENTINELCORE_ADMIN_TOKEN"] = "test-admin-token-v02"
os.environ["SENTINELCORE_CORS_ORIGINS"] = "http://127.0.0.1:8080"
os.environ["SENTINELCORE_MAX_BODY_BYTES"] = "4096"

if str(ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(ROOT / "backend"))

from http.server import ThreadingHTTPServer
from server import ENGINE, SentinelHandler


class TestControlCenterAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), SentinelHandler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        ENGINE.close()
        TMP_DATA.cleanup()
        TMP_CP.cleanup()

    def _req(
        self,
        path: str,
        method: str = "GET",
        body: dict | None = None,
        token: str | None = None,
        origin: str | None = None,
        parse_json: bool = True,
    ) -> tuple[int, dict | str, dict]:
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers: dict[str, str] = {}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if origin:
            headers["Origin"] = origin
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, (json.loads(raw) if parse_json else raw), dict(resp.headers)
        except urllib.error.HTTPError as err:
            with err:
                raw = err.read().decode("utf-8")
                return err.code, (json.loads(raw) if parse_json else raw), dict(err.headers)

    def test_auth_rbac_cors_and_lifecycle(self) -> None:
        # 1. Health is public; protected endpoints require token
        code, health, _ = self._req("/api/health")
        self.assertEqual(code, 200)
        self.assertTrue(health["auth_required"])

        code, _, _ = self._req("/api/records")
        self.assertEqual(code, 401)

        # 2. Strict CORS blocks untrusted Origin and allows allowlisted Origin
        _, _, bad_hdrs = self._req("/api/health", origin="https://evil.example.com")
        self.assertNotIn("Access-Control-Allow-Origin", bad_hdrs)
        _, _, good_hdrs = self._req("/api/health", origin="http://127.0.0.1:8080")
        self.assertEqual(good_hdrs.get("Access-Control-Allow-Origin"), "http://127.0.0.1:8080")

        admin_tok = "test-admin-token-v02"

        # 3. Provision reader and operator in separate orgs
        code, op_res, _ = self._req(
            "/api/users",
            method="POST",
            token=admin_tok,
            body={"username": "alice", "org_id": "acme", "role": "operator"},
        )
        self.assertEqual(code, 201)
        alice_tok = op_res["user"]["token"]

        code, rdr_res, _ = self._req(
            "/api/users",
            method="POST",
            token=admin_tok,
            body={"username": "bob", "org_id": "globex", "role": "reader"},
        )
        self.assertEqual(code, 201)
        bob_tok = rdr_res["user"]["token"]

        # 4. Alice creates record; client-supplied "actor" spoofing must be ignored
        code, created, _ = self._req(
            "/api/records",
            method="POST",
            token=alice_tok,
            body={
                "label": "api-test",
                "content": "DPDP protected payload",
                "policy_id": "ephemeral-10s",
                "actor": "spoofed_admin",
            },
        )
        self.assertEqual(code, 201)
        rid = created["record"]["record_id"]
        self.assertEqual(created["record"]["org_id"], "acme")

        # 5. Bob (different org) cannot read Alice's record (403)
        code, _, _ = self._req(f"/api/records/{rid}/read", method="POST", token=bob_tok, body={})
        self.assertEqual(code, 403)

        # 6. Operator Alice cannot destroy key (admin-only, 403)
        code, _, _ = self._req(f"/api/records/{rid}/destroy", method="POST", token=alice_tok, body={})
        self.assertEqual(code, 403)

        # 7. Admin destroys key, verifies 410 on read, verifies audit actor == alice@acme (not spoofed)
        code, destroy_res, _ = self._req(f"/api/records/{rid}/destroy", method="POST", token=admin_tok, body={})
        self.assertEqual(code, 200)
        self.assertTrue(destroy_res["verification"]["verified"])

        code, expired_res, _ = self._req(f"/api/records/{rid}/read", method="POST", token=alice_tok, body={})
        self.assertEqual(code, 410)
        self.assertEqual(expired_res["code"], "RECORD_EXPIRED")

        code, audit, _ = self._req("/api/audit", token=admin_tok)
        self.assertEqual(code, 200)
        self.assertTrue(audit["chain"]["valid"])
        actors = {e["actor"] for e in audit["events"]}
        self.assertIn("alice@acme", actors)
        self.assertNotIn("spoofed_admin", actors)

        # 8. Export report in CSV & Markdown
        code, csv_body, _ = self._req("/api/report?format=csv", token=admin_tok, parse_json=False)
        self.assertEqual(code, 200)
        self.assertIn(rid, csv_body)

        # 9. Cross-organization audit & expiry isolation (P0 regression tests)
        code, g_aud_res, _ = self._req(
            "/api/users",
            method="POST",
            token=admin_tok,
            body={"username": "globex_aud", "org_id": "globex", "role": "auditor"},
        )
        self.assertEqual(code, 201)
        globex_aud_tok = g_aud_res["user"]["token"]

        code, g_op_res, _ = self._req(
            "/api/users",
            method="POST",
            token=admin_tok,
            body={"username": "globex_op", "org_id": "globex", "role": "operator"},
        )
        self.assertEqual(code, 201)
        globex_op_tok = g_op_res["user"]["token"]

        # Create an immediately-expired record in acme
        code, acme_exp, _ = self._req(
            "/api/records",
            method="POST",
            token=alice_tok,
            body={"label": "acme-due", "content": "secret", "policy_id": "ephemeral-10s", "ttl_override": 0},
        )
        self.assertEqual(code, 201)
        acme_due_id = acme_exp["record"]["record_id"]

        # globex auditor calling /api/audit must NOT see acme events or global chain totals
        code, g_audit, _ = self._req("/api/audit", token=globex_aud_tok)
        self.assertEqual(code, 200)
        self.assertEqual(g_audit["org_id"], "globex")
        self.assertFalse(any(e["org_id"] == "acme" for e in g_audit["events"]))
        self.assertEqual(g_audit["chain"]["scope"], "globex")
        self.assertNotIn("checked_events", g_audit["chain"])
        self.assertNotIn("head_hash", g_audit["chain"])
        self.assertNotIn("external_checkpoint_count", g_audit["chain"])

        # globex auditor calling /api/report in json/csv/md must NOT contain acme data
        for fmt in ("json", "csv", "markdown"):
            code, rep_body, _ = self._req(f"/api/report?format={fmt}", token=globex_aud_tok, parse_json=False)
            self.assertEqual(code, 200)
            self.assertNotIn(rid, rep_body)
            self.assertNotIn(acme_due_id, rep_body)

        # globex operator/auditor cannot create in acme, hold, verify, destroy, or list acme records
        code, _, _ = self._req(
            "/api/records",
            method="POST",
            token=globex_op_tok,
            body={"label": "cross-org-write", "org_id": "acme", "content": "nope"},
        )
        self.assertEqual(code, 403)
        code, _, _ = self._req(f"/api/records/{acme_due_id}/read", method="POST", token=globex_op_tok, body={})
        self.assertEqual(code, 403)
        code, _, _ = self._req(f"/api/records/{acme_due_id}/hold", method="POST", token=globex_op_tok, body={"hold": True})
        self.assertEqual(code, 403)
        code, _, _ = self._req(f"/api/records/{acme_due_id}/verify", method="POST", token=globex_aud_tok, body={})
        self.assertEqual(code, 403)
        code, _, _ = self._req(f"/api/records/{acme_due_id}/destroy", method="POST", token=globex_op_tok, body={})
        self.assertEqual(code, 403)
        code, g_list, _ = self._req("/api/records", token=globex_op_tok)
        self.assertEqual(code, 200)
        self.assertFalse(any(r["record_id"] == acme_due_id for r in g_list["records"]))

        # Non-admin endpoints blocked for operator/auditor/reader
        for tok in (alice_tok, globex_aud_tok, bob_tok):
            for admin_ep, m in (("/api/users", "GET"), ("/api/recovery", "POST"), ("/api/benchmarks/run", "POST")):
                c, _, _ = self._req(admin_ep, method=m, token=tok, body={} if m == "POST" else None)
                self.assertEqual(c, 403, msg=f"Expected 403 for {admin_ep}")
        code, who_g, _ = self._req("/api/whoami", token=globex_aud_tok)
        self.assertEqual(code, 200)
        self.assertEqual(who_g["org_id"], "globex")
        code, pols, _ = self._req("/api/policies", token=bob_tok)
        self.assertEqual(code, 200)
        self.assertGreaterEqual(len(pols["policies"]), 4)

        # globex operator calling /api/expire must NOT expire acme's due record
        code, g_expire, _ = self._req("/api/expire", method="POST", token=globex_op_tok, body={})
        self.assertEqual(code, 200)
        self.assertEqual(g_expire["count"], 0)
        code, still_active, _ = self._req("/api/records", token=alice_tok)
        acme_map = {r["record_id"]: r for r in still_active["records"]}
        self.assertEqual(acme_map[acme_due_id]["status"], "ACTIVE")

        # 10. Request body size limit (P2)
        code, large_err, _ = self._req(
            "/api/records",
            method="POST",
            token=alice_tok,
            body={"label": "too-big", "content": "A" * 5000},
        )
        self.assertEqual(code, 413)
        self.assertEqual(large_err["code"], "PAYLOAD_TOO_LARGE")

    def test_concurrent_http_api_requests(self) -> None:
        import concurrent.futures

        admin_tok = "test-admin-token-v02"
        errors: list[str] = []

        def api_worker(idx: int) -> None:
            code, res, _ = self._req(
                "/api/records",
                method="POST",
                token=admin_tok,
                body={"label": f"http-conc-{idx}", "content": f"data-{idx}", "policy_id": "ephemeral-10s"},
            )
            if code != 201:
                errors.append(f"create failed: {code} {res}")
                return
            rid = res["record"]["record_id"]
            c2, r2, _ = self._req(f"/api/records/{rid}/read", method="POST", token=admin_tok, body={})
            if c2 != 200 or r2.get("content") != f"data-{idx}":
                errors.append(f"read mismatch: {c2} {r2}")
            c3, _, _ = self._req("/api/audit", token=admin_tok)
            if c3 != 200:
                errors.append(f"audit failed: {c3}")

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(api_worker, range(12)))

        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
