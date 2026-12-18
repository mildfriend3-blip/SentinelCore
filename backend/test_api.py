"""Backend API security, RBAC, org-isolation, CORS, and lifecycle tests."""

import base64
import hashlib
import hmac
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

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
from auth import OidcJwtVerifier
from server import AUTH, ENGINE, SentinelHandler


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
        self.assertEqual(health["version"], "2.0.0-rc.1")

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

    def test_short_lived_tokens_revocation_and_oidc_jwt(self) -> None:
        admin_tok = "test-admin-token-v02"

        # 1. Short-lived Bearer token expires automatically after ttl_seconds
        c1, r1, _ = self._req(
            "/api/users",
            method="POST",
            token=admin_tok,
            body={"username": "temp_user", "org_id": "tenant-a", "role": "reader", "ttl_seconds": 1},
        )
        self.assertEqual(c1, 201)
        temp_tok = r1["user"]["token"]
        self.assertIsNotNone(r1["user"]["expires_at"])
        c_ok, _, _ = self._req("/api/whoami", token=temp_tok)
        self.assertEqual(c_ok, 200)
        time.sleep(1.15)
        c_exp, _, _ = self._req("/api/whoami", token=temp_tok)
        self.assertEqual(c_exp, 401)

        # 2. Explicit user token revocation blocks further API calls immediately
        c2, r2, _ = self._req(
            "/api/users",
            method="POST",
            token=admin_tok,
            body={"username": "rev_user", "org_id": "tenant-a", "role": "operator"},
        )
        self.assertEqual(c2, 201)
        rev_tok = r2["user"]["token"]
        self.assertEqual(self._req("/api/whoami", token=rev_tok)[0], 200)
        c_rev, _, _ = self._req(
            "/api/users/revoke", method="POST", token=admin_tok, body={"username": "rev_user"}
        )
        self.assertEqual(c_rev, 200)
        self.assertEqual(self._req("/api/whoami", token=rev_tok)[0], 401)

        # 3. RS256 OIDC JWT authentication, claim checks, and jti revocation
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub_nums = priv.public_key().public_numbers()

        def _b64u(raw: bytes) -> str:
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

        def _int_b64u(v: int) -> str:
            length = max(1, (v.bit_length() + 7) // 8)
            return _b64u(v.to_bytes(length, "big"))

        jwks = {
            "keys": [
                {
                    "kty": "RSA",
                    "kid": "oidc-k1",
                    "alg": "RS256",
                    "n": _int_b64u(pub_nums.n),
                    "e": _int_b64u(pub_nums.e),
                }
            ]
        }

        def _mint_rs256(claims: dict) -> str:
            hdr = _b64u(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "oidc-k1"}).encode("utf-8"))
            pl = _b64u(json.dumps(claims).encode("utf-8"))
            sig = priv.sign(f"{hdr}.{pl}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
            return f"{hdr}.{pl}.{_b64u(sig)}"

        prev_verifier = AUTH.oidc_verifier
        AUTH.oidc_verifier = OidcJwtVerifier(
            jwks_json=json.dumps(jwks),
            issuer="https://idp.sentinelcore.test",
            audience="sentinelcore-api",
        )
        try:
            now = time.time()
            valid_jwt = _mint_rs256(
                {
                    "sub": "oidc-ops",
                    "org_id": "tenant-oidc",
                    "role": "operator",
                    "iss": "https://idp.sentinelcore.test",
                    "aud": "sentinelcore-api",
                    "jti": "jwt-id-001",
                    "exp": now + 60,
                }
            )
            cw, who, _ = self._req("/api/whoami", token=valid_jwt)
            self.assertEqual(cw, 200)
            self.assertEqual(who["auth_mode"], "oidc-jwt")
            self.assertEqual(who["org_id"], "tenant-oidc")

            # Reject bad issuer, bad audience, expired exp, unknown role, and tampered sig
            bad_tokens = [
                _mint_rs256({"sub": "u", "org_id": "tenant-oidc", "role": "operator", "iss": "https://evil", "aud": "sentinelcore-api", "exp": now + 60}),
                _mint_rs256({"sub": "u", "org_id": "tenant-oidc", "role": "operator", "iss": "https://idp.sentinelcore.test", "aud": "other-api", "exp": now + 60}),
                _mint_rs256({"sub": "u", "org_id": "tenant-oidc", "role": "operator", "iss": "https://idp.sentinelcore.test", "aud": "sentinelcore-api", "exp": now - 10}),
                _mint_rs256({"sub": "u", "org_id": "tenant-oidc", "role": "superadmin", "iss": "https://idp.sentinelcore.test", "aud": "sentinelcore-api", "exp": now + 60}),
                valid_jwt[:-4] + "AAAA",
            ]
            for bt in bad_tokens:
                self.assertEqual(self._req("/api/whoami", token=bt)[0], 401)

            # Reject non-finite or unrepresentably large JWT NumericDate values.
            # Python's json module accepts NaN/Infinity by default, so these must be
            # explicitly rejected rather than treated as valid far-future timestamps.
            invalid_numeric_date_claims = [
                {"exp": float("inf")},
                {"exp": float("nan")},
                {"exp": -float("inf")},
                {"exp": 10**1000},
                {"exp": now + 60, "nbf": float("inf")},
                {"exp": now + 60, "nbf": float("nan")},
                {"exp": now + 60, "nbf": -float("inf")},
                {"exp": now + 60, "nbf": 10**1000},
            ]
            for date_claims in invalid_numeric_date_claims:
                claims = {
                    "sub": "u",
                    "org_id": "tenant-oidc",
                    "role": "operator",
                    "iss": "https://idp.sentinelcore.test",
                    "aud": "sentinelcore-api",
                    **date_claims,
                }
                self.assertEqual(
                    self._req("/api/whoami", token=_mint_rs256(claims))[0],
                    401,
                    msg=f"Accepted invalid JWT NumericDate claims: {date_claims}",
                )

            # Revoke jti -> immediate 401
            self.assertEqual(
                self._req("/api/users/revoke", method="POST", token=admin_tok, body={"jti": "jwt-id-001"})[0],
                200,
            )
            self.assertEqual(self._req("/api/whoami", token=valid_jwt)[0], 401)

            # 4. Standards-compliant ES256 (64-byte raw R || S) verification, key/alg confusion, & claim mapping
            ec_priv = ec.generate_private_key(ec.SECP256R1())
            ec_wrong_priv = ec.generate_private_key(ec.SECP256R1())
            ec_pub = ec_priv.public_key().public_numbers()

            def _ec_coord_b64u(v: int) -> str:
                return _b64u(v.to_bytes(32, "big"))

            ec_jwks = {
                "keys": [
                    {
                        "kty": "EC",
                        "crv": "P-256",
                        "kid": "es256-k1",
                        "alg": "ES256",
                        "use": "sig",
                        "x": _ec_coord_b64u(ec_pub.x),
                        "y": _ec_coord_b64u(ec_pub.y),
                    }
                ]
            }

            def _mint_es256(
                claims: dict,
                signing_key: ec.EllipticCurvePrivateKey = ec_priv,
                *,
                alg: str = "ES256",
                kid: str | None = "es256-k1",
                raw_r_s: bool = True,
            ) -> str:
                hdr_obj: dict[str, str] = {"alg": alg, "typ": "JWT"}
                if kid is not None:
                    hdr_obj["kid"] = kid
                hdr = _b64u(json.dumps(hdr_obj).encode("utf-8"))
                pl = _b64u(json.dumps(claims).encode("utf-8"))
                der_sig = signing_key.sign(f"{hdr}.{pl}".encode("ascii"), ec.ECDSA(hashes.SHA256()))
                if raw_r_s:
                    r_int, s_int = decode_dss_signature(der_sig)
                    sig_bytes = r_int.to_bytes(32, "big") + s_int.to_bytes(32, "big")
                else:
                    sig_bytes = der_sig
                return f"{hdr}.{pl}.{_b64u(sig_bytes)}"

            AUTH.oidc_verifier = OidcJwtVerifier(
                jwks_json=json.dumps(ec_jwks),
                issuer="https://idp.es256.test",
                audience="sentinelcore-prod-api",
                role_claim="groups",
                org_claim="tenant",
                role_map={"sec-operators": "operator"},
                org_map={"ext-acme": "acme"},
            )

            valid_es256 = _mint_es256(
                {
                    "sub": "ec-ops-user",
                    "groups": ["sec-operators"],
                    "tenant": "ext-acme",
                    "iss": "https://idp.es256.test",
                    "aud": "sentinelcore-prod-api",
                    "jti": "es256-jti-1",
                    "exp": now + 120,
                }
            )
            c_es, who_es, _ = self._req("/api/whoami", token=valid_es256)
            self.assertEqual(c_es, 200)
            self.assertEqual(who_es["auth_mode"], "oidc-jwt")
            self.assertEqual(who_es["role"], "operator")
            self.assertEqual(who_es["org_id"], "acme")

            # Reject wrong signing key, DER instead of raw R||S, wrong alg, alg=none, wrong/missing kid, unmapped group/tenant, missing/bad iss/aud
            es256_rejects = [
                _mint_es256(
                    {"sub": "ec-ops", "groups": ["sec-operators"], "tenant": "ext-acme", "iss": "https://idp.es256.test", "aud": "sentinelcore-prod-api", "exp": now + 60},
                    signing_key=ec_wrong_priv,
                ),
                _mint_es256(
                    {"sub": "ec-ops", "groups": ["sec-operators"], "tenant": "ext-acme", "iss": "https://idp.es256.test", "aud": "sentinelcore-prod-api", "exp": now + 60},
                    raw_r_s=False,
                ),
                _mint_es256(
                    {"sub": "ec-ops", "groups": ["sec-operators"], "tenant": "ext-acme", "iss": "https://idp.es256.test", "aud": "sentinelcore-prod-api", "exp": now + 60},
                    alg="RS256",
                ),
                _mint_es256(
                    {"sub": "ec-ops", "groups": ["sec-operators"], "tenant": "ext-acme", "iss": "https://idp.es256.test", "aud": "sentinelcore-prod-api", "exp": now + 60},
                    alg="none",
                ),
                _mint_es256(
                    {"sub": "ec-ops", "groups": ["sec-operators"], "tenant": "ext-acme", "iss": "https://idp.es256.test", "aud": "sentinelcore-prod-api", "exp": now + 60},
                    kid="wrong-kid",
                ),
                _mint_es256(
                    {"sub": "ec-ops", "groups": ["sec-operators"], "tenant": "ext-acme", "iss": "https://idp.es256.test", "aud": "sentinelcore-prod-api", "exp": now + 60},
                    kid=None,
                ),
                _mint_es256(
                    {"sub": "ec-ops", "groups": ["unmapped-group"], "tenant": "ext-acme", "iss": "https://idp.es256.test", "aud": "sentinelcore-prod-api", "exp": now + 60},
                ),
                _mint_es256(
                    {"sub": "ec-ops", "groups": ["sec-operators"], "tenant": "unmapped-tenant", "iss": "https://idp.es256.test", "aud": "sentinelcore-prod-api", "exp": now + 60},
                ),
                _mint_es256(
                    {"sub": "ec-ops", "groups": ["sec-operators"], "tenant": "ext-acme", "aud": "sentinelcore-prod-api", "exp": now + 60},
                ),
                _mint_es256(
                    {"sub": "ec-ops", "groups": ["sec-operators"], "tenant": "ext-acme", "iss": "https://idp.es256.test", "exp": now + 60},
                ),
                valid_es256[:-4] + "ZZZZ",
            ]
            for bad_es in es256_rejects:
                self.assertEqual(self._req("/api/whoami", token=bad_es)[0], 401)

            # 5. Mandatory OIDC startup configuration validation
            with self.assertRaises(ValueError):
                OidcJwtVerifier(jwks_json=json.dumps(ec_jwks), issuer="", audience="aud")
            with self.assertRaises(ValueError):
                OidcJwtVerifier(jwks_json=json.dumps(ec_jwks), issuer="https://idp", audience="")
            saved_env = {k: os.environ.get(k) for k in ("SENTINELCORE_OIDC_JWKS_JSON", "SENTINELCORE_OIDC_ISSUER", "SENTINELCORE_OIDC_AUDIENCE")}
            try:
                os.environ["SENTINELCORE_OIDC_JWKS_JSON"] = json.dumps(ec_jwks)
                os.environ.pop("SENTINELCORE_OIDC_ISSUER", None)
                os.environ.pop("SENTINELCORE_OIDC_AUDIENCE", None)
                with self.assertRaises(ValueError):
                    OidcJwtVerifier.from_env()
            finally:
                for k, v in saved_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
        finally:
            AUTH.oidc_verifier = prev_verifier

    def test_adversarial_cross_tenant_isolation_boundaries(self) -> None:
        admin_tok = "test-admin-token-v02"
        tok_a = self._req(
            "/api/users", method="POST", token=admin_tok, body={"username": "ops_a", "org_id": "org-alpha", "role": "operator"}
        )[1]["user"]["token"]
        tok_b_op = self._req(
            "/api/users", method="POST", token=admin_tok, body={"username": "ops_b", "org_id": "org-beta", "role": "operator"}
        )[1]["user"]["token"]
        tok_b_aud = self._req(
            "/api/users", method="POST", token=admin_tok, body={"username": "aud_b", "org_id": "org-beta", "role": "auditor"}
        )[1]["user"]["token"]

        rec_a = self._req(
            "/api/records",
            method="POST",
            token=tok_a,
            body={"label": "alpha-classified", "content": "alpha-only-secret", "policy_id": "ephemeral-10s"},
        )[1]["record"]
        rid_a = rec_a["record_id"]

        # Tenant B cannot spoof org_id on create or read/hold/destroy/verify Tenant A's record
        self.assertEqual(
            self._req("/api/records", method="POST", token=tok_b_op, body={"label": "spoof", "content": "x", "org_id": "org-alpha"})[0],
            403,
        )
        for act in ("read", "hold", "verify"):
            c_cross, _, _ = self._req(f"/api/records/{rid_a}/{act}", method="POST", token=tok_b_aud if act == "verify" else tok_b_op, body={})
            self.assertEqual(c_cross, 403, msg=f"Cross-tenant action {act} must return 403")

        # Tenant B listings, audit logs, and report exports contain zero records/events from org-alpha
        recs_b = self._req("/api/records", token=tok_b_op)[1]["records"]
        self.assertTrue(all(r["org_id"] != "org-alpha" for r in recs_b))
        events_b = self._req("/api/audit", token=tok_b_aud)[1]["events"]
        self.assertTrue(all(ev.get("org_id") != "org-alpha" for ev in events_b))
        _, rep_raw, _ = self._req("/api/report?format=json", token=tok_b_aud, parse_json=False)
        self.assertNotIn(rid_a, rep_raw)

    def test_oidc_jwks_rollover_boundary_and_adversarial_claims(self) -> None:
        import concurrent.futures
        from http.server import BaseHTTPRequestHandler

        def _b64u(raw: bytes) -> str:
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

        k1 = ec.generate_private_key(ec.SECP256R1())
        k2 = ec.generate_private_key(ec.SECP256R1())
        rsa_k = rsa.generate_private_key(public_exponent=65537, key_size=2048)

        def _ec_jwk(priv_k: ec.EllipticCurvePrivateKey, kid: str, *, use: str = "sig", alg: str = "ES256") -> dict:
            pub = priv_k.public_key().public_numbers()
            return {
                "kty": "EC",
                "crv": "P-256",
                "kid": kid,
                "alg": alg,
                "use": use,
                "x": _b64u(pub.x.to_bytes(32, "big")),
                "y": _b64u(pub.y.to_bytes(32, "big")),
            }

        def _rsa_jwk(priv_k: rsa.RSAPrivateKey, kid: str) -> dict:
            pn = priv_k.public_key().public_numbers()
            return {
                "kty": "RSA",
                "kid": kid,
                "alg": "RS256",
                "use": "sig",
                "n": _b64u(pn.n.to_bytes((pn.n.bit_length() + 7) // 8, "big")),
                "e": _b64u(pn.e.to_bytes((pn.e.bit_length() + 7) // 8, "big")),
            }

        jwks_state = {"doc": {"keys": [_ec_jwk(k1, "ec-k1")]}}

        class _JwksHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002,ANN001
                return

            def do_GET(self):  # noqa: N802
                raw = json.dumps(jwks_state["doc"]).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        jwks_srv = ThreadingHTTPServer(("127.0.0.1", 0), _JwksHandler)
        jwks_thread = threading.Thread(target=jwks_srv.serve_forever, daemon=True)
        jwks_thread.start()

        def _mint_es(priv_k: ec.EllipticCurvePrivateKey, kid: str, claims: dict, *, alg: str = "ES256") -> str:
            hdr = _b64u(json.dumps({"alg": alg, "typ": "JWT", "kid": kid}).encode("utf-8"))
            pl = _b64u(json.dumps(claims).encode("utf-8"))
            der = priv_k.sign(f"{hdr}.{pl}".encode("ascii"), ec.ECDSA(hashes.SHA256()))
            r_i, s_i = decode_dss_signature(der)
            return f"{hdr}.{pl}.{_b64u(r_i.to_bytes(32, 'big') + s_i.to_bytes(32, 'big'))}"

        def _mint_rsa(priv_k: rsa.RSAPrivateKey, kid: str, claims: dict) -> str:
            hdr = _b64u(json.dumps({"alg": "RS256", "typ": "JWT", "kid": kid}).encode("utf-8"))
            pl = _b64u(json.dumps(claims).encode("utf-8"))
            sig = priv_k.sign(f"{hdr}.{pl}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
            return f"{hdr}.{pl}.{_b64u(sig)}"

        prev_verifier = AUTH.oidc_verifier
        try:
            jwks_url = f"http://127.0.0.1:{jwks_srv.server_address[1]}/jwks.json"
            # 1. Duplicate kid in JWKS must be rejected
            with self.assertRaises(ValueError):
                OidcJwtVerifier(
                    jwks_json=json.dumps({"keys": [_ec_jwk(k1, "dup-kid"), _ec_jwk(k2, "dup-kid")]}),
                    issuer="https://idp.rollover.test",
                    audience="sc-api",
                )

            # 2. Live JWKS key rotation + concurrent request rollover
            AUTH.oidc_verifier = OidcJwtVerifier(
                jwks_url=jwks_url,
                issuer="https://idp.rollover.test",
                audience="sc-api",
                role_claim="idp_roles",
                org_claim="idp_org",
                role_map={"corp-ops": "operator", "corp-read": "reader"},
                org_map={"tenant-one": "org-1", "tenant-two": "org-2"},
                accepted_algs=("ES256",),
            )
            now = time.time()
            tok_k1 = _mint_es(
                k1,
                "ec-k1",
                {
                    "sub": "user-1",
                    "idp_roles": ["corp-ops"],
                    "idp_org": "tenant-one",
                    "iss": "https://idp.rollover.test",
                    "aud": "sc-api",
                    "exp": now + 120,
                },
            )
            self.assertEqual(self._req("/api/whoami", token=tok_k1)[0], 200)

            # Rotate JWKS cleanly to include ec-k2 (with ec-k1 still temporarily valid for overlap window)
            jwks_state["doc"] = {"keys": [_ec_jwk(k1, "ec-k1"), _ec_jwk(k2, "ec-k2")]}
            tok_k2_org2 = _mint_es(
                k2,
                "ec-k2",
                {
                    "sub": "user-2",
                    "idp_roles": ["corp-read"],
                    "idp_org": "tenant-two",
                    "iss": "https://idp.rollover.test",
                    "aud": "sc-api",
                    "exp": now + 120,
                },
            )

            def _roll_worker(use_new: bool) -> int:
                code, info, _ = self._req("/api/whoami", token=tok_k2_org2 if use_new else tok_k1)
                if code != 200:
                    return code
                expected_org = "org-2" if use_new else "org-1"
                return 200 if info.get("org_id") == expected_org else 500

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                codes = list(pool.map(_roll_worker, [i % 2 == 0 for i in range(12)]))
            self.assertEqual(codes, [200] * 12)

            # Retire old ec-k1 from JWKS & verify old k1 JWT is rejected while k2 works
            jwks_state["doc"] = {"keys": [_ec_jwk(k2, "ec-k2")]}
            # Force fresh verifier pointing to updated JWKS (cache only stores keys already fetched)
            AUTH.oidc_verifier._keys.clear()
            self.assertEqual(self._req("/api/whoami", token=tok_k1)[0], 401)
            self.assertEqual(self._req("/api/whoami", token=tok_k2_org2)[0], 200)

            # 3. Untrusted headers cannot override verified role/org claims
            hdr_req = urllib.request.Request(
                f"http://127.0.0.1:{self.port}/api/whoami",
                headers={
                    "Authorization": f"Bearer {tok_k2_org2}",
                    "X-Role": "admin",
                    "X-Org-Id": "org-1",
                    "X-Forwarded-User": "admin",
                },
                method="GET",
            )
            with urllib.request.urlopen(hdr_req) as resp:
                who_hdr = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(who_hdr["role"], "reader")
            self.assertEqual(who_hdr["org_id"], "org-2")
            admin_spoof = urllib.request.Request(
                f"http://127.0.0.1:{self.port}/api/users",
                headers={"Authorization": f"Bearer {tok_k2_org2}", "X-Role": "admin"},
                method="GET",
            )
            with self.assertRaises(urllib.error.HTTPError) as admin_err:
                urllib.request.urlopen(admin_spoof)
            self.assertEqual(admin_err.exception.code, 403)

            # 4. Malformed, oversized (>16KB), future-nbf, missing-exp, and disallowed-alg policy tests
            future_nbf = _mint_es(
                k2,
                "ec-k2",
                {"sub": "u", "idp_roles": ["corp-read"], "idp_org": "tenant-two", "iss": "https://idp.rollover.test", "aud": "sc-api", "nbf": now + 300, "exp": now + 600},
            )
            missing_exp = _mint_es(
                k2,
                "ec-k2",
                {"sub": "u", "idp_roles": ["corp-read"], "idp_org": "tenant-two", "iss": "https://idp.rollover.test", "aud": "sc-api"},
            )
            oversized = _mint_es(
                k2,
                "ec-k2",
                {"sub": "u", "idp_roles": ["corp-read"], "idp_org": "tenant-two", "iss": "https://idp.rollover.test", "aud": "sc-api", "exp": now + 120, "pad": "A" * 17000},
            )
            malformed = [
                future_nbf,
                missing_exp,
                oversized,
                "not!base64.not!base64.sig",
                _b64u(b'{"alg":"ES256"}') + "." + _b64u(b'["list-not-dict"]') + "." + _b64u(b"0" * 64),
            ]
            for bt in malformed:
                self.assertEqual(self._req("/api/whoami", token=bt)[0], 401)

            # Explicit accepted_algs=("ES256",) rejects validly signed RS256 token even when RSA JWK exists in JWKS
            AUTH.oidc_verifier = OidcJwtVerifier(
                jwks_json=json.dumps({"keys": [_ec_jwk(k2, "ec-k2"), _rsa_jwk(rsa_k, "rsa-k1")]}),
                issuer="https://idp.rollover.test",
                audience="sc-api",
                accepted_algs=("ES256",),
            )
            valid_but_disallowed_rs256 = _mint_rsa(
                rsa_k,
                "rsa-k1",
                {"sub": "u", "org_id": "org-1", "role": "operator", "iss": "https://idp.rollover.test", "aud": "sc-api", "exp": now + 60},
            )
            self.assertEqual(self._req("/api/whoami", token=valid_but_disallowed_rs256)[0], 401)
            # Also reject non-"sig" JWK usage (e.g., use="enc")
            AUTH.oidc_verifier = OidcJwtVerifier(
                jwks_json=json.dumps({"keys": [_ec_jwk(k2, "ec-enc", use="enc")]}),
                issuer="https://idp.rollover.test",
                audience="sc-api",
            )
            tok_enc_jwk = _mint_es(
                k2,
                "ec-enc",
                {"sub": "u", "org_id": "org-1", "role": "operator", "iss": "https://idp.rollover.test", "aud": "sc-api", "exp": now + 60},
            )
            self.assertEqual(self._req("/api/whoami", token=tok_enc_jwk)[0], 401)
        finally:
            AUTH.oidc_verifier = prev_verifier
            jwks_srv.shutdown()
            jwks_srv.server_close()

    def test_production_mode_rate_limit_ssrf_sqli_traversal_redaction_and_deps(self) -> None:
        from auth import AuthStore, SSRFBlockedError, validate_jwks_url
        from server import OPS_TRACKER, RATE_LIMITER, redact_sensitive_text, validate_startup_security_config

        # 1) Server-derived actor cannot be spoofed via request body
        admin_tok = "test-admin-token-v02"
        code, rec_res, _ = self._req(
            "/api/records",
            method="POST",
            token=admin_tok,
            body={"label": "actor-check", "policy_id": "ephemeral-10s", "content": "hi", "actor": "forged-superadmin"},
        )
        self.assertEqual(code, 201)
        rid = rec_res["record"]["record_id"]
        _, audit_res, _ = self._req("/api/audit", token=admin_tok)
        rec_ev = next(e for e in audit_res["events"] if e.get("record_id") == rid)
        self.assertEqual(rec_ev["actor"], "admin@default")

        # 2) Path traversal & SQLi/malformed identifier blocking
        for bad_static in ("/%2e%2e/backend/server.py", "/../../etc/passwd", "/..%5cserver.py"):
            self.assertEqual(self._req(bad_static)[0], 404, msg=f"Traversal not blocked for {bad_static}")
        for bad_id in ("'; DROP TABLE records;--", "../escape", "bad id with spaces"):
            st_bad, _, _ = self._req(
                "/api/records",
                method="POST",
                token=admin_tok,
                body={"label": bad_id, "content": "x"},
            )
            self.assertEqual(st_bad, 400)

        # 3) SSRF validation blocks metadata IPs, private CIDRs, non-HTTP(S) schemes, and loopback when disabled
        for ssrf_url in (
            "file:///etc/passwd",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/jwks.json",
            "https://192.168.1.50/jwks.json",
            "http://example.com/jwks.json",
        ):
            with self.assertRaises(SSRFBlockedError, msg=f"SSRF not blocked for {ssrf_url}"):
                validate_jwks_url(ssrf_url, allow_loopback_http=True)
        with self.assertRaises(SSRFBlockedError):
            validate_jwks_url("http://127.0.0.1:9000/jwks.json", allow_loopback_http=False)

        # 4) Secret redaction scrubs bearer tokens, JWTs, Vault tokens, and JSON secret fields
        sample_log = 'Header Authorization: Bearer abc.def.123 jwt=eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1In0.sig vault=hvs.CAESIQ999 {"token":"mysecret","wrapped_dek":"abcd"}'
        red = redact_sensitive_text(sample_log)
        for leak in ("abc.def.123", "eyJhbGciOiJSUzI1NiJ9", "hvs.CAESIQ999", "mysecret", "abcd"):
            self.assertNotIn(leak, red)

        # 5) Production mode rejects static bearer tokens and insecure startup defaults
        prev_prod = AUTH.production_mode
        try:
            prod_auth = AuthStore(ENGINE.conn, lock=ENGINE._lock, production_mode=True)
            self.assertIsNone(prod_auth.bootstrap_admin_token)
            self.assertIsNone(prod_auth.authenticate(admin_tok))
            with self.assertRaises(PermissionError):
                prod_auth.create_user("alice", "default", "reader", ttl_seconds=60)
            prev_oidc = AUTH.oidc_verifier
            AUTH.oidc_verifier = None
            try:
                with self.assertRaises(RuntimeError):
                    validate_startup_security_config(host="127.0.0.1", production_mode=True)
            finally:
                AUTH.oidc_verifier = prev_oidc
            AUTH.production_mode = True
            with self.assertRaises(RuntimeError):
                validate_startup_security_config(host="0.0.0.0", production_mode=True)
        finally:
            AUTH.production_mode = prev_prod

        # 6) Dependency telemetry + operation tracker + HTTP 429 rate limiting
        st_dep, deps, _ = self._req("/api/dependencies", token=admin_tok)
        self.assertEqual(st_dep, 200)
        self.assertIn("components", deps)
        self.assertTrue(deps["simulated_local_mode"])
        self.assertGreater(OPS_TRACKER.snapshot()["succeeded"], 0)

        RATE_LIMITER.configure(max_requests=3, window_seconds=60.0)
        try:
            statuses = [self._req("/api/health")[0] for _ in range(5)]
            self.assertIn(429, statuses)
        finally:
            RATE_LIMITER.configure(max_requests=300, window_seconds=60.0)

    def test_v2_dns_pinning_ipv6_ssrf_jwks_expiry_json_types_headers_and_concurrent_ratelimit(self) -> None:
        import concurrent.futures
        import http.server
        import socket
        import ssl
        from unittest import mock
        from auth import OidcJwtVerifier, SSRFBlockedError, _fetch_jwks_document, _resolve_jwks_target, validate_jwks_url
        from core.tls_transport import build_client_ssl_context, build_server_ssl_context, generate_ephemeral_loopback_cert
        from server import AUTH, OPS_TRACKER, RATE_LIMITER

        # 1) IPv4-mapped IPv6, CGNAT, ULA IPv6, credentialed URLs, DNS failures, and dual public+private DNS rebinding
        for bad_url in (
            "https://[::ffff:127.0.0.1]/jwks.json",
            "https://[::ffff:169.254.169.254]/latest/meta-data/",
            "https://[::ffff:10.0.0.1]/jwks.json",
            "https://100.64.0.5/jwks.json",
            "https://[fc00::1]/jwks.json",
            "https://user:pass@example.com/jwks.json",
        ):
            with self.assertRaises(SSRFBlockedError, msg=f"SSRF check failed for {bad_url}"):
                validate_jwks_url(bad_url, allow_loopback_http=True)

        with mock.patch("auth.socket.getaddrinfo", side_effect=OSError("NXDOMAIN")):
            with self.assertRaises(SSRFBlockedError):
                _resolve_jwks_target("https://nxdomain.invalid/jwks.json", allow_loopback_http=False)

        with mock.patch(
            "auth.socket.getaddrinfo",
            return_value=[
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443)),
            ],
        ):
            with self.assertRaises(SSRFBlockedError):
                _resolve_jwks_target("https://dual-dns.example/jwks.json", allow_loopback_http=False)

        with mock.patch(
            "auth.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
        ):
            _, addrs = _resolve_jwks_target("https://idp.example.org/jwks.json", allow_loopback_http=False)
            self.assertEqual([str(a) for a in addrs], ["93.184.216.34"])

        # 2) JWKS cache TTL expiry purges removed signing keys + HTTPS pinned SAN check
        from cryptography.hazmat.primitives.asymmetric import ec, utils
        from cryptography.hazmat.primitives import hashes
        k1 = ec.generate_private_key(ec.SECP256R1())
        k2 = ec.generate_private_key(ec.SECP256R1())

        def _b64(b: bytes) -> str:
            return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")

        def _ec_jwk(priv: ec.EllipticCurvePrivateKey, kid: str) -> dict[str, Any]:
            nums = priv.public_key().public_numbers()
            return {"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": kid,
                    "x": _b64(nums.x.to_bytes(32, "big")), "y": _b64(nums.y.to_bytes(32, "big"))}

        def _mint_es(priv: ec.EllipticCurvePrivateKey, kid: str, sub: str) -> str:
            hdr = _b64(json.dumps({"alg": "ES256", "typ": "JWT", "kid": kid}).encode())
            pay = _b64(json.dumps({"sub": sub, "role": "reader", "org_id": "org-ttl", "iss": "https://ttl.test", "aud": "sc-api", "exp": int(time.time()) + 120}).encode())
            si = f"{hdr}.{pay}".encode("ascii")
            r, s = utils.decode_dss_signature(priv.sign(si, ec.ECDSA(hashes.SHA256())))
            return f"{hdr}.{pay}.{_b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"

        jwks_state = {"keys": [_ec_jwk(k1, "k1")]}

        class _DynJwksHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                raw = json.dumps(jwks_state).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        dyn_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _DynJwksHandler)
        threading.Thread(target=dyn_srv.serve_forever, daemon=True).start()
        try:
            v = OidcJwtVerifier(
                jwks_url=f"http://127.0.0.1:{dyn_srv.server_address[1]}/jwks.json",
                issuer="https://ttl.test",
                audience="sc-api",
                allow_loopback_jwks=True,
                jwks_cache_ttl_seconds=0.05,
                jwks_min_refresh_interval_seconds=0.0,
            )
            tok_k1 = _mint_es(k1, "k1", "alice")
            self.assertIsNotNone(v.verify(tok_k1))
            jwks_state["keys"] = [_ec_jwk(k2, "k2")]
            time.sleep(0.08)
            self.assertIsNone(v.verify(tok_k1), "Removed key stayed accepted past cache TTL")
            self.assertIsNotNone(v.verify(_mint_es(k2, "k2", "alice")))

            with tempfile.TemporaryDirectory() as tls_td:
                tls_dir = Path(tls_td)
                cert_p, key_p = generate_ephemeral_loopback_cert(tls_dir, prefix="jwks")
                tls_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _DynJwksHandler)
                tls_srv.socket = build_server_ssl_context(cert_p, key_p).wrap_socket(tls_srv.socket, server_side=True)
                threading.Thread(target=tls_srv.serve_forever, daemon=True).start()
                try:
                    tport = tls_srv.server_address[1]
                    ca_ctx = build_client_ssl_context(ca_file=cert_p)
                    v_tls_ok = OidcJwtVerifier(
                        jwks_url=f"https://localhost:{tport}/jwks.json",
                        issuer="https://ttl.test",
                        audience="sc-api",
                        allow_loopback_jwks=True,
                        jwks_ssl_context=ca_ctx,
                    )
                    self.assertIsNotNone(v_tls_ok.verify(_mint_es(k2, "k2", "alice")))

                    # Pinned IP with mismatched TLS SAN hostname fails certificate check cleanly
                    with mock.patch(
                        "auth.socket.getaddrinfo",
                        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", tport))],
                    ):
                        with self.assertRaises(SSRFBlockedError):
                            _fetch_jwks_document(
                                f"https://wrong-san.example:{tport}/jwks.json",
                                allow_loopback_http=True,
                                ssl_context=build_client_ssl_context(ca_file=cert_p),
                            )
                finally:
                    tls_srv.shutdown()
                    tls_srv.server_close()
        finally:
            dyn_srv.shutdown()
            dyn_srv.server_close()

        # 3) Non-object JSON body, invalid scalar types, strict security headers, and tenant-scoped OPS_TRACKER
        admin_tok = "test-admin-token-v02"
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/records",
            method="POST",
            data=b'["list-not-object"]',
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {admin_tok}"},
        )
        try:
            urllib.request.urlopen(req, timeout=5)
            self.fail("Expected HTTP 400 on non-dict JSON body")
        except urllib.error.HTTPError as exc:
            self.assertEqual(exc.code, 400)
            self.assertEqual(exc.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(exc.headers.get("X-Frame-Options"), "DENY")
            self.assertEqual(exc.headers.get("Referrer-Policy"), "no-referrer")
            self.assertEqual(exc.headers.get("Cache-Control"), "no-store")

        for bad_body in (
            {"label": "t1", "content": 12345},
            {"label": "t2", "content_b64": "not*valid*b64!"},
            {"label": "t3", "content": "ok", "ttl_override": True},
        ):
            st_b, _, _ = self._req("/api/records", method="POST", token=admin_tok, body=bad_body)
            self.assertEqual(st_b, 400, msg=f"Expected 400 for {bad_body}")

        # Tenant isolation on /api/dependencies operations counter
        _, op_org_b, _ = self._req(
            "/api/users",
            method="POST",
            token=admin_tok,
            body={"username": "auditor_org_b_iso", "org_id": "org-iso-b", "role": "auditor", "ttl_seconds": 120},
        )
        b_tok = op_org_b["user"]["token"]
        self._req("/api/records", method="POST", token=admin_tok, body={"label": "org-a-only", "org_id": "org-iso-a", "content": "secret"})
        st_db, dep_b, _ = self._req("/api/dependencies", token=b_tok)
        self.assertEqual(st_db, 200)
        for ev in dep_b["operations"]["recent"]:
            self.assertEqual(ev["org_id"], "org-iso-b")

        # 4) Concurrent rate-limiting cannot be bypassed via spoofed X-Forwarded-For headers
        RATE_LIMITER.configure(max_requests=4, window_seconds=60.0)
        try:
            def _hit(idx: int) -> int:
                r = urllib.request.Request(
                    f"http://127.0.0.1:{self.port}/api/health",
                    headers={"X-Forwarded-For": f"203.0.113.{idx + 1}"},
                )
                try:
                    with urllib.request.urlopen(r, timeout=5) as resp:
                        return resp.status
                except urllib.error.HTTPError as e:
                    return e.code

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                codes = list(pool.map(_hit, range(10)))
            self.assertIn(429, codes)
            self.assertEqual(codes.count(200), 4)
        finally:
            RATE_LIMITER.configure(max_requests=300, window_seconds=60.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
