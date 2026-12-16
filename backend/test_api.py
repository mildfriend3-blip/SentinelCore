"""Backend API integration tests using an in-process ThreadingHTTPServer."""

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
os.environ["SENTINELCORE_DATA_DIR"] = TMP_DATA.name
os.environ["SENTINELCORE_QUIET"] = "1"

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

    def _req(self, path: str, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_full_api_lifecycle(self) -> None:
        code, health = self._req("/api/health")
        self.assertEqual(code, 200)
        self.assertEqual(health["status"], "ok")

        code, created = self._req(
            "/api/records",
            method="POST",
            body={"label": "api-test", "content": "DPDP protected payload", "policy_id": "ephemeral-10s"},
        )
        self.assertEqual(code, 201)
        rid = created["record"]["record_id"]

        code, read_res = self._req(f"/api/records/{rid}/read", method="POST", body={})
        self.assertEqual(code, 200)
        self.assertEqual(read_res["content"], "DPDP protected payload")

        code, destroy_res = self._req(f"/api/records/{rid}/destroy", method="POST", body={})
        self.assertEqual(code, 200)
        self.assertTrue(destroy_res["verification"]["verified"])

        code, expired_res = self._req(f"/api/records/{rid}/read", method="POST", body={})
        self.assertEqual(code, 410)
        self.assertEqual(expired_res["code"], "RECORD_EXPIRED")

        code, audit = self._req("/api/audit")
        self.assertEqual(code, 200)
        self.assertTrue(audit["chain"]["valid"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
