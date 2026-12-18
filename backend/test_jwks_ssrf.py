"""Focused JWKS egress tests: DNS fail-closed behavior and IP-pinned fetching."""

from __future__ import annotations

import json
import socket
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

import auth


class _JWKSHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1/private")
            self.end_headers()
            return
        if self.path == "/large":
            self.send_response(200)
            self.send_header("Content-Length", str(auth.MAX_JWKS_BYTES + 1))
            self.end_headers()
            return
        if self.path == "/bad-length":
            self.send_response(200)
            self.send_header("Content-Length", "not-a-number")
            self.end_headers()
            return
        if self.path == "/stream-large":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b"x" * (auth.MAX_JWKS_BYTES + 1))
            return
        if self.path == "/invalid":
            body = b"[]"
        else:
            body = json.dumps({"keys": [{"kty": "RSA", "kid": "test"}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        return


class TestJwksEgress(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _JWKSHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    @staticmethod
    def _loopback_dns(_host: str, port: int, *_args: object, **_kwargs: object) -> list[tuple]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port))
        ]

    def test_jwks_tls_context_rejects_legacy_tls_versions(self) -> None:
        context = auth._create_jwks_ssl_context()
        self.assertGreaterEqual(context.minimum_version, auth.ssl.TLSVersion.TLSv1_2)
        self.assertEqual(context.verify_mode, auth.ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertTrue(context.get_ca_certs(), "JWKS TLS context must load trusted CA certificates")

    def test_dns_resolution_failure_fails_closed(self) -> None:
        with mock.patch("auth.socket.getaddrinfo", side_effect=socket.gaierror("simulated DNS failure")):
            with self.assertRaises(auth.SSRFBlockedError):
                auth.validate_jwks_url("https://idp.example.test/jwks.json")

    def test_empty_dns_answers_fail_closed(self) -> None:
        with mock.patch("auth.socket.getaddrinfo", return_value=[]):
            with self.assertRaises(auth.SSRFBlockedError):
                auth.validate_jwks_url("https://idp.example.test/jwks.json")

    def test_mixed_public_and_private_dns_answers_fail_closed(self) -> None:
        answers = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("10.0.0.8", 0)),
        ]
        with mock.patch("auth.socket.getaddrinfo", return_value=answers):
            with self.assertRaises(auth.SSRFBlockedError):
                auth.validate_jwks_url("https://idp.example.test/jwks.json")

    def test_loopback_hostname_cannot_resolve_to_public_address(self) -> None:
        answers = [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", 0)),
        ]
        with mock.patch("auth.socket.getaddrinfo", return_value=answers):
            with self.assertRaises(auth.SSRFBlockedError):
                auth.validate_jwks_url(
                    f"http://localhost:{self.port}/jwks", allow_loopback_http=True
                )

    def test_jwks_connection_uses_validated_ip_not_hostname(self) -> None:
        url = f"http://localhost:{self.port}/jwks"
        original = socket.create_connection
        destinations: list[tuple] = []

        def capture(address: tuple, timeout: float | None = None):
            destinations.append(address)
            return original(address, timeout=timeout)

        with mock.patch("auth.socket.getaddrinfo", side_effect=self._loopback_dns):
            with mock.patch("auth.socket.create_connection", side_effect=capture):
                document = auth._fetch_jwks_document(url, allow_loopback_http=True)

        self.assertEqual(document["keys"][0]["kid"], "test")
        self.assertTrue(destinations)
        self.assertEqual(destinations[0][0], "127.0.0.1")

    def test_redirect_is_not_followed(self) -> None:
        url = f"http://127.0.0.1:{self.port}/redirect"
        with self.assertRaises(auth.SSRFBlockedError):
            auth._fetch_jwks_document(url, allow_loopback_http=True)

    def test_oversized_response_is_rejected_before_read(self) -> None:
        url = f"http://127.0.0.1:{self.port}/large"
        with self.assertRaises(auth.SSRFBlockedError):
            auth._fetch_jwks_document(url, allow_loopback_http=True)

    def test_invalid_content_length_is_rejected(self) -> None:
        url = f"http://127.0.0.1:{self.port}/bad-length"
        with self.assertRaises(auth.SSRFBlockedError):
            auth._fetch_jwks_document(url, allow_loopback_http=True)

    def test_oversized_stream_without_content_length_is_rejected(self) -> None:
        url = f"http://127.0.0.1:{self.port}/stream-large"
        with self.assertRaises(auth.SSRFBlockedError):
            auth._fetch_jwks_document(url, allow_loopback_http=True)

    def test_non_object_jwks_json_is_rejected(self) -> None:
        url = f"http://127.0.0.1:{self.port}/invalid"
        with self.assertRaises(auth.SSRFBlockedError):
            auth._fetch_jwks_document(url, allow_loopback_http=True)

    def test_userinfo_and_malformed_ports_are_rejected(self) -> None:
        for url in (
            "https://user:password@idp.example.test/jwks.json",
            "https://idp.example.test:invalid/jwks.json",
        ):
            with self.subTest(url=url), self.assertRaises(auth.SSRFBlockedError):
                auth.validate_jwks_url(url)


if __name__ == "__main__":
    unittest.main(verbosity=2)
