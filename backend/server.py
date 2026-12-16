"""SentinelCore Control Center API Server (stdlib HTTP + HalfLifeFS + MirageCC)."""

from __future__ import annotations

import base64
import json
import os
import sys
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "halflife-engine") not in sys.path:
    sys.path.insert(0, str(ROOT / "halflife-engine"))
if str(ROOT / "benchmarks") not in sys.path:
    sys.path.insert(0, str(ROOT / "benchmarks"))

from core.engine import HalfLifeEngine, LegalHoldActiveError, RecordExpiredError
from run_suite import run_full_suite

DASHBOARD_DIR = ROOT / "dashboard"
DATA_DIR = Path(os.environ.get("SENTINELCORE_DATA_DIR", str(ROOT / "data")))
ENGINE = HalfLifeEngine(DATA_DIR)

MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
}


class SentinelHandler(BaseHTTPRequestHandler):
    server_version = "SentinelCore/0.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if os.environ.get("SENTINELCORE_QUIET") != "1":
            super().log_message(format, *args)

    def _send_json(self, payload: Any, status: int = 200) -> None:
        raw = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(raw)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send_json({"ok": True}, status=200)

    def _serve_static(self, rel_path: str) -> None:
        clean = "index.html" if rel_path in ("", "/") else rel_path.lstrip("/")
        target = (DASHBOARD_DIR / clean).resolve()
        if not str(target).startswith(str(DASHBOARD_DIR.resolve())) or not target.is_file():
            self._send_json({"error": "Not found"}, status=404)
            return
        data = target.read_bytes()
        ctype = MIME_TYPES.get(target.suffix, "application/octet-stream")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if not path.startswith("/api/"):
            self._serve_static(path)
            return

        try:
            if path == "/api/health":
                self._send_json({"status": "ok", "service": "SentinelCore Control Center"})
            elif path == "/api/policies":
                self._send_json({"policies": ENGINE.list_policies()})
            elif path == "/api/records":
                self._send_json({"records": ENGINE.list_records()})
            elif path == "/api/audit":
                self._send_json(
                    {
                        "events": ENGINE.audit.list_events(limit=50),
                        "chain": ENGINE.audit.verify_chain(),
                    }
                )
            elif path == "/api/report":
                self._send_json(ENGINE.generate_audit_report())
            elif path == "/api/benchmarks":
                results_file = ROOT / "benchmarks" / "latest_results.json"
                if results_file.exists():
                    self._send_json(json.loads(results_file.read_text()))
                else:
                    self._send_json(run_full_suite(write_output=True))
            else:
                self._send_json({"error": "Unknown API endpoint"}, status=404)
        except Exception as exc:  # noqa: BLE001
            self._send_json({"error": str(exc)}, status=500)

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        try:
            body = self._read_json_body()

            if path == "/api/records":
                label = str(body.get("label", "untitled-record"))
                policy_id = str(body.get("policy_id", "ephemeral-10s"))
                actor = str(body.get("actor", "dashboard-user"))
                ttl_override = body.get("ttl_override")
                if "content_b64" in body:
                    data = base64.b64decode(body["content_b64"])
                else:
                    data = str(body.get("content", "")).encode("utf-8")
                rec = ENGINE.create_record(
                    label=label,
                    data=data,
                    policy_id=policy_id,
                    ttl_override=int(ttl_override) if ttl_override is not None else None,
                    actor=actor,
                )
                self._send_json({"record": rec}, status=HTTPStatus.CREATED)
                return

            if path == "/api/expire":
                erased = ENGINE.expire_due_records(actor=str(body.get("actor", "dashboard-user")))
                self._send_json({"erased": erased, "count": len(erased)})
                return

            if path == "/api/benchmarks/run":
                self._send_json(run_full_suite(write_output=True))
                return

            parts = [p for p in path.split("/") if p]
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "records":
                record_id, action = parts[2], parts[3]
                actor = str(body.get("actor", "dashboard-user"))

                if action == "read":
                    pt = ENGINE.read_record(record_id, actor=actor)
                    self._send_json(
                        {
                            "record_id": record_id,
                            "content": pt.decode("utf-8", errors="replace"),
                            "size": len(pt),
                        }
                    )
                    return
                if action == "hold":
                    hold = bool(body.get("hold", True))
                    rec = ENGINE.set_legal_hold(record_id, hold=hold, actor=actor)
                    self._send_json({"record": rec})
                    return
                if action == "destroy":
                    res = ENGINE.destroy_record_key(
                        record_id,
                        reason=str(body.get("reason", "manual_erasure")),
                        actor=actor,
                    )
                    self._send_json({"verification": res})
                    return
                if action == "verify":
                    res = ENGINE.verify_deletion(record_id, actor=actor)
                    self._send_json({"verification": res})
                    return

            self._send_json({"error": "Unknown API endpoint"}, status=404)
        except RecordExpiredError as exc:
            self._send_json({"error": str(exc), "code": "RECORD_EXPIRED"}, status=410)
        except LegalHoldActiveError as exc:
            self._send_json({"error": str(exc), "code": "LEGAL_HOLD_ACTIVE"}, status=409)
        except KeyError as exc:
            self._send_json({"error": str(exc)}, status=404)
        except Exception as exc:  # noqa: BLE001
            self._send_json({"error": str(exc)}, status=400)


def main() -> None:
    host = os.environ.get("SENTINELCORE_HOST", "127.0.0.1")
    port = int(os.environ.get("SENTINELCORE_PORT", "8080"))
    server = ThreadingHTTPServer((host, port), SentinelHandler)
    print(f"SentinelCore Control Center listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        ENGINE.close()


if __name__ == "__main__":
    main()
