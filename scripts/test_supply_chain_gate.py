"""Unit tests verifying supply-chain security scanning and fail-closed release blocking."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from generate_sbom import build_sbom
from security_scan import evaluate_release_gate, run_security_scan, scan_secrets, scan_workflows


class TestSupplyChainSecurityGate(unittest.TestCase):
    def test_unpinned_workflow_and_leaked_secret_block_release_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "bad.yml").write_text(
                "name: bad\npermissions: read-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
                encoding="utf-8",
            )
            wf_errs = scan_workflows(wf_dir)
            self.assertTrue(any("unpinned GitHub Action" in e for e in wf_errs), msg=wf_errs)

            # Leaked AWS key triggers secret scanner
            src_dir = root / "backend"
            src_dir.mkdir()
            (src_dir / "leak.py").write_text('KEY = "AKIA1234567890ABCDEF"\n', encoding="utf-8")
            sec_errs = scan_secrets(root)
            self.assertTrue(any("aws-access-key" in e for e in sec_errs), msg=sec_errs)

            tls_src = src_dir / "tls.py"
            tls_src.write_text("import ssl\\nctx = ssl.create_default_context()\\n", encoding="utf-8")
            sast_errs = __import__("security_scan").scan_python_sast(root)
            self.assertTrue(any("legacy TLS" in e for e in sast_errs), msg=sast_errs)

            report = run_security_scan(root, require_sbom=True)
            self.assertFalse(report["security_scan_passed"])
            gate = evaluate_release_gate(
                security_report=report,
                regression_passed=True,
                manifest_verified=True,
                inconclusive_count=0,
            )
            self.assertFalse(gate["release_allowed"])
            self.assertGreaterEqual(len(gate["blockers"]), 3)

    def test_clean_repo_and_sbom_pass_release_gate(self) -> None:
        report = run_security_scan(ROOT, require_sbom=True)
        self.assertTrue(report["security_scan_passed"], msg=report["issues"])
        gate = evaluate_release_gate(
            security_report=report,
            regression_passed=True,
            manifest_verified=True,
            inconclusive_count=0,
        )
        self.assertTrue(gate["release_allowed"])

        # Regression or inconclusive count blocks release
        blocked = evaluate_release_gate(
            security_report=report,
            regression_passed=False,
            manifest_verified=True,
            inconclusive_count=1,
        )
        self.assertFalse(blocked["release_allowed"])

        sbom = build_sbom()
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["metadata"]["component"]["version"], "2.0.0-rc.1")
        self.assertEqual(sbom["metadata"]["tools"][0]["version"], "2.0.0-rc.1")
        source_components = [c for c in sbom["components"] if c["name"].startswith("sentinelcore/")]
        self.assertTrue(source_components)
        self.assertTrue(all(c["version"] == "2.0.0-rc.1" for c in source_components))
        self.assertGreaterEqual(len(sbom["components"]), 5)
        sbom_names = {component["name"] for component in sbom["components"]}
        self.assertIn("fastapi", sbom_names)
        self.assertIn("uvicorn", sbom_names)


if __name__ == "__main__":
    unittest.main(verbosity=2)
