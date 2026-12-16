"""CLI & programmatic verifier for signed SentinelCore benchmark manifests."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "benchmarks") not in sys.path:
    sys.path.insert(0, str(ROOT / "benchmarks"))

from provenance import verify_manifest


def main() -> None:
    check_src = "--skip-source-check" not in sys.argv
    res = verify_manifest(ROOT, check_source_tree=check_src)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
