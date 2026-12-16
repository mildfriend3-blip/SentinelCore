"""Idempotent key initialization script with independent checkpoint storage."""

from __future__ import annotations

import os
import secrets
from pathlib import Path


def main() -> None:
    config_dir = Path(os.environ.get("SENTINELCORE_CONFIG_DIR", str(Path.home() / ".config" / "sentinelcore")))
    config_dir.mkdir(parents=True, exist_ok=True)

    # Store checkpoints in an independent state directory separate from both data/ and config_dir
    state_dir = Path(os.environ.get("SENTINELCORE_CHECKPOINT_DIR", str(Path.home() / ".local" / "state" / "sentinelcore-checkpoints")))
    state_dir.mkdir(parents=True, exist_ok=True)
    for d in (config_dir, state_dir):
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass

    env_file = config_dir / "sentinelcore.env"
    if env_file.exists():
        print(f"Existing key configuration preserved at: {env_file}")
        print(f"Load it before starting the server: set -a && source {env_file} && set +a")
        return

    master_key = os.urandom(32).hex()
    audit_key = os.urandom(32).hex()
    admin_token = secrets.token_urlsafe(24)
    checkpoint_path = state_dir / "audit_checkpoints.jsonl"

    lines = [
        f"SENTINELCORE_MASTER_KEY={master_key}",
        f"SENTINELCORE_AUDIT_KEY={audit_key}",
        f"SENTINELCORE_ADMIN_TOKEN={admin_token}",
        f"SENTINELCORE_CHECKPOINT_PATH={checkpoint_path}",
        "# Optional remote append-only checkpoint server (overrides local file sink):",
        "# SENTINELCORE_CHECKPOINT_URL=https://audit-sink.example.com/checkpoints",
        "# SENTINELCORE_CHECKPOINT_TOKEN=replace-with-remote-append-token",
        "SENTINELCORE_CORS_ORIGINS=http://127.0.0.1:8080,http://localhost:8080",
    ]
    env_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    try:
        os.chmod(env_file, 0o600)
    except OSError:
        pass
    print(f"Generated persistent key configuration at: {env_file}")
    print(f"Independent checkpoint path configured at: {checkpoint_path}")
    print(f"Load it before starting the server: set -a && source {env_file} && set +a")


if __name__ == "__main__":
    main()
