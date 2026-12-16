# SentinelCore Installation & Hardening Guide

## Prerequisites
- Python 3.10+ with `cryptography` (`pip install -r backend/requirements.txt`)
- `clang` + LLVM development headers (`llvm-dev` on Debian/Ubuntu, `llvm` + `clang` on Termux)
- `make`

## 1. Build MirageCC LLVM Pass
```bash
cd mirage-engine
make
cd ..
```

## 2. Configure Security Environment Variables (Recommended)
```bash
# 32-byte hex or base64 master key stored outside the SQLite data directory
export SENTINELCORE_MASTER_KEY="$(python3 -c 'import os; print(os.urandom(32).hex())')"

# Separate 32-byte key for HMAC-SHA256 audit log checkpoints
export SENTINELCORE_AUDIT_KEY="$(python3 -c 'import os; print(os.urandom(32).hex())')"

# Bootstrap admin API token
export SENTINELCORE_ADMIN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"

# Restrict CORS origins
export SENTINELCORE_CORS_ORIGINS="http://127.0.0.1:8080,http://localhost:8080"
```

## 3. Run Tests & Reproducible Demo
```bash
python3 halflife-engine/tests/test_halflife.py
python3 backend/test_api.py
python3 mirage-engine/tests/fuzz_equivalence.py
python3 mirage-engine/tests/test_mirage.py
python3 scripts/demo_v02.py
```

## 4. Launch the Control Center
```bash
python3 backend/server.py
# Open http://127.0.0.1:8080 and authenticate with SENTINELCORE_ADMIN_TOKEN
```

## 5. Optional Linux FUSE Mount
On a Linux host with `/dev/fuse` and `pip install fusepy`:
```python
from core.fuse_adapter import mount_halflife_fuse
mount_halflife_fuse("./data", "/mnt/halflife")
```
