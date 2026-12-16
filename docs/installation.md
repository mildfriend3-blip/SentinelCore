# SentinelCore v0.3 Installation & Hardening Guide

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

## 2. Generate & Persist Keys Once (Do Not Regenerate Across Restarts)
Generating a fresh `SENTINELCORE_MASTER_KEY` on every shell session would make previously stored records un-decryptable. Use the idempotent key initializer to generate and persist keys once outside `data/` (`~/.config/sentinelcore/sentinelcore.env`, mode `0600`):

```bash
python3 scripts/init_keys.py
set -a && source ~/.config/sentinelcore/sentinelcore.env && set +a
```

This persists:
- `SENTINELCORE_MASTER_KEY` (KEK)
- `SENTINELCORE_AUDIT_KEY` (HMAC-SHA256 audit checkpoint key)
- `SENTINELCORE_ADMIN_TOKEN` (admin API Bearer token)
- `SENTINELCORE_CHECKPOINT_PATH` (independent checkpoint log outside `data/`)
- `SENTINELCORE_CORS_ORIGINS` (strict origin allowlist)

## 3. Run All Tests, 100-Pair Fuzzing & Adversarial Evaluation
```bash
python3 halflife-engine/tests/test_halflife.py
python3 backend/test_api.py
python3 mirage-engine/tests/fuzz_equivalence.py
python3 mirage-engine/tests/test_mirage.py
python3 mirage-engine/analysis/adversarial_eval.py
python3 scripts/demo_v02.py
```

## 4. Launch the Control Center
```bash
# Always reload the persisted environment file first
set -a && source ~/.config/sentinelcore/sentinelcore.env && set +a
python3 backend/server.py
```

## 5. Production TLS Reverse Proxy
The Python HTTP server does not terminate TLS itself. Before any remote deployment, run it behind a TLS reverse proxy (example config in `deploy/Caddyfile` with HSTS and security headers) and keep port `8080` bound to `127.0.0.1` or an internal Docker network.
