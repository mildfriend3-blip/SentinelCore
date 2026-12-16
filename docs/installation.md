# SentinelCore v0.9 Installation & Hardening Guide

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
Use the idempotent key initializer to generate and persist keys once outside `data/` (`~/.config/sentinelcore/sentinelcore.env`, mode `0600`) and store local fallback checkpoints in a separate directory (`~/.local/state/sentinelcore-checkpoints/`):

```bash
python3 scripts/init_keys.py
set -a && source ~/.config/sentinelcore/sentinelcore.env && set +a
```

Optional hardening flags:
- `SENTINELCORE_CHECKPOINT_URL` & `SENTINELCORE_CHECKPOINT_TOKEN`: Push audit checkpoints to an independent remote append-only HTTP service with `Idempotency-Key` headers and separate credentials.
- `SENTINELCORE_STRICT_CHECKPOINTS=1`: Compensate/roll back SQLite audit commits if remote checkpoint delivery fails.
- `SENTINELCORE_ALLOW_UNSYNCED_DIR=1`: Opt-in override only for filesystems returning `EINVAL`/`ENOTSUP` on `O_DIRECTORY` `fsync`; by default directory sync failures raise `DirectorySyncError`.
- `SENTINELCORE_TLS_TERMINATED=1`: Acknowledge external TLS termination when binding to a non-loopback host behind `deploy/Caddyfile`.

## 3. Run All Tests, Resilience/Stress Suites, Fuzzing & RE Workflow Benchmarks
```bash
python3 halflife-engine/tests/test_halflife.py
python3 halflife-engine/tests/test_crash_subprocess.py
python3 halflife-engine/tests/test_remote_resilience.py
python3 halflife-engine/tests/test_stress_concurrency.py
python3 backend/test_api.py
python3 mirage-engine/tests/fuzz_equivalence.py
python3 mirage-engine/tests/test_mirage.py
python3 mirage-engine/analysis/adversarial_eval.py
python3 mirage-engine/analysis/deobfuscation_eval.py
python3 mirage-engine/analysis/re_workflow_eval.py
python3 benchmarks/run_suite.py
python3 scripts/demo.py
```

Running `python3 benchmarks/run_suite.py` refreshes [benchmarks/latest_results.json](../benchmarks/latest_results.json), [dashboard/benchmarks.json](../dashboard/benchmarks.json), and [docs/benchmark-report.md](benchmark-report.md) from one synchronized run.

## 4. Launch the Control Center
```bash
set -a && source ~/.config/sentinelcore/sentinelcore.env && set +a
python3 backend/server.py
```

## 5. Production TLS Reverse Proxy
The Python HTTP server does not terminate TLS itself. Before any remote deployment, run it behind a TLS reverse proxy (example config in `deploy/Caddyfile` with HSTS and security headers) and keep port `8080` bound to `127.0.0.1` or an internal Docker network.
