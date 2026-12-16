# SentinelCore (v0.9 — Evidence-Quality Hardened Prototype)

**SentinelCore** combines two independent security engines behind a multi-tenant, RBAC-authenticated Control Center:

1. **HalfLifeFS (`halflife-engine/`)** — Thread-safe (`RLock` + SQLite WAL + `PRAGMA secure_delete = ON`) cryptographic retention engine with per-record AES-256-GCM DEKs, `os.fsync()`-backed atomic writes raising explicit `DirectorySyncError` on failure, cross-process `fcntl.flock` checkpoint locking, an HMAC-checkpointed SHA-256 audit ledger with `checkpoint_outbox` reconciliation, a SQLite WAL `IdempotentCheckpointStore` reference server with authenticated hot backup/restore (`POST /checkpoints/backup`) and `503` recovery tests, and multi-thread (`8` threads) + multi-process (`6` workers) concurrency stress tests.
2. **MirageCC (`mirage-engine/`)** — C++ LLVM 21 New Pass Manager plugin (`libMirageCC.so`) applying semantics-preserving MBA identities (`add`, `sub`, `xor`) and algebraic opaque predicates, validated across 100 randomized compiler pairs (`25` seeds × `-O0`/`-O1`/`-O2`/`-O3`), reconciled `N=15` timing benchmarks validating every measured trial, stripped-ELF native CFG reconstruction (`+0.81%` native BB expansion / `+0.05` McCabe delta), a structural SSA MBA pattern-deobfuscation oracle (`410 → 107` post-`opt -O3` hits), and 3 structural classifiers across 40 kernels.
3. **SentinelCore Control Center (`backend/` + `dashboard/`)** — Bearer-token authenticated REST API (`v0.9.0`) with RBAC, strict `org_id` isolation across every record/audit/expiry/report endpoint, request-size limits (`413`), TLS reverse-proxy template (`deploy/Caddyfile`), and an interactive web console.

## Quickstart

See [docs/installation.md](docs/installation.md), [docs/research-paper.md](docs/research-paper.md), and the auto-generated [docs/benchmark-report.md](docs/benchmark-report.md).

```bash
# 1. Build MirageCC LLVM pass
cd mirage-engine && make && cd ..

# 2. Initialize persistent keys & independent checkpoint path once
python3 scripts/init_keys.py
set -a && source ~/.config/sentinelcore/sentinelcore.env && set +a

# 3. Run all unit, crash-injection, remote backup/recovery, stress, fuzz, RE & benchmark suites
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

# 4. Launch Control Center
python3 backend/server.py
```

> Reproducible Benchmark Report: [docs/benchmark-report.md](docs/benchmark-report.md) | Raw JSON (repo-relative paths): [benchmarks/latest_results.json](benchmarks/latest_results.json) | Security boundaries: [docs/threat-model.md](docs/threat-model.md).
