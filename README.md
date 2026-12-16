# SentinelCore (v0.8 — Cross-Process Hardened & 40-Kernel Evaluated Prototype)

**SentinelCore** combines two independent security engines behind a multi-tenant, RBAC-authenticated Control Center:

1. **HalfLifeFS (`halflife-engine/`)** — Thread-safe (`RLock` + SQLite WAL + `PRAGMA secure_delete = ON`) cryptographic retention engine with per-record AES-256-GCM DEKs, `os.fsync()`-backed atomic writes raising explicit `DirectorySyncError` on failure, cross-process `fcntl.flock` checkpoint locking, an HMAC-checkpointed SHA-256 audit ledger with `checkpoint_outbox` reconciliation, a SQLite-persistent `IdempotentCheckpointServer` surviving restarts, and real subprocess abrupt-termination recovery tests.
2. **MirageCC (`mirage-engine/`)** — C++ LLVM 21 New Pass Manager plugin (`libMirageCC.so`) applying semantics-preserving MBA identities (`add`, `sub`, `xor`) and algebraic opaque predicates, validated across 100 randomized compiler pairs (`25` seeds × `-O0`/`-O1`/`-O2`/`-O3`), 15-trial statistical timing benchmarks validating every measured trial, stripped-ELF (`-s`) disassembly expansion, and a 40-kernel corpus evaluated against LLVM `opt -O3` expression/CFG recovery and 3 structural classifiers.
3. **SentinelCore Control Center (`backend/` + `dashboard/`)** — Bearer-token authenticated REST API (`v0.8.0`) with RBAC, strict `org_id` isolation across every record/audit/expiry/report endpoint, request-size limits (`413`), TLS reverse-proxy template (`deploy/Caddyfile`), and an interactive web console.

## Quickstart

See [docs/installation.md](docs/installation.md) and [docs/research-paper.md](docs/research-paper.md).

```bash
# 1. Build MirageCC LLVM pass
cd mirage-engine && make && cd ..

# 2. Initialize persistent keys & independent checkpoint path once
python3 scripts/init_keys.py
set -a && source ~/.config/sentinelcore/sentinelcore.env && set +a

# 3. Run all unit, subprocess crash-injection, API isolation, fuzz, and 40-kernel tests
python3 halflife-engine/tests/test_halflife.py
python3 halflife-engine/tests/test_crash_subprocess.py
python3 backend/test_api.py
python3 mirage-engine/tests/fuzz_equivalence.py
python3 mirage-engine/tests/test_mirage.py
python3 mirage-engine/analysis/adversarial_eval.py
python3 mirage-engine/analysis/deobfuscation_eval.py
python3 benchmarks/run_suite.py
python3 scripts/demo.py

# 4. Launch Control Center
python3 backend/server.py
```

> Raw benchmark artifacts (repo-relative paths): [benchmarks/latest_results.json](benchmarks/latest_results.json). Security boundaries: [docs/threat-model.md](docs/threat-model.md).
