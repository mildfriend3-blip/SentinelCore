# SentinelCore (v0.3 — Multi-Tenant Hardened & Adversarially Evaluated Prototype)

**SentinelCore** combines two independent security engines behind a multi-tenant, RBAC-authenticated Control Center:

1. **HalfLifeFS (`halflife-engine/`)** — Thread-safe (`RLock` + SQLite WAL + `PRAGMA secure_delete = ON`) cryptographic data-retention engine with per-record AES-256-GCM DEKs, externalized persistent `KeyProvider` (`SENTINELCORE_MASTER_KEY`), legal holds, crash-recovery reconciliation, and an HMAC-checkpointed SHA-256 audit ledger requiring complete checkpoint coverage through the latest sequence number.
2. **MirageCC (`mirage-engine/`)** — C++ LLVM New Pass Manager plugin (`libMirageCC.so`) applying semantics-preserving MBA identities (`add`, `sub`, `xor`) and algebraic opaque predicates, validated across 100 randomized compiler pairs (`25` seeds × `-O0`/`-O1`/`-O2`/`-O3`) and evaluated with static adversarial feature recovery (`adversarial_eval.py`).
3. **SentinelCore Control Center (`backend/` + `dashboard/`)** — Bearer-token authenticated REST API with RBAC, strict `org_id` isolation across records, audit logs, and expiry sweeps, strict CORS, request-size limits (`413`), TLS reverse-proxy template (`deploy/Caddyfile`), exportable audit reports (`JSON`/`CSV`/`Markdown`), and an interactive web console.

## Quickstart

See [docs/installation.md](docs/installation.md) for persistent key generation (`scripts/init_keys.py`) and TLS proxy deployment.

```bash
# 1. Build MirageCC LLVM pass
cd mirage-engine && make && cd ..

# 2. Initialize persistent keys once (do not regenerate across restarts)
python3 scripts/init_keys.py
set -a && source ~/.config/sentinelcore/sentinelcore.env && set +a

# 3. Run all tests, 100-pair fuzzing, adversarial evaluation & benchmarks
python3 halflife-engine/tests/test_halflife.py
python3 backend/test_api.py
python3 mirage-engine/tests/fuzz_equivalence.py
python3 mirage-engine/tests/test_mirage.py
python3 mirage-engine/analysis/adversarial_eval.py
python3 benchmarks/run_suite.py

# 4. Launch Control Center
python3 backend/server.py
```

> See [docs/threat-model.md](docs/threat-model.md) for explicit security boundaries and non-claims.
