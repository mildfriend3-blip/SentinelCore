# SentinelCore (v0.2 — Security-Hardened Prototype)

**SentinelCore** is a cybersecurity and privacy engineering platform combining two independent technical engines behind an authenticated Control Center:

1. **HalfLifeFS (`halflife-engine/`)** — Cryptographic data-retention and verifiable-erasure engine with per-record AES-256-GCM DEKs, externalized `KeyProvider` (`SENTINELCORE_MASTER_KEY`), `PRAGMA secure_delete = ON`, legal holds, crash-recovery reconciliation, and an HMAC-checkpointed SHA-256 audit ledger.
2. **MirageCC (`mirage-engine/`)** — C++ LLVM New Pass Manager plugin (`libMirageCC.so`) applying semantics-preserving MBA identities (`add`, `sub`, `xor`) and algebraic opaque predicates, verified across `-O0`/`-O1`/`-O2`/`-O3` with randomized equivalence fuzzing and disassembly metrics.
3. **SentinelCore Control Center (`backend/` + `dashboard/`)** — Bearer-token authenticated REST API with RBAC (`admin`, `operator`, `auditor`, `reader`), organization scoping, strict CORS, exportable audit reports (`JSON`/`CSV`/`Markdown`), and an interactive web console.

## Repository Structure

```text
SentinelCore/
├── README.md
├── LICENSE
├── Dockerfile / docker-compose.yml
├── .github/workflows/ci.yml
├── docs/
│   ├── architecture.md
│   ├── installation.md
│   ├── research-paper.md
│   └── threat-model.md
├── halflife-engine/
│   ├── audit/
│   ├── core/
│   ├── encryption/
│   ├── retention/
│   └── tests/
├── mirage-engine/
│   ├── analysis/
│   ├── benchmarks/
│   ├── llvm-pass/
│   ├── tests/
│   └── Makefile
├── backend/
│   ├── auth.py
│   ├── requirements.txt
│   ├── server.py
│   └── test_api.py
├── dashboard/
│   ├── benchmarks.json
│   └── index.html
├── benchmarks/
│   ├── latest_results.json
│   └── run_suite.py
└── scripts/
    └── demo_v02.py
```

## Quickstart

See [docs/installation.md](docs/installation.md) for full environment variable and Docker setup.

```bash
# 1. Build MirageCC LLVM pass
cd mirage-engine && make && cd ..

# 2. Run all unit, security, fuzz, and benchmark tests
python3 halflife-engine/tests/test_halflife.py
python3 backend/test_api.py
python3 mirage-engine/tests/fuzz_equivalence.py
python3 mirage-engine/tests/test_mirage.py
python3 scripts/demo_v02.py

# 3. Launch authenticated Control Center
export SENTINELCORE_MASTER_KEY="$(python3 -c 'import os; print(os.urandom(32).hex())')"
export SENTINELCORE_ADMIN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
python3 backend/server.py
```

> See [docs/threat-model.md](docs/threat-model.md) for explicit security boundaries and non-claims.
