# SentinelCore

**SentinelCore** is a unified cybersecurity and privacy engineering platform combining two independent technical engines behind one Control Center:

1. **HalfLifeFS (`halflife-engine/`)** — Cryptographic data-retention and verifiable-erasure engine using per-record AES-256-GCM Data Encryption Keys (DEKs), policy-driven TTL expiry, legal holds, and a SHA-256 hash-chained audit ledger.
2. **MirageCC (`mirage-engine/`)** — C++ LLVM New Pass Manager compiler plugin (`libMirageCC.so`) applying semantics-preserving Mixed Boolean-Arithmetic (MBA) rewrites and algebraic opaque predicates with automated behaviour-preservation and overhead benchmarks.
3. **SentinelCore Control Center (`backend/` + `dashboard/`)** — REST API and web console for record lifecycle management, cryptographic erasure verification, audit chain verification, and live MirageCC benchmarking.

## Can This Be Built in 2–3 Days?

- **Full 12-month research vision:** No (production Linux kernel/FUSE crash proofs, multi-decompiler adversarial evaluation against Ghidra/IDA/LLMs, and managed cloud infrastructure take months).
- **Working, tested MVP + GitHub CI + live dashboard:** **Yes.** This repository implements the Day-1 working core across all three layers, with honest threat-model boundaries in [docs/threat-model.md](docs/threat-model.md).

## Repository Structure

```text
SentinelCore/
├── README.md
├── LICENSE
├── .github/workflows/ci.yml
├── docs/
│   ├── architecture.md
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
│   ├── requirements.txt
│   ├── server.py
│   └── test_api.py
├── dashboard/
│   ├── benchmarks.json
│   └── index.html
├── benchmarks/
│   ├── latest_results.json
│   └── run_suite.py
└── research/
```

## Quickstart

### 1. Run HalfLifeFS & API Tests
```bash
python3 halflife-engine/tests/test_halflife.py
python3 backend/test_api.py
```

### 2. Build & Test MirageCC (requires `clang` + LLVM headers)
```bash
cd mirage-engine && make && cd ..
python3 mirage-engine/tests/test_mirage.py
```

### 3. Run Full Benchmark Suite
```bash
python3 benchmarks/run_suite.py
```

### 4. Launch Control Center Dashboard
```bash
python3 backend/server.py
# Open http://127.0.0.1:8080
```

### 5. Run with Docker
```bash
docker compose up --build
```

## Observed Prototype Benchmarks (aarch64 / LLVM 21.1.8)

| Engine | Target | Result | Overhead |
|---|---|---|---|
| HalfLifeFS | 256B – 64KB payloads | Deletion verified (`InvalidTag` post-erasure), SHA-256 audit chain valid, crash-recovery audit | +16B GCM tag per record |
| MirageCC | `crc_checksum.c` | Exact output match (`checksum=685afbc4`), 8 MBA rewrites, 1 opaque predicate, disasm `115 → 140` insns | +1.56% size (6136B → 6232B) |
| MirageCC | `license_verify.c` | Exact output match (`verified=50000`), 1 MBA rewrite, 1 opaque predicate, disasm `144 → 153` insns | +0.76% size (6296B → 6344B) |
| MirageCC | `sub_overflow_edge.c` | Exact output match (`edge_acc=d52d95cb`), 8 MBA rewrites, 2 opaque predicates, disasm `131 → 153` insns | +1.53% size (6272B → 6368B) |

> See [docs/threat-model.md](docs/threat-model.md) for explicit prototype limitations and non-claims.
