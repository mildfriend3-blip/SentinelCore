# SentinelCore (v1.0 — Cryptographic Data-Retention Engine & Experimental LLVM Code-Transformation Research Platform)

**SentinelCore** pairs a production-patterned cryptographic retention & tamper-evident storage engine (**HalfLifeFS**) with an experimental LLVM 21 compiler transformation research platform (**MirageCC**), managed behind a multi-tenant, RBAC-authenticated Control Center.

> **Positioning:** HalfLifeFS focuses on empirically tested cryptographic erasure, crash recovery, and audit durability. MirageCC is an experimental LLVM code-transformation research platform—not an unbreakable anti-reverse-engineering system.

1. **HalfLifeFS (`halflife-engine/`)** — Thread-safe (`RLock` + SQLite WAL + `PRAGMA secure_delete = ON`) cryptographic retention engine with per-record AES-256-GCM DEKs, `os.fsync()`-backed atomic writes (`DirectorySyncError` on failure), cross-process `fcntl.flock` checkpoint locking, an HMAC-checkpointed SHA-256 audit ledger with `checkpoint_outbox` + `resync_missing_checkpoints()` gap recovery, a SQLite WAL `IdempotentCheckpointStore` reference server with authenticated hot backup/restore (`POST /checkpoints/backup`), disaster-recovery drills (`scripts/backup_restore_drill.py`), and `8`-thread / `6`-process concurrency stress tests.
2. **MirageCC (`mirage-engine/`)** — C++ LLVM 21 New Pass Manager plugin (`libMirageCC.so`) implementing semantics-preserving MBA identities (`add`, `sub`, `xor`), volatile-backed decoy CFG diamonds (`+86.67%` stripped-object native basic-block expansion), and `DominatorTree` + `LoopInfo` inter-procedural performance budgets (`MIRAGE_PROFILE=full|balanced`, cutting `xorshift_cipher.c` latency from `+157.33%` down to `+4.61%`), validated across 100 randomized compiler pairs and a 40-kernel stripped-ELF + pattern-oracle + classifier evaluation suite (plus `radare2` + `z3-solver` execution on CI `ubuntu-latest` hosts).
3. **SentinelCore Control Center (`backend/` + `dashboard/`)** — Bearer-token authenticated REST API (`v1.0.0`) with RBAC, strict `org_id` isolation across every record/audit/expiry/report endpoint, `413` body limits, TLS reverse-proxy template (`deploy/Caddyfile`), and an interactive web console updated directly from signed CI benchmark runs.

## Quickstart & Independent Reproduction

See [docs/installation.md](docs/installation.md), [docs/security-review.md](docs/security-review.md), [docs/research-paper.md](docs/research-paper.md), and the auto-generated, Ed25519-signed [docs/benchmark-report.md](docs/benchmark-report.md).

```bash
# 1. Initialize persistent keys & independent checkpoint path once
python3 scripts/init_keys.py
set -a && source ~/.config/sentinelcore/sentinelcore.env && set +a

# 2. Run independent end-to-end reproduction & Ed25519 manifest verification
./scripts/reproduce.sh

# 3. Launch Control Center
python3 backend/server.py
```

> Signed Benchmark Report: [docs/benchmark-report.md](docs/benchmark-report.md) | Signed Manifest: [benchmarks/latest_results.manifest.json](benchmarks/latest_results.manifest.json) | Raw JSON: [benchmarks/latest_results.json](benchmarks/latest_results.json) | Security Review: [docs/security-review.md](docs/security-review.md) | Threat Model: [docs/threat-model.md](docs/threat-model.md).
