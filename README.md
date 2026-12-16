# SentinelCore (v1.1 — Cryptographic Data-Retention & Experimental LLVM Transformation Platform)

> **"A cryptographic data-retention and tamper-evident audit platform paired with an experimental LLVM-based code-transformation research engine."**

**SentinelCore** separates verified production-patterned storage/audit security (**HalfLifeFS**) from experimental compiler transformation research (**MirageCC**) behind a multi-tenant, RBAC-authenticated Control Center (`v1.1.0`):

1. **HalfLifeFS (`halflife-engine/`)** — Thread-safe (`RLock` + SQLite WAL + `PRAGMA secure_delete = ON`) cryptographic retention engine with per-record AES-256-GCM DEKs, `os.fsync()`-backed atomic writes (`DirectorySyncError` on failure), cross-process `fcntl.flock` checkpoint locking, an HMAC-checkpointed SHA-256 audit ledger with `checkpoint_outbox` + `resync_missing_checkpoints()` backup-gap reconciliation, a SQLite WAL `IdempotentCheckpointStore` reference server with authenticated hot backup/restore (`POST /checkpoints/backup`), disaster-recovery drills (`scripts/backup_restore_drill.py`), and `8`-thread / `6`-process concurrency stress tests.
2. **MirageCC (`mirage-engine/`)** — C++ LLVM 21 New Pass Manager plugin (`libMirageCC.so`) implementing semantics-preserving MBA identities (`add`, `sub`, `xor`), entry-hoisted volatile-masked constant blinding (`44/50 → 0/50` corpus constant exposure), volatile-backed decoy CFG diamonds (`+86.67%` stripped-object native BB expansion; `r=0.968` vs LLVM `opt -passes=dot-cfg` across 80 graphs), and `DominatorTree` + `LoopInfo` inter-procedural performance budgets (`MIRAGE_PROFILE=full|balanced`), validated on 100 randomized compiler pairs, realistic multi-function crypto/compute workloads (`sha256_merkle_batch.c` `+114.79% → +4.41%`), a 40-kernel RE evaluation, and CI `ubuntu-latest` (`radare2` + `z3-solver`).
3. **SentinelCore Control Center (`backend/` + `dashboard/`)** — Bearer-token authenticated REST API (`v1.1.0`) with RBAC, strict `org_id` isolation, `413` body limits, TLS reverse-proxy template (`deploy/Caddyfile`), and a live dashboard fed from CI-attested artifacts (`actions/attest-build-provenance@v2`).

## Quickstart & Independent Reproduction

See [docs/installation.md](docs/installation.md), [docs/security-review.md](docs/security-review.md), [docs/research-paper.md](docs/research-paper.md), and [docs/benchmark-report.md](docs/benchmark-report.md).

```bash
# 1. Initialize persistent keys & independent checkpoint path once
python3 scripts/init_keys.py
set -a && source ~/.config/sentinelcore/sentinelcore.env && set +a

# 2. Run independent end-to-end reproduction & manifest verification
./scripts/reproduce.sh

# 3. Launch Control Center
python3 backend/server.py
```

> Signed Benchmark Report: [docs/benchmark-report.md](docs/benchmark-report.md) | Live CI Report & Pages Manifest: [GitHub Pages](https://mildfriend3-blip.github.io/SentinelCore/) | Raw JSON: [benchmarks/latest_results.json](benchmarks/latest_results.json) | Security Review: [docs/security-review.md](docs/security-review.md) | Threat Model: [docs/threat-model.md](docs/threat-model.md).
