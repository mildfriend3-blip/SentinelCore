# SentinelCore v2.0.0-rc.1 Installation, Clean Environment & Reproduction Guide

## Prerequisites & Supported Platform Matrix

| Platform / OS | Architecture | Toolchain | Status |
| --- | --- | --- | --- |
| Ubuntu Linux (`24.04` CI) | `x86_64` | `clang/llvm 21.1.8` (`llvm-dev`), `Python 3.12+`, `cryptography`, `z3-solver`, `radare2`, `vault 1.18.3` | Tested & Attested in CI |
| Android (Termux) | `aarch64` | `clang/llvm 21.1.8`, `Python 3.14`, `cryptography` | Tested Locally |
| Linux (`clang 18–21`) | `x86_64` / `aarch64` | `clang++`, `llvm-dev`, `make`, `Python >= 3.12` | Supported Reproduction Target |

- `pip install cryptography` (plus optional `z3-solver boto3 moto[server]` for formal Z3 IR translation & mock AWS tests).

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

See [docs/configuration.md](configuration.md) for the complete reference of every environment variable and its security implications, and [docs/api-reference.md](api-reference.md) for API usage examples. Optional hardening flags:
- `SENTINELCORE_CHECKPOINT_URL` & `SENTINELCORE_CHECKPOINT_TOKEN`: Push audit checkpoints to an independent remote append-only HTTP service with `Idempotency-Key` headers and separate credentials.
- `SENTINELCORE_STRICT_CHECKPOINTS=1`: Compensate/roll back SQLite audit commits if remote checkpoint delivery fails.
- `SENTINELCORE_ALLOW_UNSYNCED_DIR=1`: Opt-in override only for filesystems returning `EINVAL`/`ENOTSUP` on `O_DIRECTORY` `fsync`; by default directory sync failures raise `DirectorySyncError`.
- `SENTINELCORE_TLS_TERMINATED=1`: Acknowledge external TLS termination when binding to a non-loopback host behind `deploy/Caddyfile`.

## 3. Independent Reproduction, Resilience Drills & Manifest Verification
Run the full reproducible verification pipeline with one script (see also [docs/security-review.md](security-review.md)):
```bash
./scripts/reproduce.sh
```
This builds `libMirageCC.so`, executes all unit, subprocess crash-injection, remote auth/503/backup-restore (`test_remote_resilience.py` + `scripts/backup_restore_drill.py`), HTTP KMS + WORM lock (`test_kms_and_worm.py`), multi-thread/multi-process stress (`test_stress_concurrency.py`), Control Center API tests, LLVM `nsw`/`nuw`/PHI IR semantics (`test_llvm_ir_semantics.py`), 100-pair fuzzing, `full` vs `balanced` micro & realistic workload benchmarks, syncs canonical docs, checks `test_doc_consistency.py`, and verifies the Ed25519 manifest (`python3 benchmarks/verify_artifact.py`).

### Independent Verification of CI Sigstore Attestation
```bash
gh run download --repo mildfriend3-blip/SentinelCore --name sentinelcore-signed-benchmarks -D /tmp/sc-ci
gh attestation verify /tmp/sc-ci/benchmarks/latest_results.json --repo mildfriend3-blip/SentinelCore
```

Running `python3 benchmarks/run_suite.py` refreshes [benchmarks/latest_results.json](../benchmarks/latest_results.json), [benchmarks/latest_results.manifest.json](../benchmarks/latest_results.manifest.json), [dashboard/benchmarks.json](../dashboard/benchmarks.json), and [docs/benchmark-report.md](benchmark-report.md) from one synchronized run.

## 4. Launch the Control Center
```bash
set -a && source ~/.config/sentinelcore/sentinelcore.env && set +a
python3 backend/server.py
```

## 5. Production TLS Reverse Proxy
The Python HTTP server does not terminate TLS itself. Before any remote deployment, run it behind a TLS reverse proxy (example config in `deploy/Caddyfile` with HSTS and security headers) and keep port `8080` bound to `127.0.0.1` or an internal Docker network.
