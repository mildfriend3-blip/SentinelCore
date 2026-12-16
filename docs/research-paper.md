# SentinelCore v1.1 — Research Methodology & Empirical Results

## 1. Abstract
SentinelCore pairs a cryptographic data-retention & tamper-evident audit engine (**HalfLifeFS**) with an experimental LLVM 21 code-transformation research platform (**MirageCC**) behind a multi-tenant REST control plane:
1. **HalfLifeFS:** Bounded cryptographic data retention using per-record AES-256-GCM DEKs, `PRAGMA secure_delete = ON`, persistent key management, an HMAC-checkpointed SHA-256 audit ledger with `fcntl.flock` locking, explicit `DirectorySyncError` handling, `resync_missing_checkpoints()` backup-gap reconciliation, a SQLite WAL `IdempotentCheckpointStore` reference server with authenticated hot backup/restore, disaster-recovery drills (`scripts/backup_restore_drill.py`), and `8`-thread / `6`-process stress suites.
2. **MirageCC:** Semantics-preserving LLVM 21 New Pass Manager transformations (`add`/`sub`/`xor` MBA identities, entry-hoisted volatile-masked constant blinding, volatile-backed decoy CFG diamonds, and `DominatorTree`/`LoopInfo` inter-procedural performance budgets `full` vs `balanced`), evaluated across 100 randomized compiler pairs, micro-samples + realistic crypto/compute workloads, 40-kernel stripped-ELF CFG validated against LLVM `opt -passes=dot-cfg`, constant exposure, Z3 SSA IR lifting, `radare2` CI evaluation, and GitHub Sigstore OIDC CI attestation.

## 2. Benchmark & Evaluation Methodology

### 2.1 HalfLifeFS Verification
- **Local Keystore, Disaster Drills & Stress (`test_halflife.py`, `test_crash_subprocess.py`, `test_remote_resilience.py`, `test_stress_concurrency.py`, `scripts/backup_restore_drill.py`):** Verifies DEK scrubbing under `secure_delete`, `DirectorySyncError`, child `os._exit(137)` crash recovery, Bearer `401`/`400`/`413` boundaries, SQLite hot backup & restoration with `resync_missing_checkpoints()` catchup, HTTP `503` recovery, and concurrent load (`8` threads / `6` OS processes).

### 2.2 MirageCC Evaluation
1. **Equivalence Fuzzing (`fuzz_equivalence.py`):** 25 randomized C kernels × 4 optimization levels = `100` pairs asserting identical stdout & exit codes.
2. **Reconciled Multi-Profile Benchmarks (`run_benchmarks.py`):** Evaluates `full` vs `balanced` across 5 micro-samples (`N=15`/`N=9`) AND 3 realistic multi-function workloads (`sha256_merkle_batch.c`, `spn_stream_cipher.c`, `matrix_convolve.c`, `internal_clock_monotonic`, `N=7`).
3. **40-Kernel RE Workflow, Compiler CFG Ground-Truth & Trusted Provenance (`deobfuscation_eval.py`, `re_workflow_eval.py`, `benchmarks/provenance.py`):**
   - Validates stripped-object native CFG recovery (`llvm-objdump`) directly against LLVM compiler `.dot` ground truth (`opt -passes=dot-cfg`) across 80 IR/native graph pairs.
   - Measures 40-kernel constant exposure after entry-hoisted XOR blinding, SSA MBA pattern-oracle hits (`416 → 136`), Z3 bitvector proofs on lifted SSA IR & emitted opaque predicates, and `radare2` (`pdc`/`agj`) on `ubuntu-latest` CI hosts.
   - Local integrity manifests use Ed25519 + `source_tree_sha256`; independent build provenance uses GitHub Sigstore OIDC (`actions/attest-build-provenance@v2`) on CI pushes.

## 3. Observed Raw Results (`Android` / `aarch64` / Clang 21.1.8, Clean Commit `20d5105`)
Full machine-generated tables and hashes are in [docs/benchmark-report.md](benchmark-report.md), [benchmarks/latest_results.manifest.json](../benchmarks/latest_results.manifest.json), and [benchmarks/latest_results.json](../benchmarks/latest_results.json) (fresh `x86_64` `ubuntu-latest` CI runs with `radare2 6.2.6`, Z3 SSA lifting, and OIDC attestations are published on GitHub Actions & GitHub Pages).

- **Fuzz Equivalence:** `100 / 100` pairs preserved exact runtime outputs.
- **Realistic Workloads `full` vs `balanced` (`-O2`, `internal_clock_monotonic`, `N=7`):**
  - `sha256_merkle_batch.c` (`24.706ms` base): `+114.79%` (`full`) → **`+4.41%`** (`balanced`, `48` hot ops skipped)
  - `matrix_convolve.c` (`22.123ms` base): `+117.38%` (`full`) → **`+10.13%`** (`balanced`, `41` hot ops skipped)
  - `spn_stream_cipher.c` (`14.741ms` base): `+17.73%` (`full`) → **`+2.60%`** (`balanced`, `39` hot ops skipped)
  - `xorshift_cipher.c` (`N=15`): `+159.89%` (`full`) → **`+11.95%`** (`balanced`, `12` hot ops skipped)
- **40-Kernel Stripped-ELF, Constant Blinding & CFG Validation:**
  - Behaviour preservation: `40 / 40` (`100%`)
  - Stripped ELF (`-s`) machine instructions / bool-arith expansion: `+71.99%` / `+248.13%`
  - Stripped object native basic-block expansion / McCabe delta: **`+86.67%`** / `+0.05`
  - CFG Ground-Truth Validation vs `LLVM opt -passes=dot-cfg`: `+129.26%` IR BB expansion, `1.95` BB MAE delta, **Pearson `r=0.968`** across 80 graphs
  - 40-kernel constant exposure (`25` kernels with hex literals): **`0/50` (`0.0%`)** recovered after entry-hoisted XOR blinding (down from `44/50` = `88.0%`)
  - `opt -O3` expression recovery / CFG simplification / survival ratio: `22.4%` / `0.0%` / `85.0%`
  - Structural SSA MBA pattern-oracle hits (Pre-`O3` → Post-`O3` residual): `416` → `136`
  - Structural IR classifiers: `NearestCentroid` `67.5% → 60.0%`, `kNN-3` `67.5% → 40.0%` (`37.5%` post-`O3`), `GaussianNB` `60.0% → 50.0%` (`47.5%` post-`O3`).
- **Explicit Limitation:** Despite `0.0%` corpus literal recovery, validated `r=0.968` native CFG expansion, and `<5%` selective loop overhead on SHA-256/SPN workloads, global `.rodata` tables (`0.2` sample exposure) and `136` single-layer residual MBA patterns confirm MirageCC should be presented strictly as an experimental compiler transformation research engine.
