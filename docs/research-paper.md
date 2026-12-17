# SentinelCore v1.5 — Research Methodology & Empirical Results

## 1. Abstract
SentinelCore pairs a cryptographic data-retention & tamper-evident audit engine (**HalfLifeFS**) with an experimental LLVM 21 code-transformation research platform (**MirageCC**) behind a multi-tenant REST control plane:
1. **HalfLifeFS:** Bounded cryptographic data retention using per-record AES-256-GCM DEKs, `PRAGMA secure_delete = ON`, TLS-enforced external KMS & Vault Transit wrapping (`VaultTransitKeyProvider`, `HttpKmsKeyProvider`), an HMAC-checkpointed SHA-256 audit ledger with `fcntl.flock` locking, explicit `DirectorySyncError` handling, `resync_missing_checkpoints()` backup-gap reconciliation, AWS SigV4 **S3 Object Lock (`S3ObjectLockCheckpointSink`)** plus loopback SQLite WAL `IdempotentCheckpointStore` verification, disaster-recovery drills, and `8`-thread / `6`-process stress suites.
2. **MirageCC:** Semantics-preserving LLVM 21 New Pass Manager transformations (`add`/`sub`/`xor` MBA identities clearing `nsw`/`nuw` poison flags, two-share build-seeded constant blinding, volatile-backed decoy CFG diamonds, and `DominatorTree`/`LoopInfo` inter-procedural performance budgets `full` vs `balanced`), evaluated with Alive2-style Z3 formal IR refinement proofs (`test_llvm_formal_translation.py`), `nsw`/`nuw`/PHI/loop IR tests, 100-pair fuzzing, realistic crypto/compute workloads, 40-kernel stripped-ELF CFG validated against LLVM `opt -passes=dot-cfg` AND independent `radare2` disassembly, Z3 symbolic recovery checks, and GitHub Sigstore OIDC CI attestation.

## 2. Benchmark & Evaluation Methodology

### 2.1 HalfLifeFS Verification
- **Local Keystore, TLS KMS/Vault, S3 Object-Lock, Disaster Drills & Stress (`test_halflife.py`, `test_crash_subprocess.py`, `test_remote_resilience.py`, `test_stress_concurrency.py`, `test_kms_and_worm.py`, `scripts/backup_restore_drill.py`):** Verifies DEK scrubbing under `secure_delete`, HTTPS/CA-pinned Vault Transit & KMS KEK isolation/revocation, plain-HTTP rejection on non-loopback hosts, AWS SigV4 S3 Object-Lock `COMPLIANCE` rejections, `DirectorySyncError`, child `os._exit(137)` crash recovery, Bearer `401`/`400`/`413` boundaries, SQLite hot backup & restoration with `resync_missing_checkpoints()`, HTTP `503` recovery, and concurrent load.

### 2.2 MirageCC Evaluation
1. **Formal IR Translation Validation & Fuzz Equivalence (`test_llvm_formal_translation.py`, `test_llvm_ir_semantics.py`, `fuzz_equivalence.py`):** Verifies fail-closed Alive2-style Z3 refinement AND target path coverage (`base_defined => mir_defined & base_ret == mir_ret`, failing closed with `solver_timeout` on any Z3 `unknown`, rejecting dropped target branches and injected poison bugs) across the restricted loop-free integer IR subset and compiled scalar corpus kernels, alongside 100-pair differential fuzzing (`-O0`..`-O3`) for loops/pointers.
2. **Reconciled Multi-Profile & Cross-Architecture Benchmarks (`run_benchmarks.py`, `check_regressions.py`):** Evaluates `full` vs `balanced` across 5 micro-samples (`N=15`/`N=9`) AND 3 realistic multi-function workloads (`sha256_merkle_batch.c`, `spn_stream_cipher.c`, `matrix_convolve.c`, `internal_clock_monotonic`, **`N=30` + 3 warmup** reporting `median`, `mean`, `stdev`, and `95% CI`) guarded by automated CI regression thresholds (`balanced <= +15%`). Local `Android/aarch64` snapshots and CI `Linux/x86_64` Pages artifacts explicitly preserve separate provenance metadata.
3. **40-Kernel RE Workflow, Compiler & Radare2 Cross-Validation (`re_workflow_eval.py`, `sync_docs.py`, `test_doc_consistency.py`):**
   - Validates stripped-object native CFG recovery (`llvm-objdump`) against BOTH LLVM compiler `.dot` ground truth (`opt -passes=dot-cfg`) AND independent `radare2` disassembly (`aflj`/`agj` MAE + Pearson `r`) on `ubuntu-latest` CI hosts.
   - Measures 40-kernel constant exposure after two-share XOR blinding alongside Z3 formal translation equivalence + share recovery (`blinded_shares_z3_recovered`) and SSA MBA pattern-oracle hits.
   - All published numbers across `README.md`, `docs/threat-model.md`, `docs/research-paper.md`, and `docs/benchmark-report.md` are generated automatically from `benchmarks/latest_results.json` and guarded in CI by `benchmarks/test_doc_consistency.py`.

<!-- BEGIN_CANONICAL_METRICS:RESEARCH_PAPER -->
## 3. Observed Canonical Results (`Android` / `aarch64` / `clang version 21.1.8`, Clean Commit `57d9e4c`, `ci_run_id=None`)
Derived verbatim from [benchmarks/latest_results.json](../benchmarks/latest_results.json) (`source_tree_sha256=95f4ae07a1347da6eb3e0cacd59b16c56ad6913326fa2bc002bea66c80cd82a8`). Local commits capture the host snapshot (`Android/aarch64`); GitHub Actions regenerates live `Linux/x86_64` + `Z3` + `radare2` numbers on GitHub Pages. Sub-percent negative `balanced` timing deltas reflect run-to-run measurement noise within stdev, not execution speedups.

- **Fuzz & Formal IR Translation Validation:** `100 / 100` differential fuzz pairs, `nsw`/`nuw`/multi-edge PHI/loop IR tests (`test_llvm_ir_semantics.py`), and fail-closed Alive2-style Z3 IR refinement + path-coverage validation (`test_llvm_formal_translation.py`, strictly distinguishing `sat`/`unsat`/`unknown` across the restricted loop-free integer IR subset) preserved exact semantics.
- **Workloads `full` vs `balanced` (`-O2`, `internal_clock_monotonic`):**
  - `matrix_convolve.c` (`24.797ms` base, `N=30` paired): `+124.12%` (`full`) → **`+0.51%`** (`balanced`, paired 95% CI `[-0.60%, +1.98%]`, status `pass`, `39` hot ops skipped)
  - `sha256_merkle_batch.c` (`25.974ms` base, `N=30` paired): `+130.21%` (`full`) → **`+0.89%`** (`balanced`, paired 95% CI `[+0.23%, +1.50%]`, status `pass`, `50` hot ops skipped)
  - `spn_stream_cipher.c` (`16.908ms` base, `N=30` paired): `+19.43%` (`full`) → **`-0.23%`** (`balanced`, paired 95% CI `[-1.12%, +0.85%]`, status `pass`, `40` hot ops skipped)
  - `xorshift_cipher.c` (`N=30` + 3 warmup): `+179.05%` (`full`) → **`+0.85%`** (`balanced`, `95% CI [10.876, 11.393]ms`, `13` hot ops skipped)
- **40-Kernel Stripped-ELF, Constant Blinding & CFG Validation:**
  - Behaviour preservation: `40 / 40` (`100%`)
  - Stripped ELF (`-s`) machine instructions / bool-arith expansion: `+95.91%` / `+340.97%`
  - Stripped object native basic-block expansion / McCabe delta: **`+86.67%`** / `+0.05`
  - CFG Ground-Truth Validation vs `LLVM opt -passes=dot-cfg`: `+129.26%` IR BB expansion, `1.95` BB MAE, **Pearson `r=0.968`** across 80 graphs
  - 40-kernel constant exposure (`25` kernels with hex literals): **`0/50` (`0.0%`)** recovered statically (though symbolically recoverable from live shares in Z3)
  - `opt -O3` expression recovery / CFG simplification / survival ratio: `23.2%` / `0.0%` / `84.1%`
  - Structural SSA MBA pattern-oracle hits (Pre-`O3` → Post-`O3` residual): `422` → `137`
  - Structural IR classifiers: `NearestCentroid` `67.5% → 60.0%`, `kNN-3` `67.5% → 35.0%` (`40.0%` post-`O3`), `GaussianNB` `60.0% → 47.5%` (`47.5%` post-`O3`).
<!-- END_CANONICAL_METRICS:RESEARCH_PAPER -->

- **Explicit Limitation:** Static binary constant hiding (`0%`–`6%` exposure) resists naive literal grepping, **not** dynamic analysis or symbolic execution (`z3-solver` recovers shares symbolically). Single-layer residual MBA patterns and global `.rodata` arrays confirm MirageCC remains an experimental compiler transformation research platform.
