# SentinelCore v2.0.0-rc.1 — Independent Verification Package

This document is the single entry point for an external engineer or security reviewer evaluating **SentinelCore** independently, separating **automated, reproducible CI/local evidence** from **external prerequisites still required before production sign-off**.

---

## 1. Reproducible Installation & End-to-End Verification

```bash
git clone https://github.com/mildfriend3-blip/SentinelCore.git
cd SentinelCore

# Build MirageCC LLVM pass plugin
make -C mirage-engine

# Option A: Initialize persistent master + HMAC audit keys cleanly outside data/
python3 scripts/init_keys.py
set -a && source ~/.config/sentinelcore/sentinelcore.env && set +a

# Option B: Run full test suite + N=30 benchmark suite + Ed25519 manifest + regression gate
./scripts/reproduce.sh

# Verify local Ed25519 manifest, doc consistency, and GitHub Sigstore OIDC attestations
./scripts/verify_release.sh
```

To verify CI-built artifacts directly against GitHub's OIDC Sigstore transparency log (`Linux/x86_64`, LLVM `21.1.8`, `z3`, `radare2`, live Vault `1.18.3`, and HTTPS Moto S3 Object Lock):

```bash
gh run download --repo mildfriend3-blip/SentinelCore --name sentinelcore-signed-benchmarks -D /tmp/sc-ci
gh run download --repo mildfriend3-blip/SentinelCore --name sentinelcore-sbom -D /tmp/sc-ci
gh attestation verify /tmp/sc-ci/benchmarks/latest_results.json --repo mildfriend3-blip/SentinelCore
gh attestation verify /tmp/sc-ci/docs/benchmark-report.md --repo mildfriend3-blip/SentinelCore
gh attestation verify /tmp/sc-ci/sbom.cdx.json --repo mildfriend3-blip/SentinelCore
python3 benchmarks/check_regressions.py --results /tmp/sc-ci/benchmarks/latest_results.json
python3 scripts/security_scan.py
```

---

## 2. Architecture, Threat Model & Explicit Proof Boundaries

- **System Architecture & Data Flows:** See [docs/architecture.md](architecture.md) (System Topology, Cryptographic Data Flow, and Trust-Boundary Mermaid diagrams) and [docs/crypto-design.md](crypto-design.md).
- **Threat Model & Consolidated Limitations:** See [docs/threat-model.md](threat-model.md), [docs/erasure-guarantees.md](erasure-guarantees.md), [docs/formal-verification.md](formal-verification.md), and [docs/limitations.md](limitations.md).
- **Explicit Technical & Cryptographic Limitations (What SentinelCore Does NOT Claim):**
  1. **No claim of "unbreakable obfuscation":** MirageCC is an experimental LLVM transformation research pass. Constant blinding blocks static literal scanning, yet 2-share masked constants remain symbolically recoverable once an analyst inspects live shares in memory or SMT (`Z3`).
  2. **Formal validator scope boundary:** `mirage-engine/tests/test_llvm_formal_translation.py` + `Z3` proves Alive2-style IR refinement **only** on its supported **loop-free integer LLVM IR subset**. Arbitrary C/C++ or LLVM programs with loops, pointer aliasing, floating point, or external calls are outside that formal proof boundary.
  3. **No claim of "guaranteed secure deletion against snapshots/host root":** `destroy_record_key()` proves local SQLite `PRAGMA secure_delete = ON` scrubbing, DEK zeroing (`secure_zero()`), and `InvalidTag` unwrap denial. With a local master key, pre-erasure VM/disk snapshots or a privileged root attacker retaining historical snapshots can still decrypt prior ciphertexts. Moving KEK custody to non-exportable Vault Transit / HSM mitigates host snapshot exposure but still relies on HSM/Vault unseal governance.
  4. **Unsupported / Unverified Production Configurations:** Plaintext HTTP Vault/KMS endpoints over non-loopback hosts (blocked by `tls_transport.py`), un-proxied external Control Center binds (`SENTINELCORE_HOST != 127.0.0.1` without `SENTINELCORE_TLS_TERMINATED=1`), cross-environment benchmark comparisons (`check_regressions.py --compare` rejects OS/arch/CPU/LLVM mismatches), and un-configured OIDC deployments missing `issuer`/`audience`.

---

## 3. Authentication, Tenant Isolation & Key-Lifecycle Walkthrough

| Surface | Implementation | Automated Tests |
| --- | --- | --- |
| OIDC / JWT (`ES256`, `RS256`, `HS256`) | RFC 7518 `64`-byte `R \|\| S` → ASN.1 DER `ES256`; mandatory `issuer`, `audience`, `sub`, `exp`, `nbf`; explicit `accepted_algs` policy; JWK `kty`/`crv`/`use`/`alg`/`kid` checks; duplicate-`kid` rejection; `>16KB` token bomb cap; explicit `role_map`/`org_map` ([`backend/auth.py`](../backend/auth.py)) | `backend/test_api.py` (`test_short_lived_tokens_revocation_and_oidc_jwt`, `test_oidc_jwks_rollover_boundary_and_adversarial_claims`) |
| Token Expiry, Revocation & Header Spoof Immunity | `ttl_seconds` DB token expiry; `/api/users/revoke` (username & `jti`); spoofed `X-Role` / `X-Org-Id` / `X-Forwarded-User` ignored ([`backend/server.py`](../backend/server.py)) | `backend/test_api.py` (`test_adversarial_cross_tenant_isolation_boundaries`, `test_oidc_jwks_rollover_boundary_and_adversarial_claims`) |
| Resumable KEK Rotation & Recovery | Persisted `kek_rotations` state, `previous_key_providers` fallback unwrapping, per-record commit checkpoints, idempotent concurrent handling, `KEK_ROTATION_FAILED` audit logging ([`halflife-engine/core/engine.py`](../halflife-engine/core/engine.py)) | `halflife-engine/tests/test_kms_and_worm.py` (`test_kek_rotation_...`, `test_interrupted_kek_rotation_...`, `test_hardened_kek_rotation_...` including child `os._exit(137)`, DB `query_only` write failure, audit sink failure, unavailable target KMS, erased-record safety, and backup/restore) |
| MirageCC Balanced Call-Graph Protection | Loop depth (`LoopInfo`) + transitive multi-hop propagation + recursion/mutual-recursion cycle detection + variadic/fixed-parameter, calling-convention, return ext (`zext`/`sext`/`inreg`), and typed `StructRet`/`ByVal`/`InAlloca` parameter ABI matching (`isIndirectTargetCompatible`) ([`mirage-engine/llvm-pass/MiragePass.cpp`](../mirage-engine/llvm-pass/MiragePass.cpp)) | `mirage-engine/tests/test_mirage.py` (`test_default_profile_is_balanced`, `test_balanced_call_graph_edge_cases_and_llvm_verifier`, `test_indirect_call_precision_keeps_unrelated_cold_handlers_protected`, `test_variadic_indirect_call_signature_precision_and_abi_checks`, `test_llvm_abi_compatibility_sret_byval_and_ret_attrs`, `opt -passes=verify`) |

---

## 4. Benchmark Methodology & Provenance Matrix

- Every benchmark sample (`samples`, `selective_balanced_samples`, `realistic_workloads`, `optimization_matrix`) runs **`N=30` randomized interleaved paired (`AB`/`BA`) trials (+ 3 warmup)** pinned to a single logical CPU core (`cpu_affinity_core` via `os.sched_setaffinity`) and retains **`raw_timings_ms`**, `paired_timing_stats` (`mirage_i - baseline_i` Student-t **95% CI**), and explicit `measurement_status` (`pass`, `inconclusive`, or `fail`).
- [`benchmarks/check_regressions.py`](../benchmarks/check_regressions.py) enforces minimum sample quality (`>=30` trials + raw sample array integrity), checks **paired execution-time**, **paired wall-time**, and **binary-size** thresholds across all `5` balanced samples and `3` balanced workloads, flags high-variance uncertainty explicitly via `find_inconclusive_measurements()` (`inconclusive_items`), triggers repeat-run paired verification on borderline spikes (`run_benchmarks.py`), and rejects cross-environment comparisons (`--compare`) if OS, architecture, `cpu_model`, `cpu_count`, or Clang/LLVM versions diverge.
- **Dual-Environment Results:** See [`docs/benchmark-report.md`](benchmark-report.md) (local `Android/aarch64` committed snapshot) and [Live GitHub Pages Report](https://mildfriend3-blip.github.io/SentinelCore/benchmark-report.md) (CI `Linux/x86_64` + `Z3` + `radare2`, Sigstore-attested).

---

## 5. External Prerequisites Required Before Production Sign-Off

The following items cannot be completed purely by local/Moto CI simulation and remain required operational gates prior to production use:

1. **Live AWS S3 Object Lock Execution (`.github/workflows/aws-cloud-integration.yml`):** Provision a dedicated AWS test bucket with `COMPLIANCE` Object Lock + versioning, bind a least-privilege GitHub OIDC `AWS_ROLE_ARN` secret in repository settings, run `workflow_dispatch`, and archive `aws_s3_object_lock_evidence.json` + Attestation.
2. **Production HA Vault & KMS Integration:** Validate `VaultTransitKeyProvider` against an HA Raft/Consul Vault cluster with auto-unseal, AppRole short-lived tokens, TLS pinning, and operational Vault down/recovery drills.
3. **Independent Third-Party Security Review:** External code & deployment audit of [`backend/auth.py`](../backend/auth.py), [`halflife-engine/`](../halflife-engine/), and [`deploy/Caddyfile`](../deploy/Caddyfile).
