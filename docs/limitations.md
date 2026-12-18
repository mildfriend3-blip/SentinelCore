# Explicit Technical Limitations & External Verification Boundaries

This document states clearly what **SentinelCore (`v2.0.0-rc.1`)** verifies in repository automation versus what it **does not claim** and what remains an **external operational gate**.

## 0. Release-Candidate Note

The v2.0.0 candidate validates all JWKS DNS answers and pins each outbound connection to a validated IP, preventing a second hostname resolution at connect time. DNS errors, mixed public/private answers, redirects, and oversized responses fail closed. This does not replace network-level egress controls, an independent security review, or production deployment validation.

## 1. Security & Cryptography Boundaries

| Domain | Verified Guarantee | Explicit Non-Claim / Boundary |
| --- | --- | --- |
| **MirageCC Obfuscation** | `libMirageCC.so` MBA + 2-share constant blinding + `LoopInfo`/ABI-safe selective transform + `dot-cfg`/`radare2` structural delta + `-fsanitize=undefined` fuzzing | **Not unbreakable.** Dynamic analysis, execution tracing, or SMT (`Z3`) symbolic execution over live two-share variables can still recover blinded constants and simplified logic. |
| **LLVM Z3 Formal Validator** | Fail-closed Alive2-style bitvector equivalence (`llvm_z3_validator.py`) + target path coverage over loop-free integer IR subset (`unknown` -> `solver_timeout`, `proven=False`); negative tests verify `fadd`/`ptr`/`getelementptr`/`atomicrmw` return `unsupported_ir` | **Does NOT prove equivalence** for programs with loops, floating-point math, heap pointers/aliasing, external calls, or full C/C++ whole-program ABI transformations. |
| **Cryptographic Erasure** | `destroy_record_key()` scrubs wrapped DEK + nonce under `PRAGMA secure_delete = ON`, asserts `InvalidTag` unwrap failure (`verify_deletion()`), and leaves post-erasure backups unable to decrypt destroyed records | **SSD wear levelling**, **pre-erasure VM/filesystem snapshots**, external backups/copies, host root attackers, and un-evicted OS page caches / immutable Python `bytes` are outside software DB erasure guarantees (`backup_restore_drill.py` explicitly verifies `pre_erasure_local_snapshot_still_readable=True`). |
| **Rate Limiting & Edge Protection** | Thread-safe bounded `SlidingWindowRateLimiter` ignoring untrusted `X-Forwarded-For` headers | **Single-instance memory scope:** in multi-instance HA clusters behind load balancers, enforce distributed rate limits at the edge proxy / API gateway too. |
| **Local Development vs Production Mode** | `SENTINELCORE_PRODUCTION=1` strictly forbids in-process KEKs (`SENTINELCORE_MASTER_KEY`, `.master.key`, `SENTINELCORE_KEY_PATH`), co-located checkpoints, static/bootstrap tokens, un-terminated external binds, and SSRF/private JWKS URLs | Default non-production mode permits local dev keys and static demo/test auth for reproducible evaluation; dashboard static Pages mode explicitly displays a **Simulated WebCrypto** badge. |
| **Supply Chain & SAST** | SHA-pinned workflows, top-level `permissions: {}`, CodeQL (`python` + `c-cpp`), `pip-audit`, CycloneDX SBOM (`sbom.cdx.json`), Python AST SAST & secret scan (`scripts/security_scan.py`), OIDC Sigstore attestations | Automated static gates reduce supply-chain risk but do not substitute for an **independent human security audit**. |

## 2. Unexecuted External Operational Prerequisites (Not Mockable in Repo CI)

GitHub Actions (`ubuntu-latest`) exercises local development Vault (`vault server -dev -dev-tls`), standalone HTTPS `moto_server` S3 Object Lock, `LLVM 21`, `Z3`, `radare2`, `CodeQL`, and loopback TLS reference servers. The following **4 external gates have NOT been executed** against live external infrastructure because no cloud accounts/secrets are provisioned (`gh secret list` empty):

1. **Live AWS Account S3 Object Lock Execution (`.github/workflows/aws-cloud-integration.yml`):** Not run against a real AWS account/bucket (`AWS_ROLE_ARN` + pre-created Object Lock `COMPLIANCE` bucket required).
2. **Production HA HashiCorp Vault Cluster Validation:** Multi-node Raft HA cluster with KMS auto-unseal, AppRole lease rotation, and node-loss failover has not been run outside single-node CI Vault dev-TLS.
3. **Production TLS Reverse Proxy & Multi-Region Failover:** `deploy/Caddyfile` is provided as a hardened template; live Internet-facing ACME/mTLS deployment and multi-region failover have not been tested against live cloud LBs.
4. **Independent Third-Party Security Review:** External cryptographic, OIDC/tenant-isolation, and deployment audit by an independent reviewer has not been conducted.
