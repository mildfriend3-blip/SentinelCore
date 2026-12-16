# SentinelCore — Research Draft & Methodology

## Abstract
SentinelCore investigates two complementary guarantees in modern software systems:
1. **Cryptographic Lifecycle Enforcement (HalfLifeFS):** Enforcing bounded data lifetimes via per-record Data Encryption Keys (DEKs), policy-governed key destruction, and tamper-evident SHA-256 audit logs.
2. **Semantics-Preserving Binary Diversification (MirageCC):** Raising static reverse-engineering cost via LLVM Intermediate Representation (IR) Mixed Boolean-Arithmetic (MBA) identities and algebraic opaque predicates while empirically verifying identical runtime behaviour.

## Experimental Methodology
All claims are backed by reproducible scripts in `benchmarks/run_suite.py`:
- **HalfLifeFS Deletion Verification:** After destroying a record's wrapped DEK, `verify_deletion()` asserts both key-unwrapping failure and AES-256-GCM decryption failure against the retained ciphertext blob.
- **MirageCC Equivalence & Cost:** Every transformed binary is compiled at `-O2` with and without `libMirageCC.so`, executed multiple times, and checked for identical stdout/exit code alongside binary size and IR instruction/branch deltas.
