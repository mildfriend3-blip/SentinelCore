# MirageCC Formal Verification & Equivalence Boundaries

## 1. Fail-Closed Alive2-Style Z3 Translation Validator

[`mirage-engine/analysis/llvm_z3_validator.py`](../mirage-engine/analysis/llvm_z3_validator.py) proves bit-exact equivalence (`32`-bit / `64`-bit bitvector semantics) between unoptimized input LLVM IR and MirageCC-transformed LLVM IR for supported integer functions:

- Models two's-complement bitvector arithmetic (`add`, `sub`, `xor`, `and`, `or`, `shl`, `lshr`, `ashr`, `mul`), integer comparisons (`icmp`), `select`, `zext`/`sext`/`trunc`, `switch`, and structured `phi` path conditions.
- Verifies two independent properties via `Z3`:
  1. **Refinement (`proven`):** There exists **no** input bitvector tuple on which baseline and MirageCC outputs diverge under reachable path conditions.
  2. **Target Path Coverage:** All original return paths remain satisfiable after CFG transformations.
- **Fail-Closed Policy:** Z3 `unknown` results map strictly to `status="solver_timeout"`, `proven=False` — never coerced to pass.

## 2. Explicit Supported Subset vs Rejected IR

Unsupported LLVM constructs fail closed with `status="unsupported_ir"` and `proven=False`. Verified negative test cases in [`mirage-engine/tests/test_llvm_formal_translation.py`](../mirage-engine/tests/test_llvm_formal_translation.py) cover:

- Floating-point arithmetic (`fadd` -> `unsupported_ir`)
- Pointer arguments & pointer casts (`ptr` -> `unsupported_ir`)
- Memory addressing & dereferences (`getelementptr` -> `unsupported_ir`)
- Atomic memory operations (`atomicrmw` -> `unsupported_ir`)
- Loops / cyclic CFGs (`unsupported_ir` in the formal validator; evaluated instead by IR semantics tests, fuzzing, and benchmarks)

> **Scope Statement:** SentinelCore does **not** claim formal equivalence across arbitrary whole-program C/C++ with heap aliasing, loops, floats, or syscalls. Formal proofs hold strictly within the documented loop-free integer IR subset.

## 3. Additional Compiler & Transformation Verification Layers

1. **LLVM IR Verifier & Pass (`mirage-engine/llvm-pass/MiragePass.cpp`):** Unwraps `GlobalAlias` chains and `stripPointerCasts()` in `resolveDirectCallee()`, verifies indirect-call ABI compatibility (`isIndirectTargetCompatible`: calling conventions, variadics, `StructRet`, `ByVal`, `InAlloca`, `sext`/`zext`), clears `nsw`/`nuw` poison flags on MBA rewrites, and passes `opt -passes=verify` (`test_mirage.py`).
2. **Differential Semantics & UB Sanitizer Fuzzing (`fuzz_equivalence.py`):** Compiles baseline vs MirageCC binaries under `-fsanitize=undefined -fno-sanitize-recover=all` when supported, tests `switch`, `phi`, and edge values, and shrinks any mismatch with `minimize_failing_case()` (delta debugging).
3. **Cross-Tool Reverse-Engineering Validation:** Cross-checks 40 stripped ELFs against LLVM `opt -passes=dot-cfg`, independent `radare2` disassembly, and Z3 constant-recovery checks.
