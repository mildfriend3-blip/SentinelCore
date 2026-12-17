// MirageCC: Semantics-preserving LLVM New Pass Manager plugin for code resilience research.
// Applies Mixed Boolean-Arithmetic (MBA) rewrites and algebraic opaque predicates,
// and emits pre/post IR complexity metrics.

#include "llvm/Analysis/LoopInfo.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdlib>
#include <fstream>
#include <map>
#include <queue>
#include <random>
#include <set>
#include <string>
#include <vector>

using namespace llvm;

namespace {

struct IRStats {
  unsigned functions = 0;
  unsigned basicBlocks = 0;
  unsigned instructions = 0;
  unsigned branches = 0;
  unsigned intOps = 0;
};

IRStats collectModuleStats(const Module &M) {
  IRStats s;
  for (const Function &F : M) {
    if (F.isDeclaration())
      continue;
    s.functions++;
    for (const BasicBlock &BB : F) {
      s.basicBlocks++;
      for (const Instruction &I : BB) {
        s.instructions++;
        if (isa<BranchInst>(I) || isa<SwitchInst>(I))
          s.branches++;
        if (I.getOpcode() == Instruction::Add || I.getOpcode() == Instruction::Xor ||
            I.getOpcode() == Instruction::Sub)
          s.intOps++;
      }
    }
  }
  return s;
}

class MirageCCPass : public PassInfoMixin<MirageCCPass> {
public:
  PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
    IRStats before = collectModuleStats(M);
    unsigned mbaRewrites = 0;
    unsigned opaquePredicates = 0;
    unsigned constantBlinds = 0;
    unsigned skippedHotLoopOps = 0;

    uint64_t buildSeed = 0;
    if (const char *envSeed = std::getenv("MIRAGE_SEED")) {
      buildSeed = std::strtoull(envSeed, nullptr, 0);
    }
    if (buildSeed == 0) {
      std::random_device rd;
      buildSeed = (static_cast<uint64_t>(rd()) << 32) ^ static_cast<uint64_t>(rd());
      if (buildSeed == 0) {
        buildSeed = 0x9E3779B97F4A7C15ULL;
      }
    }

    std::string profile = "balanced";
    if (const char *envProf = std::getenv("MIRAGE_PROFILE")) {
      profile = envProf;
    }
    const bool selectiveMode = (profile == "balanced" || profile == "selective" || profile == "low-overhead");
    bool blindConstants = true;
    if (const char *envBlind = std::getenv("MIRAGE_BLIND_CONSTANTS")) {
      blindConstants = (std::string(envBlind) != "0");
    }
    unsigned globalMbaBudget = selectiveMode ? 32u : 192u;
    if (const char *envBudget = std::getenv("MIRAGE_MBA_BUDGET")) {
      int parsed = std::atoi(envBudget);
      if (parsed >= 0) {
        globalMbaBudget = static_cast<unsigned>(parsed);
      }
    }

    // Inter-procedural hot-callee detection:
    // 1. Seed direct & conservative indirect callees invoked inside any natural loop (including nested loops).
    // 2. Seed self-recursive and mutually recursive functions (cycles in static call graph).
    // 3. Fixed-point propagate reachability through direct and conservative indirect call edges.
    std::map<const Function *, std::vector<const Function *>> callGraph;
    std::map<const Function *, std::vector<const CallBase *>> indirectCallSites;
    std::set<const Function *> addressTakenFns;
    std::set<const Function *> calledInLoop;

    for (const Function &F : M) {
      if (!F.isDeclaration() && !F.empty() && F.hasAddressTaken()) {
        addressTakenFns.insert(&F);
      }
    }

    auto resolveDirectCallee = [](const CallBase *CB) -> const Function * {
      if (!CB || CB->isInlineAsm())
        return nullptr;
      if (const Function *Direct = CB->getCalledFunction())
        return Direct;
      const Value *CalleeOp = CB->getCalledOperand();
      std::set<const GlobalAlias *> SeenAliases;
      while (CalleeOp) {
        CalleeOp = CalleeOp->stripPointerCasts();
        if (const Function *Stripped = dyn_cast<Function>(CalleeOp))
          return Stripped;
        if (const auto *GA = dyn_cast<GlobalAlias>(CalleeOp)) {
          if (!SeenAliases.insert(GA).second)
            break;
          CalleeOp = GA->getAliasee();
          continue;
        }
        break;
      }
      return nullptr;
    };

    auto isIndirectTargetCompatible = [](const CallBase *CB, const Function *Candidate) -> bool {
      if (!CB || !Candidate || !Candidate->hasAddressTaken())
        return false;
      if (CB->getCallingConv() != Candidate->getCallingConv())
        return false;

      const FunctionType *CallFT = CB->getFunctionType();
      const FunctionType *CandFT = Candidate->getFunctionType();
      if (!CallFT || !CandFT)
        return false;
      if (CallFT->getReturnType() != CandFT->getReturnType())
        return false;

      // Match return ABI attributes and attribute payloads (extension, register placement).
      static constexpr Attribute::AttrKind ABIRetAttrs[] = {
          Attribute::ZExt, Attribute::SExt, Attribute::InReg};
      for (Attribute::AttrKind RetAttr : ABIRetAttrs) {
        if (CB->hasRetAttr(RetAttr) != Candidate->hasRetAttribute(RetAttr))
          return false;
        if (CB->getRetAttr(RetAttr) != Candidate->getRetAttribute(RetAttr))
          return false;
      }

      // Separate variadic vs fixed-arity call sites strictly; reject cross-mismatch.
      if (CallFT->isVarArg() != CandFT->isVarArg())
        return false;
      if (CallFT->getNumParams() != CandFT->getNumParams())
        return false;
      if (!CallFT->isVarArg() && CB->arg_size() != CandFT->getNumParams())
        return false;
      if (CallFT->isVarArg() && CB->arg_size() < CandFT->getNumParams())
        return false;

      // Compare ABI parameter attributes and their full attribute payloads
      // (types for sret/byval/byref/inalloca/preallocated, and alignment for aggregate/stack ABI roles).
      static constexpr Attribute::AttrKind ABIParamAttrs[] = {
          Attribute::StructRet, Attribute::ByVal, Attribute::ByRef,
          Attribute::InAlloca, Attribute::Preallocated,
          Attribute::SwiftSelf, Attribute::SwiftAsync, Attribute::SwiftError,
          Attribute::InReg, Attribute::SExt, Attribute::ZExt,
          Attribute::Nest, Attribute::Returned};
      for (unsigned i = 0; i < CandFT->getNumParams(); i++) {
        if (CallFT->getParamType(i) != CandFT->getParamType(i))
          return false;
        for (Attribute::AttrKind ParamAttr : ABIParamAttrs) {
          if (CB->paramHasAttr(i, ParamAttr) != Candidate->hasParamAttribute(i, ParamAttr))
            return false;
          if (CB->getParamAttr(i, ParamAttr) != Candidate->getParamAttribute(i, ParamAttr))
            return false;
        }
        if (CB->getParamStructRetType(i) != Candidate->getParamStructRetType(i))
          return false;
        if (CB->getParamByValType(i) != Candidate->getParamByValType(i))
          return false;
        if (CB->getParamByRefType(i) != Candidate->getParamByRefType(i))
          return false;
        if (CB->getParamInAllocaType(i) != Candidate->getParamInAllocaType(i))
          return false;
        if (CB->getParamPreallocatedType(i) != Candidate->getParamPreallocatedType(i))
          return false;
        const bool HasABIAggregateAlignRole =
            Candidate->hasParamAttribute(i, Attribute::ByVal) ||
            Candidate->hasParamAttribute(i, Attribute::ByRef) ||
            Candidate->hasParamAttribute(i, Attribute::StructRet) ||
            Candidate->hasParamAttribute(i, Attribute::InAlloca) ||
            Candidate->hasParamAttribute(i, Attribute::Preallocated);
        if (HasABIAggregateAlignRole) {
          if (CB->getParamAlign(i) != Candidate->getParamAlign(i))
            return false;
          if (CB->getParamStackAlign(i) != Candidate->getParamStackAlign(i))
            return false;
        }
      }
      return true;
    };

    for (Function &F : M) {
      if (F.isDeclaration() || F.empty())
        continue;
      DominatorTree DT(F);
      LoopInfo LI;
      LI.analyze(DT);
      for (BasicBlock &BB : F) {
        const bool inNaturalLoop = LI.getLoopDepth(&BB) > 0;
        for (Instruction &I : BB) {
          auto *CB = dyn_cast<CallBase>(&I);
          if (!CB || CB->isInlineAsm())
            continue;
          if (const Function *Callee = resolveDirectCallee(CB)) {
            if (!Callee->isDeclaration() && !Callee->empty()) {
              callGraph[&F].push_back(Callee);
            }
            if (inNaturalLoop) {
              calledInLoop.insert(Callee);
            }
          } else {
            // Indirect / function-pointer / unknown call target scoped by call-site signature, CC, and ABI attrs
            indirectCallSites[&F].push_back(CB);
            if (inNaturalLoop) {
              for (const Function *AddrFn : addressTakenFns) {
                if (isIndirectTargetCompatible(CB, AddrFn)) {
                  calledInLoop.insert(AddrFn);
                }
              }
            }
          }
        }
      }
    }

    // Detect direct or mutual recursion cycles cleanly via per-node BFS reachability.
    for (const Function &F : M) {
      if (F.isDeclaration() || F.empty())
        continue;
      std::set<const Function *> visited;
      std::queue<const Function *> q;
      for (const Function *Next : callGraph[&F]) {
        if (Next == &F) {
          calledInLoop.insert(&F);
          break;
        }
        if (visited.insert(Next).second)
          q.push(Next);
      }
      while (!q.empty()) {
        const Function *Cur = q.front();
        q.pop();
        for (const Function *Next : callGraph[Cur]) {
          if (Next == &F) {
            calledInLoop.insert(&F);
            break;
          }
          if (visited.insert(Next).second)
            q.push(Next);
        }
      }
    }

    // Fixed-point transitive propagation: callees of hot functions (direct or compatible indirect) are hot.
    {
      std::queue<const Function *> work;
      for (const Function *Hot : calledInLoop) {
        work.push(Hot);
      }
      while (!work.empty()) {
        const Function *Cur = work.front();
        work.pop();
        for (const Function *Next : callGraph[Cur]) {
          if (calledInLoop.insert(Next).second) {
            work.push(Next);
          }
        }
        auto it = indirectCallSites.find(Cur);
        if (it != indirectCallSites.end()) {
          for (const CallBase *CB : it->second) {
            for (const Function *AddrFn : addressTakenFns) {
              if (isIndirectTargetCompatible(CB, AddrFn) && calledInLoop.insert(AddrFn).second) {
                work.push(AddrFn);
              }
            }
          }
        }
      }
    }

    unsigned fnIndex = 0;
    for (Function &F : M) {
      if (F.isDeclaration() || F.empty())
        continue;
      if (F.getName().starts_with("__mirage_"))
        continue;
      fnIndex++;

      DominatorTree DT(F);
      LoopInfo LI;
      LI.analyze(DT);
      const bool fnIsHotCallee = calledInLoop.count(&F) > 0;

      // 1. Insert opaque CFG diamond at Entry first (before MBA/constant blinding) so
      // Entry terminator stays intact and no Instruction* pointer can be invalidated by MBA erasure.
      BasicBlock &Entry = F.getEntryBlock();
      if (selectiveMode && fnIsHotCallee) {
        skippedHotLoopOps++;
      } else {
        auto SplitIt = Entry.getFirstNonPHIOrDbgOrAlloca();
        if (SplitIt != Entry.end() && !isa<LandingPadInst>(&*SplitIt)) {
          Instruction *SplitPt = &*SplitIt;
          BasicBlock *RealBody = Entry.splitBasicBlock(SplitPt, "mirage.real");
          BasicBlock *DecoyBB = BasicBlock::Create(M.getContext(), "mirage.decoy", &F);
          BasicBlock *DecoyTrap = BasicBlock::Create(M.getContext(), "mirage.decoy.sub", &F);

          Entry.getTerminator()->eraseFromParent();
          IRBuilder<> EB(&Entry);
          Type *I32 = Type::getInt32Ty(M.getContext());
          AllocaInst *VolatileSeed = EB.CreateAlloca(I32, nullptr, "mirage.seed");
          EB.CreateAlignedStore(ConstantInt::get(I32, 42), VolatileSeed, Align(4), /*isVolatile=*/true);
          Value *V = EB.CreateAlignedLoad(I32, VolatileSeed, Align(4), /*isVolatile=*/true, "mirage.v");
          Value *VPlus1 = EB.CreateAdd(V, ConstantInt::get(I32, 1), "mirage.vp1");
          Value *Prod = EB.CreateMul(V, VPlus1, "mirage.prod");
          Value *Parity = EB.CreateAnd(Prod, ConstantInt::get(I32, 1), "mirage.parity");
          Value *AlwaysTrue = EB.CreateICmpEQ(Parity, ConstantInt::get(I32, 0), "mirage.opaque");
          EB.CreateCondBr(AlwaysTrue, RealBody, DecoyBB);

          IRBuilder<> DB(DecoyBB);
          Value *DecoyMix = DB.CreateXor(V, ConstantInt::get(I32, 0x5A5A5A5A), "mirage.decoy_mix");
          DB.CreateAlignedStore(DecoyMix, VolatileSeed, Align(4), /*isVolatile=*/true);
          Value *DecoyParity = DB.CreateAnd(DecoyMix, ConstantInt::get(I32, 1), "mirage.dpar");
          Value *DecoyCond = DB.CreateICmpEQ(DecoyParity, ConstantInt::get(I32, 0), "mirage.dcond");
          DB.CreateCondBr(DecoyCond, DecoyTrap, RealBody);

          IRBuilder<> DT_B(DecoyTrap);
          Value *DecoyTrapVal = DT_B.CreateAdd(DecoyMix, ConstantInt::get(I32, 0x13579BDF), "mirage.dtrap");
          DT_B.CreateAlignedStore(DecoyTrapVal, VolatileSeed, Align(4), /*isVolatile=*/true);
          DT_B.CreateBr(RealBody);

          opaquePredicates++;
        }
      }

      // 2. Entry-hoisted constant blinding for non-trivial 32/64-bit integer literals.
      // Static alloca goes at Entry.begin(); mask load & blinded shares go at FirstNonAlloca
      // so every user instruction in Entry (split or unsplit) and all successors are dominated.
      // Skip hot-loop callees in balanced/selective mode so volatile stack spills don't execute O(N) times per call.
      auto FirstNonAllocaIt = Entry.getFirstNonPHIOrDbgOrAlloca();
      if (blindConstants && selectiveMode && fnIsHotCallee) {
        skippedHotLoopOps++;
      } else if (blindConstants && FirstNonAllocaIt != Entry.end() && !isa<LandingPadInst>(&*FirstNonAllocaIt)) {
        std::vector<std::pair<Instruction *, unsigned>> blindTargets;
        for (BasicBlock &BB : F) {
          if (BB.getName().starts_with("mirage.decoy"))
            continue;
          for (Instruction &I : BB) {
            if (I.getName().starts_with("mirage."))
              continue;
            if (auto *BinOp = dyn_cast<BinaryOperator>(&I)) {
              unsigned opCount = BinOp->isShift() ? 1u : 2u;
              for (unsigned opIdx = 0; opIdx < opCount; opIdx++) {
                if (auto *CI = dyn_cast<ConstantInt>(BinOp->getOperand(opIdx))) {
                  unsigned bw = CI->getBitWidth();
                  if ((bw == 32 || bw == 64) && CI->getValue().abs().ugt(4095u)) {
                    blindTargets.emplace_back(BinOp, opIdx);
                  }
                }
              }
            } else if (auto *IC = dyn_cast<ICmpInst>(&I)) {
              for (unsigned opIdx = 0; opIdx < 2; opIdx++) {
                if (auto *CI = dyn_cast<ConstantInt>(IC->getOperand(opIdx))) {
                  unsigned bw = CI->getBitWidth();
                  if ((bw == 32 || bw == 64) && CI->getValue().abs().ugt(4095u)) {
                    blindTargets.emplace_back(IC, opIdx);
                  }
                }
              }
            } else if (auto *SI = dyn_cast<StoreInst>(&I)) {
              if (!SI->isVolatile()) {
                if (auto *CI = dyn_cast<ConstantInt>(SI->getValueOperand())) {
                  unsigned bw = CI->getBitWidth();
                  if ((bw == 32 || bw == 64) && CI->getValue().abs().ugt(4095u)) {
                    blindTargets.emplace_back(SI, 0);
                  }
                }
              }
            } else if (auto *Sel = dyn_cast<SelectInst>(&I)) {
              for (unsigned opIdx = 1; opIdx <= 2; opIdx++) {
                if (auto *CI = dyn_cast<ConstantInt>(Sel->getOperand(opIdx))) {
                  unsigned bw = CI->getBitWidth();
                  if ((bw == 32 || bw == 64) && CI->getValue().abs().ugt(4095u)) {
                    blindTargets.emplace_back(Sel, opIdx);
                  }
                }
              }
            } else if (auto *PN = dyn_cast<PHINode>(&I)) {
              for (unsigned opIdx = 0; opIdx < PN->getNumIncomingValues(); opIdx++) {
                if (auto *CI = dyn_cast<ConstantInt>(PN->getIncomingValue(opIdx))) {
                  unsigned bw = CI->getBitWidth();
                  if ((bw == 32 || bw == 64) && CI->getValue().abs().ugt(4095u)) {
                    blindTargets.emplace_back(PN, opIdx);
                  }
                }
              }
            } else if (auto *CB_I = dyn_cast<CallBase>(&I)) {
              Function *Callee = CB_I->getCalledFunction();
              if (Callee && !Callee->isIntrinsic() && !Callee->isVarArg()) {
                for (unsigned opIdx = 0; opIdx < CB_I->arg_size(); opIdx++) {
                  if (auto *CI = dyn_cast<ConstantInt>(CB_I->getArgOperand(opIdx))) {
                    unsigned bw = CI->getBitWidth();
                    if ((bw == 32 || bw == 64) && CI->getValue().abs().ugt(4095u)) {
                      blindTargets.emplace_back(CB_I, opIdx);
                    }
                  }
                }
              }
            }
          }
        }

        if (!blindTargets.empty()) {
          // Two-share build-seeded XOR blinding; defends against static literal/disasm scanning only,
          // NOT dynamic tainting or symbolic execution.
          uint64_t maskA = (buildSeed ^ (static_cast<uint64_t>(fnIndex) * 0x9E3779B97F4A7C15ULL)) | 1ULL;
          uint64_t maskB = ((buildSeed * 0xBF58476D1CE4E5B9ULL) ^ 0x94D049BB133111EBULL ^ static_cast<uint64_t>(fnIndex)) | 1ULL;
          Type *I64 = Type::getInt64Ty(M.getContext());
          IRBuilder<> AB(&*Entry.begin());
          AllocaInst *MaskSlotA = AB.CreateAlloca(I64, nullptr, "mirage.cmask_a");
          AllocaInst *MaskSlotB = AB.CreateAlloca(I64, nullptr, "mirage.cmask_b");
          IRBuilder<> CB(&*FirstNonAllocaIt);
          CB.CreateAlignedStore(ConstantInt::get(I64, maskA), MaskSlotA, Align(8), /*isVolatile=*/true);
          CB.CreateAlignedStore(ConstantInt::get(I64, maskB), MaskSlotB, Align(8), /*isVolatile=*/true);
          Value *MaskA64 = CB.CreateAlignedLoad(I64, MaskSlotA, Align(8), /*isVolatile=*/true, "mirage.maskva");
          Value *MaskB64 = CB.CreateAlignedLoad(I64, MaskSlotB, Align(8), /*isVolatile=*/true, "mirage.maskvb");
          Value *MaskA32 = CB.CreateTrunc(MaskA64, Type::getInt32Ty(M.getContext()), "mirage.mask32a");
          Value *MaskB32 = CB.CreateTrunc(MaskB64, Type::getInt32Ty(M.getContext()), "mirage.mask32b");

          std::map<std::pair<unsigned, uint64_t>, Value *> shareCache;
          for (auto &[InstPtr, opIdx] : blindTargets) {
            auto *CI = cast<ConstantInt>(InstPtr->getOperand(opIdx));
            unsigned bw = CI->getBitWidth();
            uint64_t uval = CI->getZExtValue();
            auto key = std::make_pair(bw, uval);
            Value *&cached = shareCache[key];
            if (!cached) {
              uint64_t effA = (bw == 32) ? (maskA & 0xFFFFFFFFULL) : maskA;
              uint64_t effB = (bw == 32) ? (maskB & 0xFFFFFFFFULL) : maskB;
              Constant *ShareConst = ConstantInt::get(CI->getType(), uval ^ effA ^ effB);
              Value *UseA = (bw == 32) ? MaskA32 : MaskA64;
              Value *UseB = (bw == 32) ? MaskB32 : MaskB64;
              Value *Step1 = CB.CreateXor(ShareConst, UseA, "mirage.blind_s1");
              cached = CB.CreateXor(Step1, UseB, "mirage.blindc");
            }
            InstPtr->setOperand(opIdx, cached);
            constantBlinds++;
          }
        }
      }

      // 3. Collect MBA rewrite candidates (skipping MiragePass synthetic decoy/setup blocks & hot loops in balanced mode).
      DominatorTree DT2(F);
      LoopInfo LI2;
      LI2.analyze(DT2);

      std::vector<BinaryOperator *> addOps;
      std::vector<BinaryOperator *> subOps;
      std::vector<BinaryOperator *> xorOps;

      for (BasicBlock &BB : F) {
        if (BB.getName().starts_with("mirage.decoy"))
          continue;
        bool inLoop = LI2.getLoopDepth(&BB) > 0;
        for (Instruction &I : BB) {
          if (I.getName().starts_with("mirage."))
            continue;
          auto *BinOp = dyn_cast<BinaryOperator>(&I);
          if (!BinOp || !BinOp->getType()->isIntegerTy())
            continue;
          unsigned bw = BinOp->getType()->getIntegerBitWidth();
          if (bw < 8 || bw > 64)
            continue;
          if (selectiveMode && (inLoop || fnIsHotCallee)) {
            skippedHotLoopOps++;
            continue;
          }
          if (BinOp->getOpcode() == Instruction::Add)
            addOps.push_back(BinOp);
          else if (BinOp->getOpcode() == Instruction::Sub)
            subOps.push_back(BinOp);
          else if (BinOp->getOpcode() == Instruction::Xor)
            xorOps.push_back(BinOp);
        }
      }

      // Apply MBA identity: a + b == (a ^ b) + ((a & b) << 1).
      // Poison safety: nsw/nuw are intentionally omitted on intermediate shl/add so
      // bit-slices with MSB set never trigger spurious poison when inputs don't wrap.
      for (BinaryOperator *Add : addOps) {
        if (mbaRewrites >= globalMbaBudget)
          break;
        IRBuilder<> B(Add);
        Value *A = Add->getOperand(0);
        Value *C = Add->getOperand(1);
        Value *XorVal = B.CreateXor(A, C, "mirage.xor");
        Value *AndVal = B.CreateAnd(A, C, "mirage.and");
        Value *Shifted = B.CreateShl(AndVal, ConstantInt::get(Add->getType(), 1), "mirage.shl", /*HasNUW=*/false, /*HasNSW=*/false);
        Value *Repl = B.CreateAdd(XorVal, Shifted, "mirage.mba_add", /*HasNUW=*/false, /*HasNSW=*/false);
        Add->replaceAllUsesWith(Repl);
        Add->eraseFromParent();
        mbaRewrites++;
      }

      // Apply MBA identity: a - b == (a & ~b) - (~a & b)
      for (BinaryOperator *Sub : subOps) {
        if (mbaRewrites >= globalMbaBudget)
          break;
        IRBuilder<> B(Sub);
        Value *A = Sub->getOperand(0);
        Value *C = Sub->getOperand(1);
        Value *NotA = B.CreateNot(A, "mirage.nota");
        Value *NotC = B.CreateNot(C, "mirage.notc");
        Value *Lhs = B.CreateAnd(A, NotC, "mirage.and_nc");
        Value *Rhs = B.CreateAnd(NotA, C, "mirage.na_and_c");
        Value *Repl = B.CreateSub(Lhs, Rhs, "mirage.mba_sub", /*HasNUW=*/false, /*HasNSW=*/false);
        Sub->replaceAllUsesWith(Repl);
        Sub->eraseFromParent();
        mbaRewrites++;
      }

      // Apply MBA identity: a ^ b == (a | b) - (a & b)
      for (BinaryOperator *Xor : xorOps) {
        if (mbaRewrites >= globalMbaBudget)
          break;
        IRBuilder<> B(Xor);
        Value *A = Xor->getOperand(0);
        Value *C = Xor->getOperand(1);
        Value *OrVal = B.CreateOr(A, C, "mirage.or");
        Value *AndVal = B.CreateAnd(A, C, "mirage.and");
        Value *Repl = B.CreateSub(OrVal, AndVal, "mirage.mba_xor");
        Xor->replaceAllUsesWith(Repl);
        Xor->eraseFromParent();
        mbaRewrites++;
      }
    }

    IRStats after = collectModuleStats(M);

    std::string reportJson =
        "{\"module\":\"" + M.getName().str() + "\"," +
        "\"profile\":\"" + profile + "\"," +
        "\"budget\":" + std::to_string(globalMbaBudget) + "," +
        "\"skipped_hot_loop_ops\":" + std::to_string(skippedHotLoopOps) + "," +
        "\"before\":{\"functions\":" + std::to_string(before.functions) +
        ",\"basic_blocks\":" + std::to_string(before.basicBlocks) +
        ",\"instructions\":" + std::to_string(before.instructions) +
        ",\"branches\":" + std::to_string(before.branches) + "}," +
        "\"after\":{\"functions\":" + std::to_string(after.functions) +
        ",\"basic_blocks\":" + std::to_string(after.basicBlocks) +
        ",\"instructions\":" + std::to_string(after.instructions) +
        ",\"branches\":" + std::to_string(after.branches) + "}," +
        "\"transforms\":{\"mba_rewrites\":" + std::to_string(mbaRewrites) +
        ",\"opaque_predicates\":" + std::to_string(opaquePredicates) +
        ",\"constant_blinds\":" + std::to_string(constantBlinds) + "}}";

    if (const char *reportPath = std::getenv("MIRAGE_REPORT_PATH")) {
      std::ofstream out(reportPath, std::ios::app);
      if (out.is_open()) {
        out << reportJson << "\n";
      }
    } else if (std::getenv("MIRAGE_VERBOSE")) {
      errs() << "[MirageCC] " << reportJson << "\n";
    }

    return PreservedAnalyses::none();
  }
};

} // namespace

extern "C" ::llvm::PassPluginLibraryInfo LLVM_ATTRIBUTE_WEAK
llvmGetPassPluginInfo() {
  return {
      LLVM_PLUGIN_API_VERSION,
      "MirageCC",
      "0.1.0",
      [](PassBuilder &PB) {
        PB.registerPipelineParsingCallback(
            [](StringRef Name, ModulePassManager &MPM,
               ArrayRef<PassBuilder::PipelineElement>) {
              if (Name == "mirage-cc") {
                MPM.addPass(MirageCCPass());
                return true;
              }
              return false;
            });
        PB.registerOptimizerLastEPCallback(
            [](ModulePassManager &MPM, OptimizationLevel, ThinOrFullLTOPhase) {
              MPM.addPass(MirageCCPass());
            });
      }};
}
