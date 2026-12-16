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
    unsigned skippedHotLoopOps = 0;

    std::string profile = "full";
    if (const char *envProf = std::getenv("MIRAGE_PROFILE")) {
      profile = envProf;
    }
    const bool selectiveMode = (profile == "balanced" || profile == "selective" || profile == "low-overhead");
    unsigned globalMbaBudget = selectiveMode ? 32u : 192u;
    if (const char *envBudget = std::getenv("MIRAGE_MBA_BUDGET")) {
      int parsed = std::atoi(envBudget);
      if (parsed >= 0) {
        globalMbaBudget = static_cast<unsigned>(parsed);
      }
    }

    // Inter-procedural hot-callee detection: functions called from inside any natural loop.
    std::set<const Function *> calledInLoop;
    for (Function &F : M) {
      if (F.isDeclaration() || F.empty())
        continue;
      DominatorTree DT(F);
      LoopInfo LI;
      LI.analyze(DT);
      for (BasicBlock &BB : F) {
        if (LI.getLoopDepth(&BB) == 0)
          continue;
        for (Instruction &I : BB) {
          if (auto *CB = dyn_cast<CallBase>(&I)) {
            if (Function *Callee = CB->getCalledFunction()) {
              calledInLoop.insert(Callee);
            }
          }
        }
      }
    }

    for (Function &F : M) {
      if (F.isDeclaration() || F.empty())
        continue;
      if (F.getName().starts_with("__mirage_"))
        continue;

      DominatorTree DT(F);
      LoopInfo LI;
      LI.analyze(DT);
      const bool fnIsHotCallee = calledInLoop.count(&F) > 0;

      std::vector<BinaryOperator *> addOps;
      std::vector<BinaryOperator *> subOps;
      std::vector<BinaryOperator *> xorOps;

      for (BasicBlock &BB : F) {
        bool inLoop = LI.getLoopDepth(&BB) > 0;
        for (Instruction &I : BB) {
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

      // Apply MBA identity: a + b == (a ^ b) + ((a & b) << 1)
      // Bound total rewrites via configurable budget.
      for (BinaryOperator *Add : addOps) {
        if (mbaRewrites >= globalMbaBudget)
          break;
        IRBuilder<> B(Add);
        Value *A = Add->getOperand(0);
        Value *C = Add->getOperand(1);
        Value *XorVal = B.CreateXor(A, C, "mirage.xor");
        Value *AndVal = B.CreateAnd(A, C, "mirage.and");
        Value *Shifted = B.CreateShl(AndVal, ConstantInt::get(Add->getType(), 1), "mirage.shl");
        Value *Repl = B.CreateAdd(XorVal, Shifted, "mirage.mba_add");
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
        Value *Repl = B.CreateSub(Lhs, Rhs, "mirage.mba_sub");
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

      // Insert an opaque diamond at entry of non-hot-loop functions (or all functions in full mode).
      // DecoyBB includes a volatile side-effect on an unreachable local slot so backend
      // BranchFolding cannot collapse the CFG block back into RealBody.
      if (!(selectiveMode && fnIsHotCallee) &&
          F.size() >= 1 && F.getEntryBlock().getFirstInsertionPt() != F.getEntryBlock().end()) {
        BasicBlock &Entry = F.getEntryBlock();
        auto SplitIt = Entry.getFirstNonPHIOrDbgOrAlloca();
        if (SplitIt != Entry.end() && !isa<LandingPadInst>(&*SplitIt)) {
          Instruction *SplitPt = &*SplitIt;
          BasicBlock *RealBody = Entry.splitBasicBlock(SplitPt, "mirage.real");
          BasicBlock *DecoyBB = BasicBlock::Create(M.getContext(), "mirage.decoy", &F);
          BasicBlock *DecoyTrap = BasicBlock::Create(M.getContext(), "mirage.decoy.sub", &F);

          // Remove the unconditional branch added by splitBasicBlock and replace with conditional.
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

          // Unreachable decoy diamond with volatile perturbation so machine CFG preserves blocks & edges.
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
        ",\"opaque_predicates\":" + std::to_string(opaquePredicates) + "}}";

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
