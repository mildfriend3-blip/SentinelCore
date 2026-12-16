// MirageCC: Semantics-preserving LLVM New Pass Manager plugin for code resilience research.
// Applies Mixed Boolean-Arithmetic (MBA) rewrites and algebraic opaque predicates,
// and emits pre/post IR complexity metrics.

#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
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

    for (Function &F : M) {
      if (F.isDeclaration())
        continue;
      if (F.getName().starts_with("__mirage_"))
        continue;

      std::vector<BinaryOperator *> addOps;
      std::vector<BinaryOperator *> subOps;
      std::vector<BinaryOperator *> xorOps;

      for (BasicBlock &BB : F) {
        for (Instruction &I : BB) {
          auto *BinOp = dyn_cast<BinaryOperator>(&I);
          if (!BinOp || !BinOp->getType()->isIntegerTy())
            continue;
          unsigned bw = BinOp->getType()->getIntegerBitWidth();
          if (bw < 8 || bw > 64)
            continue;
          if (BinOp->getOpcode() == Instruction::Add)
            addOps.push_back(BinOp);
          else if (BinOp->getOpcode() == Instruction::Sub)
            subOps.push_back(BinOp);
          else if (BinOp->getOpcode() == Instruction::Xor)
            xorOps.push_back(BinOp);
        }
      }

      // Apply MBA identity: a + b == (a ^ b) + ((a & b) << 1)
      // Bound rewrites per function to keep code size overhead predictable.
      const unsigned maxMbaPerFn = 24;
      for (BinaryOperator *Add : addOps) {
        if (mbaRewrites >= maxMbaPerFn * 8)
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
        if (mbaRewrites >= maxMbaPerFn * 8)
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
        if (mbaRewrites >= maxMbaPerFn * 8)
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

      // Insert an algebraic opaque predicate at entry of eligible functions:
      // Let v be an integer arg (or 32-bit stack load). ((v * (v + 1)) & 1) == 0 is always true.
      if (F.size() >= 1 && F.getEntryBlock().getFirstInsertionPt() != F.getEntryBlock().end()) {
        BasicBlock &Entry = F.getEntryBlock();
        auto SplitIt = Entry.getFirstNonPHIOrDbgOrAlloca();
        if (SplitIt != Entry.end() && !isa<LandingPadInst>(&*SplitIt)) {
          Instruction *SplitPt = &*SplitIt;
          BasicBlock *RealBody = Entry.splitBasicBlock(SplitPt, "mirage.real");
          BasicBlock *DecoyBB = BasicBlock::Create(M.getContext(), "mirage.decoy", &F);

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

          // Decoy block loops back harmlessly to RealBody (never executed at runtime).
          IRBuilder<> DB(DecoyBB);
          DB.CreateBr(RealBody);
          opaquePredicates++;
        }
      }
    }

    IRStats after = collectModuleStats(M);

    std::string reportJson =
        "{\"module\":\"" + M.getName().str() + "\"," +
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
