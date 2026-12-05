//===--- rbc-ld.cpp - Direct LLVM IR -> Runner SubOS RBC64 Emitter/Linker -===//
//
// Links LLVM Bitcode (.o/.bc/.ll/.a) produced by `clang --target=rbc64-runner`
// and emits native Runner SubOS `.ran` / `.ldl` bytecode directly without WASM.
//
//===----------------------------------------------------------------------===//

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringMap.h"
#include "llvm/Bitcode/BitcodeReader.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Operator.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/Linker/Linker.h"
#include "llvm/Object/Archive.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/InitLLVM.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

using namespace llvm;

namespace {

// ============================================================================
// RBC Binary Format & Opcodes (matches RunnerBytecode.h byte-for-byte)
// ============================================================================
static constexpr uint32_t kMagicRan      = 0x004E4152u; // "RAN\0"
static constexpr uint32_t kMagicLdl      = 0x004C444Cu; // "LDL\0"
static constexpr uint16_t kVersionMajor  = 1;
static constexpr uint16_t kVersionMinor  = 0;
static constexpr uint32_t kNoEntryIndex  = 0xFFFFFFFFu;
static constexpr uint32_t kRsrcMagic     = 0x43525352u; // "RSRC"
static constexpr uint32_t kAbiMagic      = 0x49424152u; // "RABI"
static constexpr uint32_t kFlagHasRsrc   = 1u << 9;
static constexpr uint32_t kPermDefault   = 0x0000000Fu; // Console|System|Vfs|Net default sandbox
static constexpr uint32_t kPageSize      = 65536u;

enum RbcOp : uint8_t {
  OP_Nop               = 0x00,
  OP_Mov               = 0x01,
  OP_LoadImm16         = 0x02,
  OP_LoadConst         = 0x03,
  OP_AddI64            = 0x10,
  OP_SubI64            = 0x11,
  OP_MulI64            = 0x12,
  OP_SDivI64           = 0x13,
  OP_UDivI64           = 0x14,
  OP_SRemI64           = 0x15,
  OP_URemI64           = 0x16,
  OP_NegI64            = 0x17,
  OP_FAddF64           = 0x20,
  OP_FSubF64           = 0x21,
  OP_FMulF64           = 0x22,
  OP_FDivF64           = 0x23,
  OP_FNegF64           = 0x24,
  OP_And               = 0x30,
  OP_Or                = 0x31,
  OP_Xor               = 0x32,
  OP_Not               = 0x33,
  OP_Shl               = 0x34,
  OP_ShrS              = 0x35,
  OP_ShrU              = 0x36,
  OP_ICmpEq            = 0x40,
  OP_ICmpNe            = 0x41,
  OP_ICmpSLt           = 0x42,
  OP_ICmpSLe           = 0x43,
  OP_ICmpULt           = 0x44,
  OP_ICmpULe           = 0x45,
  OP_FCmpEq            = 0x46,
  OP_FCmpLt            = 0x47,
  OP_FCmpLe            = 0x48,
  OP_SExt32To64        = 0x50,
  OP_ZExt32To64        = 0x51,
  OP_Trunc64To32       = 0x52,
  OP_SIToF64           = 0x53,
  OP_UIToF64           = 0x54,
  OP_F64ToSISat        = 0x55,
  OP_F64ToUISat        = 0x56,
  OP_Fence             = 0x73,
  OP_Jmp               = 0x80,
  OP_BrTrue            = 0x81,
  OP_BrFalse           = 0x82,
  OP_PushArg           = 0x83,
  OP_Call              = 0x84,
  OP_CallImport        = 0x85,
  OP_Ret               = 0x86,
  OP_RetVoid           = 0x87,
  OP_Trap              = 0x89,
  OP_MemLoad8U         = 0xA0,
  OP_MemLoad8S         = 0xA1,
  OP_MemLoad16U        = 0xA2,
  OP_MemLoad16S        = 0xA3,
  OP_MemLoad32U        = 0xA4,
  OP_MemLoad32S        = 0xA5,
  OP_MemLoad64         = 0xA6,
  OP_MemStore8         = 0xA7,
  OP_MemStore16        = 0xA8,
  OP_MemStore32        = 0xA9,
  OP_MemStore64        = 0xAA,
  OP_MemCopy           = 0xAD,
  OP_MemSet            = 0xAE,
  OP_SExt8To64         = 0xB0,
  OP_SExt16To64        = 0xB1,
  OP_Clz64             = 0xB2,
  OP_Ctz64             = 0xB3,
  OP_Popcnt64          = 0xB4,
  OP_Clz32             = 0xB5,
  OP_Ctz32             = 0xB6,
  OP_Popcnt32          = 0xB7,
  OP_Select            = 0xBC,
  OP_AtomicCas64       = 0xBD,
  OP_AtomicCas32       = 0xBE,
  OP_AtomicAdd32       = 0xBF,
  OP_FAddF32           = 0xC0,
  OP_FSubF32           = 0xC1,
  OP_FMulF32           = 0xC2,
  OP_FDivF32           = 0xC3,
  OP_FNegF32           = 0xC4,
  OP_FCmpEqF32         = 0xC7,
  OP_FCmpLtF32         = 0xC8,
  OP_FCmpLeF32         = 0xC9,
  OP_F32ToF64          = 0xCA,
  OP_F64ToF32          = 0xCB,
  OP_SIToF32           = 0xCC,
  OP_UIToF32           = 0xCD,
  OP_F32ToSISat        = 0xCE,
  OP_F32ToUISat        = 0xCF,
  OP_LoadGlobal        = 0xE0,
  OP_StoreGlobal       = 0xE1,
  OP_CallTableIndirect = 0xE2,
  OP_Shl32             = 0xE3,
  OP_ShrS32            = 0xE4,
  OP_ShrU32            = 0xE5,
  OP_SDivI32           = 0xE6,
  OP_UDivI32           = 0xE7,
  OP_SRemI32           = 0xE8,
  OP_URemI32           = 0xE9,
};

struct RbcInst {
  uint8_t op, dst, a, b;
  static RbcInst RRR(uint8_t op, uint8_t d, uint8_t a, uint8_t b = 0) {
    return {op, d, a, b};
  }
  static RbcInst RI16(uint8_t op, uint8_t d, uint16_t imm) {
    return {op, d, static_cast<uint8_t>(imm & 0xFFu),
            static_cast<uint8_t>((imm >> 8) & 0xFFu)};
  }
};

#pragma pack(push, 1)
struct RbcHeader {
  uint32_t magic;
  uint16_t versionMajor;
  uint16_t versionMinor;
  uint32_t flags;
  uint32_t requiredPermissions;
  uint32_t entryFunctionIndex;
  uint32_t typeCount;
  uint32_t fieldCount;
  uint32_t importCount;
  uint32_t functionCount;
  uint32_t constantCount;
  uint32_t instructionCount;
  uint32_t stringTableSize;
  uint32_t certOffset;
  uint32_t certSize;
  uint64_t contentHash;
};
struct RbcRsrcHeader {
  uint32_t magic;
  uint16_t version;
  uint16_t reserved;
  uint32_t entryCount;
  uint32_t totalSize;
};
struct RbcRsrcEntry {
  uint32_t nameOffset;
  uint32_t nameLength;
  uint32_t dataOffset;
  uint32_t dataSize;
  uint32_t flags;
  uint32_t reserved;
};
#pragma pack(pop)

struct RbcImportDesc {
  uint32_t moduleStrOffset;
  uint32_t symbolStrOffset;
  uint32_t requiredPermission;
  uint16_t paramCount;
  uint16_t reserved;
};

struct RbcFuncDesc {
  uint32_t nameStrOffset;
  uint32_t firstInstruction;
  uint32_t instructionCount;
  uint8_t  paramCount;
  uint8_t  registerCount;
  uint8_t  isPublicExport;
  uint8_t  reserved;
};

struct RbcConstDesc {
  uint8_t  kind;
  uint8_t  reserved[7];
  uint64_t rawValue;
};

// Exact wyhash64 matching RunnerStringView.h::Hash()
static uint64_t ComputeWyhash64(const uint8_t *p, size_t len) {
  uint64_t seed = 0xa0761d6478bd642fULL;
  uint64_t a = 0, b = 0;
  if (len <= 16) {
    if (len >= 4) {
      a = (uint64_t(p[0]) << 24) | (uint64_t(p[1]) << 16) |
          (uint64_t(p[2]) << 8) | p[3];
      b = (uint64_t(p[len - 4]) << 24) | (uint64_t(p[len - 3]) << 16) |
          (uint64_t(p[len - 2]) << 8) | p[len - 1];
    } else if (len > 0) {
      a = (uint64_t(p[0]) << 16) | (uint64_t(p[len >> 1]) << 8) | p[len - 1];
    }
  } else {
    size_t i = len;
    while (i > 16) {
      uint64_t v1 = 0, v2 = 0;
      std::memcpy(&v1, p, 8);
      std::memcpy(&v2, p + 8, 8);
      seed ^= v1 * 0xa0761d6478bd642fULL;
      seed = (seed << 31) | (seed >> 33);
      seed ^= v2 * 0xe7037ed1a0b428dbULL;
      p += 16;
      i -= 16;
    }
    p += (i - 16);
    std::memcpy(&a, p, 8);
    std::memcpy(&b, p + 8, 8);
  }
  a ^= 0xa0761d6478bd642fULL ^ uint64_t(len);
  b ^= seed;
  uint64_t res = (a ^ b) * 0x2d358dccaa6c78a5ULL;
  return res ^ (res >> 32);
}

struct RbcBuilder {
  bool isLdl = false;
  uint32_t entryFunc = kNoEntryIndex;
  uint32_t initialPages = 2;
  uint32_t spGlobalIdx = 0;
  std::vector<int64_t> globals;
  std::vector<uint32_t> indirectTable;
  std::vector<uint8_t> dataSegBytes;
  uint32_t dataSegOffset = kPageSize;
  std::vector<RbcImportDesc> imports;
  std::vector<RbcFuncDesc> funcs;
  std::vector<RbcConstDesc> consts;
  std::vector<RbcInst> insts;
  std::string strtab;
  StringMap<uint32_t> strCache;
  DenseMap<int64_t, uint16_t> intConstCache;

  RbcBuilder() { strtab.push_back('\0'); }

  uint32_t Intern(StringRef s) {
    auto it = strCache.find(s);
    if (it != strCache.end()) return it->second;
    uint32_t off = static_cast<uint32_t>(strtab.size());
    strtab.append(s.data(), s.size());
    strtab.push_back('\0');
    strCache[s] = off;
    return off;
  }

  uint16_t AddIntConst(int64_t v) {
    auto it = intConstCache.find(v);
    if (it != intConstCache.end()) return it->second;
    uint16_t idx = static_cast<uint16_t>(consts.size());
    RbcConstDesc c{};
    c.kind = 1; // Int64
    c.rawValue = static_cast<uint64_t>(v);
    consts.push_back(c);
    intConstCache[v] = idx;
    return idx;
  }

  uint16_t AddImport(StringRef mod, StringRef sym, uint16_t nParams) {
    uint16_t idx = static_cast<uint16_t>(imports.size());
    RbcImportDesc d{};
    d.moduleStrOffset = Intern(mod);
    d.symbolStrOffset = Intern(sym);
    d.requiredPermission = 0;
    d.paramCount = nParams;
    imports.push_back(d);
    return idx;
  }

  static void Append(std::vector<uint8_t> &out, const void *p, size_t n) {
    const uint8_t *b = static_cast<const uint8_t *>(p);
    out.insert(out.end(), b, b + n);
  }

  std::vector<uint8_t> Serialize() const {
    // Build __rbc.abi v2 blob
    std::vector<uint8_t> abi;
    uint32_t abiMagic = kAbiMagic, abiVer = 2, abiFlags = isLdl ? 1u : 0u;
    uint32_t startIdx = kNoEntryIndex, memBaseG = kNoEntryIndex, tblBaseG = kNoEntryIndex;
    uint32_t gCnt = static_cast<uint32_t>(globals.size());
    uint32_t tCnt = static_cast<uint32_t>(indirectTable.size());
    uint32_t sCnt = dataSegBytes.empty() ? 0u : 1u;
    Append(abi, &abiMagic, 4);
    Append(abi, &abiVer, 4);
    Append(abi, &abiFlags, 4);
    Append(abi, &initialPages, 4);
    Append(abi, &startIdx, 4);
    Append(abi, &memBaseG, 4);
    Append(abi, &tblBaseG, 4);
    Append(abi, &spGlobalIdx, 4);
    Append(abi, &gCnt, 4);
    Append(abi, &tCnt, 4);
    Append(abi, &sCnt, 4);
    if (gCnt > 0) Append(abi, globals.data(), gCnt * sizeof(int64_t));
    if (tCnt > 0) Append(abi, indirectTable.data(), tCnt * sizeof(uint32_t));
    if (sCnt > 0) {
      uint32_t sLen = static_cast<uint32_t>(dataSegBytes.size());
      Append(abi, &dataSegOffset, 4);
      Append(abi, &sLen, 4);
      Append(abi, dataSegBytes.data(), sLen);
    }

    static constexpr const char kAbiName[] = "__rbc.abi";
    static constexpr uint32_t kAbiNameLen = 9;
    uint32_t rsrcTotal = sizeof(RbcRsrcHeader) + sizeof(RbcRsrcEntry) +
                         (kAbiNameLen + 1) + static_cast<uint32_t>(abi.size());

    RbcHeader hdr{};
    hdr.magic = isLdl ? kMagicLdl : kMagicRan;
    hdr.versionMajor = kVersionMajor;
    hdr.versionMinor = kVersionMinor;
    hdr.flags = (isLdl ? 2u : 1u) | kFlagHasRsrc;
    hdr.requiredPermissions = kPermDefault;
    hdr.entryFunctionIndex = isLdl ? kNoEntryIndex : entryFunc;
    hdr.importCount = static_cast<uint32_t>(imports.size());
    hdr.functionCount = static_cast<uint32_t>(funcs.size());
    hdr.constantCount = static_cast<uint32_t>(consts.size());
    hdr.instructionCount = static_cast<uint32_t>(insts.size());
    hdr.stringTableSize = static_cast<uint32_t>(strtab.size());

    std::vector<uint8_t> out;
    Append(out, &hdr, sizeof(hdr));
    if (!imports.empty()) Append(out, imports.data(), imports.size() * sizeof(RbcImportDesc));
    if (!funcs.empty()) Append(out, funcs.data(), funcs.size() * sizeof(RbcFuncDesc));
    if (!consts.empty()) Append(out, consts.data(), consts.size() * sizeof(RbcConstDesc));
    if (!insts.empty()) Append(out, insts.data(), insts.size() * sizeof(RbcInst));
    Append(out, strtab.data(), strtab.size());

    RbcRsrcHeader rh{kRsrcMagic, 1, 0, 1, rsrcTotal};
    RbcRsrcEntry re{};
    re.nameOffset = sizeof(RbcRsrcHeader) + sizeof(RbcRsrcEntry);
    re.nameLength = kAbiNameLen;
    re.dataOffset = re.nameOffset + kAbiNameLen + 1;
    re.dataSize = static_cast<uint32_t>(abi.size());
    Append(out, &rh, sizeof(rh));
    Append(out, &re, sizeof(re));
    Append(out, kAbiName, kAbiNameLen + 1);
    Append(out, abi.data(), abi.size());

    uint64_t hash = ComputeWyhash64(out.data() + sizeof(RbcHeader),
                                    out.size() - sizeof(RbcHeader));
    std::memcpy(out.data() + offsetof(RbcHeader, contentHash), &hash, 8);
    return out;
  }
};

// ============================================================================
// Direct LLVM IR -> RBC64 Lowerer
// ============================================================================
struct ModuleEmitter {
  Module &M;
  const DataLayout &DL;
  RbcBuilder &B;
  StringRef DefaultImportMod;

  DenseMap<const Function *, uint32_t> FuncIdx;
  DenseMap<const Function *, uint16_t> ImportIdx;
  DenseMap<const Function *, uint32_t> IndirectSlot;
  DenseMap<const GlobalVariable *, uint64_t> GlobalAddr;

  ModuleEmitter(Module &Mod, RbcBuilder &Bld, StringRef DefMod)
      : M(Mod), DL(Mod.getDataLayout()), B(Bld), DefaultImportMod(DefMod) {}

  uint32_t GetIndirectSlot(const Function *F) {
    auto it = IndirectSlot.find(F);
    if (it != IndirectSlot.end()) return it->second;
    if (B.indirectTable.empty()) B.indirectTable.push_back(kNoEntryIndex); // slot 0 = NULL
    uint32_t slot = static_cast<uint32_t>(B.indirectTable.size());
    uint32_t fIdx = FuncIdx.count(F) ? FuncIdx[F] : kNoEntryIndex;
    B.indirectTable.push_back(fIdx);
    IndirectSlot[F] = slot;
    return slot;
  }

  void WriteConstantBytes(const Constant *C, uint64_t offset) {
    if (!C || isa<UndefValue>(C) || isa<ConstantAggregateZero>(C)) return;
    if (auto *CI = dyn_cast<ConstantInt>(C)) {
      uint64_t v = CI->getZExtValue();
      size_t sz = (CI->getBitWidth() + 7) / 8;
      if (sz > 8) sz = 8;
      std::memcpy(B.dataSegBytes.data() + offset, &v, sz);
    } else if (auto *CF = dyn_cast<ConstantFP>(C)) {
      if (CF->getType()->isFloatTy()) {
        float f = CF->getValueAPF().convertToFloat();
        std::memcpy(B.dataSegBytes.data() + offset, &f, 4);
      } else {
        double d = CF->getValueAPF().convertToDouble();
        std::memcpy(B.dataSegBytes.data() + offset, &d, 8);
      }
    } else if (auto *CDS = dyn_cast<ConstantDataSequential>(C)) {
      StringRef raw = CDS->getRawDataValues();
      std::memcpy(B.dataSegBytes.data() + offset, raw.data(), raw.size());
    } else if (auto *CA = dyn_cast<ConstantArray>(C)) {
      uint64_t elemSz = DL.getTypeAllocSize(CA->getType()->getElementType());
      for (unsigned i = 0; i < CA->getNumOperands(); ++i)
        WriteConstantBytes(CA->getOperand(i), offset + i * elemSz);
    } else if (auto *CS = dyn_cast<ConstantStruct>(C)) {
      const StructLayout *SL = DL.getStructLayout(CS->getType());
      for (unsigned i = 0; i < CS->getNumOperands(); ++i)
        WriteConstantBytes(CS->getOperand(i), offset + SL->getElementOffset(i));
    } else if (auto *GV = dyn_cast<GlobalVariable>(C)) {
      uint64_t addr = GlobalAddr.lookup(GV);
      std::memcpy(B.dataSegBytes.data() + offset, &addr, 8);
    } else if (auto *Fn = dyn_cast<Function>(C)) {
      uint64_t slot = GetIndirectSlot(Fn);
      std::memcpy(B.dataSegBytes.data() + offset, &slot, 8);
    } else if (auto *CE = dyn_cast<ConstantExpr>(C)) {
      uint64_t v = EvalConstExpr(CE);
      size_t sz = DL.getTypeStoreSize(CE->getType());
      if (sz > 8) sz = 8;
      std::memcpy(B.dataSegBytes.data() + offset, &v, sz);
    }
  }

  uint64_t EvalConstExpr(const Constant *C) {
    if (auto *CI = dyn_cast<ConstantInt>(C)) return CI->getZExtValue();
    if (isa<ConstantPointerNull>(C) || isa<UndefValue>(C)) return 0;
    if (auto *GV = dyn_cast<GlobalVariable>(C)) return GlobalAddr.lookup(GV);
    if (auto *Fn = dyn_cast<Function>(C)) return GetIndirectSlot(Fn);
    if (auto *CE = dyn_cast<ConstantExpr>(C)) {
      switch (CE->getOpcode()) {
      case Instruction::BitCast:
      case Instruction::PtrToInt:
      case Instruction::IntToPtr:
        return EvalConstExpr(CE->getOperand(0));
      case Instruction::GetElementPtr: {
        uint64_t base = EvalConstExpr(CE->getOperand(0));
        APInt off(64, 0);
        if (cast<GEPOperator>(CE)->accumulateConstantOffset(DL, off))
          return base + off.getZExtValue();
        return base;
      }
      default:
        return 0;
      }
    }
    return 0;
  }

  bool LowerFunction(Function &F, uint32_t outIdx) {
    // shortcut: direct SSA register assignment up to 248 regs; upgrade to linear-scan with stack spilling for huge functions
    std::vector<RbcInst> code;
    DenseMap<const Value *, uint8_t> vreg;
    uint8_t nextReg = 0;

    auto allocReg = [&]() -> uint8_t {
      if (nextReg >= 248) {
        errs() << "[rbc-ld] Error: function '" << F.getName()
               << "' exceeds 248 RBC registers\n";
        return 247;
      }
      return nextReg++;
    };

    // Reserve r0..r[paramCount-1] for parameters
    for (Argument &Arg : F.args()) vreg[&Arg] = allocReg();

    // Assign registers for all value-producing instructions & collect static allocas
    uint64_t frameSize = 0;
    DenseMap<const AllocaInst *, uint64_t> allocaOff;
    for (BasicBlock &BB : F) {
      for (Instruction &I : BB) {
        if (auto *AI = dyn_cast<AllocaInst>(&I)) {
          if (AI->isStaticAlloca()) {
            uint64_t align = std::max<uint64_t>(AI->getAlign().value(), 8);
            uint64_t elemSz = DL.getTypeAllocSize(AI->getAllocatedType());
            uint64_t cnt = 1;
            if (auto *CI = dyn_cast<ConstantInt>(AI->getArraySize()))
              cnt = CI->getZExtValue();
            frameSize = (frameSize + align - 1) & ~(align - 1);
            allocaOff[AI] = frameSize;
            frameSize += elemSz * cnt;
          }
        }
        if (!I.getType()->isVoidTy()) vreg[&I] = allocReg();
      }
    }
    frameSize = (frameSize + 15) & ~15ULL;

    // Reserve 4 scratch temporaries above SSA registers
    if (nextReg > 248) return false;
    uint8_t sc0 = nextReg, sc1 = nextReg + 1, sc2 = nextReg + 2, sc3 = nextReg + 3;
    uint8_t frameReg = frameSize ? (nextReg + 4) : 0;
    uint8_t totalRegs = frameSize ? (nextReg + 5) : (nextReg + 4);
    if (totalRegs > 254) {
      errs() << "[rbc-ld] Error: register overflow in '" << F.getName() << "'\n";
      return false;
    }

    auto emit = [&](RbcInst ins) -> uint32_t {
      uint32_t pc = static_cast<uint32_t>(code.size());
      code.push_back(ins);
      return pc;
    };

    auto emitLoadImm = [&](uint8_t dst, int64_t val) {
      if (val >= -32768LL && val <= 32767LL) {
        emit(RbcInst::RI16(OP_LoadImm16, dst, static_cast<uint16_t>(static_cast<int16_t>(val))));
      } else {
        uint16_t cIdx = B.AddIntConst(val);
        emit(RbcInst::RI16(OP_LoadConst, dst, cIdx));
      }
    };

    auto materialize = [&](const Value *V, uint8_t tmp) -> uint8_t {
      auto it = vreg.find(V);
      if (it != vreg.end()) return it->second;
      if (auto *CF = dyn_cast<ConstantFP>(V)) {
        uint64_t bits = 0;
        if (CF->getType()->isFloatTy()) {
          float f = CF->getValueAPF().convertToFloat();
          uint32_t b32 = 0;
          std::memcpy(&b32, &f, 4);
          bits = b32;
        } else {
          double d = CF->getValueAPF().convertToDouble();
          std::memcpy(&bits, &d, 8);
        }
        emitLoadImm(tmp, static_cast<int64_t>(bits));
        return tmp;
      }
      if (auto *C = dyn_cast<Constant>(V)) {
        emitLoadImm(tmp, static_cast<int64_t>(EvalConstExpr(C)));
        return tmp;
      }
      emitLoadImm(tmp, 0);
      return tmp;
    };

    // Prologue: allocate stack frame if static allocas exist
    if (frameSize > 0) {
      emit(RbcInst::RI16(OP_LoadGlobal, frameReg, static_cast<uint16_t>(B.spGlobalIdx)));
      emitLoadImm(sc0, static_cast<int64_t>(frameSize));
      emit(RbcInst::RRR(OP_SubI64, frameReg, frameReg, sc0));
      emit(RbcInst::RI16(OP_StoreGlobal, frameReg, static_cast<uint16_t>(B.spGlobalIdx)));
    }

    auto emitEpilogue = [&]() {
      if (frameSize > 0) {
        emitLoadImm(sc0, static_cast<int64_t>(frameSize));
        emit(RbcInst::RRR(OP_AddI64, sc1, frameReg, sc0));
        emit(RbcInst::RI16(OP_StoreGlobal, sc1, static_cast<uint16_t>(B.spGlobalIdx)));
      }
    };

    DenseMap<const BasicBlock *, uint32_t> bbPc;
    struct Patch { uint32_t pc; const BasicBlock *target; };
    std::vector<Patch> patches;

    auto emitPhiMoves = [&](const BasicBlock *From, const BasicBlock *To) {
      SmallVector<std::pair<uint8_t, uint8_t>, 8> regMoves;
      SmallVector<std::pair<uint8_t, const Value *>, 8> constMoves;
      for (const PHINode &PN : To->phis()) {
        uint8_t dst = vreg[&PN];
        const Value *V = PN.getIncomingValueForBlock(From);
        auto it = vreg.find(V);
        if (it != vreg.end()) {
          if (it->second != dst) regMoves.push_back({dst, it->second});
        } else {
          constMoves.push_back({dst, V});
        }
      }
      while (!regMoves.empty()) {
        size_t ready = regMoves.size();
        for (size_t i = 0; i < regMoves.size(); ++i) {
          uint8_t d = regMoves[i].first;
          bool usedAsSrc = false;
          for (size_t j = 0; j < regMoves.size(); ++j) {
            if (j != i && regMoves[j].second == d) { usedAsSrc = true; break; }
          }
          if (!usedAsSrc) { ready = i; break; }
        }
        if (ready < regMoves.size()) {
          emit(RbcInst::RRR(OP_Mov, regMoves[ready].first, regMoves[ready].second));
          regMoves.erase(regMoves.begin() + ready);
        } else {
          // Pure register cycle: save regMoves[0].first into sc1 to break it.
          uint8_t saved = regMoves[0].first;
          emit(RbcInst::RRR(OP_Mov, sc1, saved));
          for (auto &m : regMoves)
            if (m.second == saved) m.second = sc1;
        }
      }
      for (auto &cm : constMoves)
        materialize(cm.second, cm.first);
    };

    auto maskForBits = [&](uint8_t dst, unsigned bits) {
      if (bits == 1) { emitLoadImm(sc3, 1); emit(RbcInst::RRR(OP_And, dst, dst, sc3)); }
      else if (bits == 8) { emitLoadImm(sc3, 0xFF); emit(RbcInst::RRR(OP_And, dst, dst, sc3)); }
      else if (bits == 16) { emitLoadImm(sc3, 0xFFFF); emit(RbcInst::RRR(OP_And, dst, dst, sc3)); }
      else if (bits == 32) { emit(RbcInst::RRR(OP_ZExt32To64, dst, dst)); }
    };

    auto sextForBits = [&](uint8_t dst, uint8_t src, unsigned bits) {
      if (bits == 8) emit(RbcInst::RRR(OP_SExt8To64, dst, src));
      else if (bits == 16) emit(RbcInst::RRR(OP_SExt16To64, dst, src));
      else if (bits == 32) emit(RbcInst::RRR(OP_SExt32To64, dst, src));
      else if (bits < 64) {
        int64_t sh = 64 - bits;
        emitLoadImm(sc3, sh);
        emit(RbcInst::RRR(OP_Shl, dst, src, sc3));
        emit(RbcInst::RRR(OP_ShrS, dst, dst, sc3));
      } else if (dst != src) {
        emit(RbcInst::RRR(OP_Mov, dst, src));
      }
    };

    for (BasicBlock &BB : F) {
      bbPc[&BB] = static_cast<uint32_t>(code.size());
      for (Instruction &I : BB) {
        if (isa<PHINode>(&I)) continue;

        if (auto *AI = dyn_cast<AllocaInst>(&I)) {
          uint8_t dst = vreg[AI];
          uint64_t off = allocaOff.lookup(AI);
          if (off == 0) emit(RbcInst::RRR(OP_Mov, dst, frameReg));
          else {
            emitLoadImm(sc0, static_cast<int64_t>(off));
            emit(RbcInst::RRR(OP_AddI64, dst, frameReg, sc0));
          }
          continue;
        }

        if (auto *BO = dyn_cast<BinaryOperator>(&I)) {
          uint8_t dst = vreg[BO];
          uint8_t lhs = materialize(BO->getOperand(0), sc0);
          uint8_t rhs = materialize(BO->getOperand(1), sc1);
          unsigned bw = BO->getType()->isIntegerTy() ? BO->getType()->getIntegerBitWidth() : 64;
          bool is32 = (bw == 32);
          bool isF32 = BO->getType()->isFloatTy();

          switch (BO->getOpcode()) {
          case Instruction::Add:  emit(RbcInst::RRR(OP_AddI64, dst, lhs, rhs)); maskForBits(dst, bw); break;
          case Instruction::Sub:  emit(RbcInst::RRR(OP_SubI64, dst, lhs, rhs)); maskForBits(dst, bw); break;
          case Instruction::Mul:  emit(RbcInst::RRR(OP_MulI64, dst, lhs, rhs)); maskForBits(dst, bw); break;
          case Instruction::SDiv: emit(RbcInst::RRR(is32 ? OP_SDivI32 : OP_SDivI64, dst, lhs, rhs)); maskForBits(dst, bw); break;
          case Instruction::UDiv: emit(RbcInst::RRR(is32 ? OP_UDivI32 : OP_UDivI64, dst, lhs, rhs)); maskForBits(dst, bw); break;
          case Instruction::SRem: emit(RbcInst::RRR(is32 ? OP_SRemI32 : OP_SRemI64, dst, lhs, rhs)); maskForBits(dst, bw); break;
          case Instruction::URem: emit(RbcInst::RRR(is32 ? OP_URemI32 : OP_URemI64, dst, lhs, rhs)); maskForBits(dst, bw); break;
          case Instruction::And:  emit(RbcInst::RRR(OP_And, dst, lhs, rhs)); break;
          case Instruction::Or:   emit(RbcInst::RRR(OP_Or, dst, lhs, rhs)); break;
          case Instruction::Xor:  emit(RbcInst::RRR(OP_Xor, dst, lhs, rhs)); maskForBits(dst, bw); break;
          case Instruction::Shl:  emit(RbcInst::RRR(is32 ? OP_Shl32 : OP_Shl, dst, lhs, rhs)); maskForBits(dst, bw); break;
          case Instruction::LShr: emit(RbcInst::RRR(is32 ? OP_ShrU32 : OP_ShrU, dst, lhs, rhs)); maskForBits(dst, bw); break;
          case Instruction::AShr:
            if (is32) { emit(RbcInst::RRR(OP_ShrS32, dst, lhs, rhs)); emit(RbcInst::RRR(OP_ZExt32To64, dst, dst)); }
            else { sextForBits(sc2, lhs, bw); emit(RbcInst::RRR(OP_ShrS, dst, sc2, rhs)); maskForBits(dst, bw); }
            break;
          case Instruction::FAdd: emit(RbcInst::RRR(isF32 ? OP_FAddF32 : OP_FAddF64, dst, lhs, rhs)); break;
          case Instruction::FSub: emit(RbcInst::RRR(isF32 ? OP_FSubF32 : OP_FSubF64, dst, lhs, rhs)); break;
          case Instruction::FMul: emit(RbcInst::RRR(isF32 ? OP_FMulF32 : OP_FMulF64, dst, lhs, rhs)); break;
          case Instruction::FDiv: emit(RbcInst::RRR(isF32 ? OP_FDivF32 : OP_FDivF64, dst, lhs, rhs)); break;
          default:
            errs() << "[rbc-ld] Unsupported binop: " << BO->getOpcodeName() << "\n";
            return false;
          }
          continue;
        }

        if (auto *UO = dyn_cast<UnaryOperator>(&I)) {
          if (UO->getOpcode() == Instruction::FNeg) {
            uint8_t dst = vreg[UO], src = materialize(UO->getOperand(0), sc0);
            emit(RbcInst::RRR(UO->getType()->isFloatTy() ? OP_FNegF32 : OP_FNegF64, dst, src));
            continue;
          }
        }

        if (auto *IC = dyn_cast<ICmpInst>(&I)) {
          uint8_t dst = vreg[IC];
          uint8_t lhs = materialize(IC->getOperand(0), sc0);
          uint8_t rhs = materialize(IC->getOperand(1), sc1);
          unsigned bw = IC->getOperand(0)->getType()->isIntegerTy()
                            ? IC->getOperand(0)->getType()->getIntegerBitWidth()
                            : 64;
          if (IC->isSigned() && bw < 64) {
            sextForBits(sc2, lhs, bw); lhs = sc2;
            sextForBits(sc3, rhs, bw); rhs = sc3;
          } else if (bw < 64) {
            if (lhs != sc2) { emit(RbcInst::RRR(OP_Mov, sc2, lhs)); lhs = sc2; }
            maskForBits(lhs, bw);
            if (rhs != sc1) { emit(RbcInst::RRR(OP_Mov, sc1, rhs)); rhs = sc1; }
            maskForBits(rhs, bw);
          }
          switch (IC->getPredicate()) {
          case CmpInst::ICMP_EQ:  emit(RbcInst::RRR(OP_ICmpEq, dst, lhs, rhs)); break;
          case CmpInst::ICMP_NE:  emit(RbcInst::RRR(OP_ICmpNe, dst, lhs, rhs)); break;
          case CmpInst::ICMP_SLT: emit(RbcInst::RRR(OP_ICmpSLt, dst, lhs, rhs)); break;
          case CmpInst::ICMP_SLE: emit(RbcInst::RRR(OP_ICmpSLe, dst, lhs, rhs)); break;
          case CmpInst::ICMP_SGT: emit(RbcInst::RRR(OP_ICmpSLt, dst, rhs, lhs)); break;
          case CmpInst::ICMP_SGE: emit(RbcInst::RRR(OP_ICmpSLe, dst, rhs, lhs)); break;
          case CmpInst::ICMP_ULT: emit(RbcInst::RRR(OP_ICmpULt, dst, lhs, rhs)); break;
          case CmpInst::ICMP_ULE: emit(RbcInst::RRR(OP_ICmpULe, dst, lhs, rhs)); break;
          case CmpInst::ICMP_UGT: emit(RbcInst::RRR(OP_ICmpULt, dst, rhs, lhs)); break;
          case CmpInst::ICMP_UGE: emit(RbcInst::RRR(OP_ICmpULe, dst, rhs, lhs)); break;
          default: return false;
          }
          continue;
        }

        if (auto *FC = dyn_cast<FCmpInst>(&I)) {
          uint8_t dst = vreg[FC];
          uint8_t lhs = materialize(FC->getOperand(0), sc0);
          uint8_t rhs = materialize(FC->getOperand(1), sc1);
          bool f32 = FC->getOperand(0)->getType()->isFloatTy();
          uint8_t opEq = f32 ? OP_FCmpEqF32 : OP_FCmpEq;
          uint8_t opLt = f32 ? OP_FCmpLtF32 : OP_FCmpLt;
          uint8_t opLe = f32 ? OP_FCmpLeF32 : OP_FCmpLe;
          switch (FC->getPredicate()) {
          case CmpInst::FCMP_OEQ: case CmpInst::FCMP_UEQ: emit(RbcInst::RRR(opEq, dst, lhs, rhs)); break;
          case CmpInst::FCMP_OLT: case CmpInst::FCMP_ULT: emit(RbcInst::RRR(opLt, dst, lhs, rhs)); break;
          case CmpInst::FCMP_OLE: case CmpInst::FCMP_ULE: emit(RbcInst::RRR(opLe, dst, lhs, rhs)); break;
          case CmpInst::FCMP_OGT: case CmpInst::FCMP_UGT: emit(RbcInst::RRR(opLt, dst, rhs, lhs)); break;
          case CmpInst::FCMP_OGE: case CmpInst::FCMP_UGE: emit(RbcInst::RRR(opLe, dst, rhs, lhs)); break;
          case CmpInst::FCMP_ONE: case CmpInst::FCMP_UNE:
            emit(RbcInst::RRR(opEq, dst, lhs, rhs));
            emitLoadImm(sc2, 1);
            emit(RbcInst::RRR(OP_Xor, dst, dst, sc2));
            break;
          default: emitLoadImm(dst, 0); break;
          }
          continue;
        }

        if (auto *CI = dyn_cast<CastInst>(&I)) {
          uint8_t dst = vreg[CI];
          uint8_t src = materialize(CI->getOperand(0), sc0);
          switch (CI->getOpcode()) {
          case Instruction::Trunc:
            emit(RbcInst::RRR(OP_Mov, dst, src));
            maskForBits(dst, CI->getType()->getIntegerBitWidth());
            break;
          case Instruction::ZExt:
            emit(RbcInst::RRR(OP_Mov, dst, src));
            maskForBits(dst, CI->getOperand(0)->getType()->getIntegerBitWidth());
            break;
          case Instruction::SExt:
            sextForBits(dst, src, CI->getOperand(0)->getType()->getIntegerBitWidth());
            maskForBits(dst, CI->getType()->getIntegerBitWidth());
            break;
          case Instruction::SIToFP:
            sextForBits(sc1, src, CI->getOperand(0)->getType()->getIntegerBitWidth());
            emit(RbcInst::RRR(CI->getType()->isFloatTy() ? OP_SIToF32 : OP_SIToF64, dst, sc1));
            break;
          case Instruction::UIToFP:
            emit(RbcInst::RRR(CI->getType()->isFloatTy() ? OP_UIToF32 : OP_UIToF64, dst, src));
            break;
          case Instruction::FPToSI:
            emit(RbcInst::RRR(CI->getOperand(0)->getType()->isFloatTy() ? OP_F32ToSISat : OP_F64ToSISat, dst, src));
            maskForBits(dst, CI->getType()->getIntegerBitWidth());
            break;
          case Instruction::FPToUI:
            emit(RbcInst::RRR(CI->getOperand(0)->getType()->isFloatTy() ? OP_F32ToUISat : OP_F64ToUISat, dst, src));
            maskForBits(dst, CI->getType()->getIntegerBitWidth());
            break;
          case Instruction::FPExt:
            emit(RbcInst::RRR(OP_F32ToF64, dst, src));
            break;
          case Instruction::FPTrunc:
            emit(RbcInst::RRR(OP_F64ToF32, dst, src));
            break;
          case Instruction::PtrToInt:
          case Instruction::IntToPtr:
          case Instruction::BitCast:
            if (dst != src) emit(RbcInst::RRR(OP_Mov, dst, src));
            break;
          default: return false;
          }
          continue;
        }

        if (auto *FI = dyn_cast<FreezeInst>(&I)) {
          uint8_t dst = vreg[FI];
          uint8_t src = materialize(FI->getOperand(0), sc0);
          if (dst != src) emit(RbcInst::RRR(OP_Mov, dst, src));
          continue;
        }

        if (auto *Sel = dyn_cast<SelectInst>(&I)) {
          uint8_t dst = vreg[Sel];
          uint8_t c = materialize(Sel->getCondition(), sc0);
          uint8_t t = materialize(Sel->getTrueValue(), sc1);
          uint8_t f = materialize(Sel->getFalseValue(), sc2);
          emit(RbcInst::RRR(OP_Mov, dst, c));
          emit(RbcInst::RRR(OP_Select, dst, t, f));
          continue;
        }

        if (auto *GEP = dyn_cast<GetElementPtrInst>(&I)) {
          uint8_t dst = vreg[GEP];
          uint8_t base = materialize(GEP->getPointerOperand(), sc0);
          if (dst != base) emit(RbcInst::RRR(OP_Mov, dst, base));
          APInt constOff(64, 0);
          if (GEP->accumulateConstantOffset(DL, constOff)) {
            int64_t off = constOff.getSExtValue();
            if (off != 0) {
              emitLoadImm(sc1, off);
              emit(RbcInst::RRR(OP_AddI64, dst, dst, sc1));
            }
          } else {
            Type *CurTy = GEP->getSourceElementType();
            auto IdxIt = GEP->idx_begin();
            for (unsigned i = 0; IdxIt != GEP->idx_end(); ++IdxIt, ++i) {
              Value *IdxV = *IdxIt;
              if (i == 0) {
                uint64_t stride = DL.getTypeAllocSize(CurTy);
                if (auto *CI = dyn_cast<ConstantInt>(IdxV)) {
                  int64_t off = CI->getSExtValue() * static_cast<int64_t>(stride);
                  if (off != 0) { emitLoadImm(sc1, off); emit(RbcInst::RRR(OP_AddI64, dst, dst, sc1)); }
                } else {
                  uint8_t ir = materialize(IdxV, sc1);
                  sextForBits(sc2, ir, IdxV->getType()->getIntegerBitWidth());
                  emitLoadImm(sc1, static_cast<int64_t>(stride));
                  emit(RbcInst::RRR(OP_MulI64, sc2, sc2, sc1));
                  emit(RbcInst::RRR(OP_AddI64, dst, dst, sc2));
                }
              } else if (auto *ST = dyn_cast<StructType>(CurTy)) {
                unsigned fld = static_cast<unsigned>(cast<ConstantInt>(IdxV)->getZExtValue());
                uint64_t off = DL.getStructLayout(ST)->getElementOffset(fld);
                if (off != 0) { emitLoadImm(sc1, static_cast<int64_t>(off)); emit(RbcInst::RRR(OP_AddI64, dst, dst, sc1)); }
                CurTy = ST->getElementType(fld);
              } else if (auto *AT = dyn_cast<ArrayType>(CurTy)) {
                CurTy = AT->getElementType();
                uint64_t stride = DL.getTypeAllocSize(CurTy);
                if (auto *CI = dyn_cast<ConstantInt>(IdxV)) {
                  int64_t off = CI->getSExtValue() * static_cast<int64_t>(stride);
                  if (off != 0) { emitLoadImm(sc1, off); emit(RbcInst::RRR(OP_AddI64, dst, dst, sc1)); }
                } else {
                  uint8_t ir = materialize(IdxV, sc1);
                  sextForBits(sc2, ir, IdxV->getType()->getIntegerBitWidth());
                  emitLoadImm(sc1, static_cast<int64_t>(stride));
                  emit(RbcInst::RRR(OP_MulI64, sc2, sc2, sc1));
                  emit(RbcInst::RRR(OP_AddI64, dst, dst, sc2));
                }
              }
            }
          }
          continue;
        }

        if (auto *LI = dyn_cast<LoadInst>(&I)) {
          uint8_t dst = vreg[LI];
          uint8_t ptr = materialize(LI->getPointerOperand(), sc0);
          uint64_t sz = DL.getTypeStoreSize(LI->getType());
          uint8_t op = (sz == 1) ? OP_MemLoad8U : (sz == 2) ? OP_MemLoad16U : (sz == 4) ? OP_MemLoad32U : OP_MemLoad64;
          if (LI->isAtomic()) emit(RbcInst::RRR(OP_Fence, 0, 0));
          emit(RbcInst::RRR(op, dst, ptr, 0));
          if (LI->isAtomic()) emit(RbcInst::RRR(OP_Fence, 0, 0));
          continue;
        }

        if (auto *SI = dyn_cast<StoreInst>(&I)) {
          uint8_t val = materialize(SI->getValueOperand(), sc0);
          uint8_t ptr = materialize(SI->getPointerOperand(), sc1);
          uint64_t sz = DL.getTypeStoreSize(SI->getValueOperand()->getType());
          uint8_t op = (sz == 1) ? OP_MemStore8 : (sz == 2) ? OP_MemStore16 : (sz == 4) ? OP_MemStore32 : OP_MemStore64;
          if (SI->isAtomic()) emit(RbcInst::RRR(OP_Fence, 0, 0));
          emit(RbcInst::RRR(op, ptr, val, 0));
          if (SI->isAtomic()) emit(RbcInst::RRR(OP_Fence, 0, 0));
          continue;
        }

        if (auto *MC = dyn_cast<MemTransferInst>(&I)) {
          uint8_t d = materialize(MC->getDest(), sc0);
          uint8_t s = materialize(MC->getSource(), sc1);
          uint8_t n = materialize(MC->getLength(), sc2);
          emit(RbcInst::RRR(OP_MemCopy, d, s, n));
          continue;
        }
        if (auto *MS = dyn_cast<MemSetInst>(&I)) {
          uint8_t d = materialize(MS->getDest(), sc0);
          uint8_t v = materialize(MS->getValue(), sc1);
          uint8_t n = materialize(MS->getLength(), sc2);
          emit(RbcInst::RRR(OP_MemSet, d, v, n));
          continue;
        }
        if (isa<IntrinsicInst>(&I)) {
          auto *II = cast<IntrinsicInst>(&I);
          Intrinsic::ID id = II->getIntrinsicID();
          if (id == Intrinsic::lifetime_start || id == Intrinsic::lifetime_end ||
              id == Intrinsic::assume || id == Intrinsic::experimental_noalias_scope_decl)
            continue;
          if (id == Intrinsic::trap) { emit(RbcInst::RI16(OP_Trap, 0, 0)); continue; }
          if (id == Intrinsic::ctlz || id == Intrinsic::cttz || id == Intrinsic::ctpop) {
            uint8_t dst = vreg[II], src = materialize(II->getArgOperand(0), sc0);
            bool is32 = II->getType()->getIntegerBitWidth() == 32;
            uint8_t op = (id == Intrinsic::ctlz) ? (is32 ? OP_Clz32 : OP_Clz64)
                       : (id == Intrinsic::cttz) ? (is32 ? OP_Ctz32 : OP_Ctz64)
                                                 : (is32 ? OP_Popcnt32 : OP_Popcnt64);
            emit(RbcInst::RRR(op, dst, src));
            continue;
          }
          if (id == Intrinsic::smax || id == Intrinsic::smin || id == Intrinsic::umax || id == Intrinsic::umin) {
            uint8_t dst = vreg[II];
            uint8_t a = materialize(II->getArgOperand(0), sc0);
            uint8_t b = materialize(II->getArgOperand(1), sc1);
            uint8_t cmpOp = (id == Intrinsic::smax || id == Intrinsic::smin) ? OP_ICmpSLt : OP_ICmpULt;
            bool wantMax = (id == Intrinsic::smax || id == Intrinsic::umax);
            emit(RbcInst::RRR(cmpOp, sc2, wantMax ? b : a, wantMax ? a : b));
            emit(RbcInst::RRR(OP_Mov, dst, sc2));
            emit(RbcInst::RRR(OP_Select, dst, a, b));
            continue;
          }
          if (id == Intrinsic::fmuladd) {
            uint8_t dst = vreg[II];
            uint8_t a = materialize(II->getArgOperand(0), sc0);
            uint8_t b = materialize(II->getArgOperand(1), sc1);
            uint8_t c = materialize(II->getArgOperand(2), sc2);
            bool f32 = II->getType()->isFloatTy();
            emit(RbcInst::RRR(f32 ? OP_FMulF32 : OP_FMulF64, sc0, a, b));
            emit(RbcInst::RRR(f32 ? OP_FAddF32 : OP_FAddF64, dst, sc0, c));
            continue;
          }
          if (id == Intrinsic::abs) {
            uint8_t dst = vreg[II], a = materialize(II->getArgOperand(0), sc0);
            emitLoadImm(sc1, 0);
            emit(RbcInst::RRR(OP_ICmpSLt, sc2, a, sc1));
            emit(RbcInst::RRR(OP_NegI64, sc1, a));
            emit(RbcInst::RRR(OP_Mov, dst, sc2));
            emit(RbcInst::RRR(OP_Select, dst, sc1, a));
            continue;
          }
        }

        if (auto *Call = dyn_cast<CallInst>(&I)) {
          for (unsigned a = 0; a < Call->arg_size(); ++a) {
            uint8_t ar = materialize(Call->getArgOperand(a), sc0);
            emit(RbcInst::RRR(OP_PushArg, ar, 0));
          }
          uint8_t dst = Call->getType()->isVoidTy() ? sc0 : vreg[Call];
          if (Function *Callee = Call->getCalledFunction()) {
            if (FuncIdx.count(Callee)) {
              emit(RbcInst::RI16(OP_Call, dst, static_cast<uint16_t>(FuncIdx[Callee])));
            } else if (ImportIdx.count(Callee)) {
              emit(RbcInst::RI16(OP_CallImport, dst, ImportIdx[Callee]));
            } else {
              errs() << "[rbc-ld] Unresolved call target: " << Callee->getName() << "\n";
              return false;
            }
          } else {
            uint8_t fnReg = materialize(Call->getCalledOperand(), sc1);
            emit(RbcInst::RRR(OP_CallTableIndirect, dst, fnReg));
          }
          continue;
        }

        if (auto *UB = dyn_cast<UncondBrInst>(&I)) {
          emitPhiMoves(&BB, UB->getSuccessor(0));
          uint32_t jpc = emit(RbcInst::RI16(OP_Jmp, 0, 0));
          patches.push_back({jpc, UB->getSuccessor(0)});
          continue;
        }
        if (auto *CB = dyn_cast<CondBrInst>(&I)) {
          uint8_t cond = materialize(CB->getCondition(), sc0);
          BasicBlock *TBB = CB->getSuccessor(0);
          BasicBlock *FBB = CB->getSuccessor(1);
          bool tHasPhi = !TBB->phis().empty();
          bool fHasPhi = !FBB->phis().empty();
          if (!tHasPhi && !fHasPhi) {
            uint32_t jT = emit(RbcInst::RI16(OP_BrTrue, cond, 0));
            patches.push_back({jT, TBB});
            uint32_t jF = emit(RbcInst::RI16(OP_Jmp, 0, 0));
            patches.push_back({jF, FBB});
          } else {
            uint32_t brSkipT = emit(RbcInst::RI16(OP_BrFalse, cond, 0));
            emitPhiMoves(&BB, TBB);
            uint32_t jT = emit(RbcInst::RI16(OP_Jmp, 0, 0));
            patches.push_back({jT, TBB});
            uint32_t fStart = static_cast<uint32_t>(code.size());
            code[brSkipT] = RbcInst::RI16(OP_BrFalse, cond, static_cast<uint16_t>(fStart));
            emitPhiMoves(&BB, FBB);
            uint32_t jF = emit(RbcInst::RI16(OP_Jmp, 0, 0));
            patches.push_back({jF, FBB});
          }
          continue;
        }

        if (auto *SW = dyn_cast<SwitchInst>(&I)) {
          uint8_t cond = materialize(SW->getCondition(), sc0);
          for (auto &Case : SW->cases()) {
            emitLoadImm(sc1, Case.getCaseValue()->getSExtValue());
            emit(RbcInst::RRR(OP_ICmpEq, sc2, cond, sc1));
            uint32_t skip = emit(RbcInst::RI16(OP_BrFalse, sc2, 0));
            emitPhiMoves(&BB, Case.getCaseSuccessor());
            uint32_t jC = emit(RbcInst::RI16(OP_Jmp, 0, 0));
            patches.push_back({jC, Case.getCaseSuccessor()});
            code[skip] = RbcInst::RI16(OP_BrFalse, sc2, static_cast<uint16_t>(code.size()));
          }
          emitPhiMoves(&BB, SW->getDefaultDest());
          uint32_t jD = emit(RbcInst::RI16(OP_Jmp, 0, 0));
          patches.push_back({jD, SW->getDefaultDest()});
          continue;
        }

        if (auto *RI = dyn_cast<ReturnInst>(&I)) {
          if (Value *RV = RI->getReturnValue()) {
            uint8_t r = materialize(RV, sc2);
            emitEpilogue();
            emit(RbcInst::RRR(OP_Ret, r, 0));
          } else {
            emitEpilogue();
            emit(RbcInst::RRR(OP_RetVoid, 0, 0));
          }
          continue;
        }

        if (isa<UnreachableInst>(&I)) {
          emit(RbcInst::RI16(OP_Trap, 0, 0));
          continue;
        }

        if (auto *FI = dyn_cast<FenceInst>(&I)) {
          (void)FI;
          emit(RbcInst::RRR(OP_Fence, 0, 0));
          continue;
        }

        errs() << "[rbc-ld] Unsupported instruction in '" << F.getName()
               << "': " << I.getOpcodeName() << "\n";
        return false;
      }
    }

    for (const Patch &p : patches) {
      uint32_t tgt = bbPc[p.target];
      code[p.pc].a = static_cast<uint8_t>(tgt & 0xFFu);
      code[p.pc].b = static_cast<uint8_t>((tgt >> 8) & 0xFFu);
    }

    RbcFuncDesc &fd = B.funcs[outIdx];
    fd.firstInstruction = static_cast<uint32_t>(B.insts.size());
    fd.instructionCount = static_cast<uint32_t>(code.size());
    fd.paramCount = static_cast<uint8_t>(F.arg_size());
    fd.registerCount = std::max<uint8_t>(1, totalRegs);
    B.insts.insert(B.insts.end(), code.begin(), code.end());
    return true;
  }

  bool Emit(StringRef EntryName) {
    // 1. Global 0 = __stack_pointer initialized to 65536 (page 0 = guard + 64KB stack)
    B.spGlobalIdx = 0;
    B.globals.push_back(static_cast<int64_t>(kPageSize));

    // 2. Assign indices to all defined functions & external imports
    for (Function &F : M) {
      if (F.isIntrinsic()) continue;
      if (F.isDeclaration()) {
        // Optional `import_module:import_name` syntax via section attribute or default import module
        StringRef modName = DefaultImportMod;
        StringRef symName = F.getName();
        if (F.hasSection()) {
          StringRef sec = F.getSection();
          size_t colon = sec.find(':');
          if (colon != StringRef::npos) {
            modName = sec.substr(0, colon);
            symName = sec.substr(colon + 1);
          }
        }
        ImportIdx[&F] = B.AddImport(modName, symName, static_cast<uint16_t>(F.arg_size()));
      } else {
        uint32_t idx = static_cast<uint32_t>(B.funcs.size());
        FuncIdx[&F] = idx;
        RbcFuncDesc fd{};
        fd.nameStrOffset = B.Intern(F.getName());
        fd.isPublicExport = F.hasExternalLinkage() ? 1 : 0;
        B.funcs.push_back(fd);
        if (!B.isLdl) {
          if (!EntryName.empty() && F.getName() == EntryName) B.entryFunc = idx;
          else if (EntryName.empty() && (F.getName() == "_start" || F.getName() == "main")) {
            if (B.entryFunc == kNoEntryIndex || F.getName() == "_start") B.entryFunc = idx;
          }
        }
      }
    }

    // 3. Layout globals into linear memory starting at 65536
    uint64_t cursor = 0;
    for (GlobalVariable &GV : M.globals()) {
      if (GV.isDeclaration()) continue;
      uint64_t align = std::max<uint64_t>(GV.getAlign() ? GV.getAlign()->value() : 8, 8);
      cursor = (cursor + align - 1) & ~(align - 1);
      GlobalAddr[&GV] = B.dataSegOffset + cursor;
      cursor += DL.getTypeAllocSize(GV.getValueType());
    }
    B.dataSegBytes.assign(static_cast<size_t>(cursor), 0);
    for (GlobalVariable &GV : M.globals()) {
      if (GV.hasInitializer())
        WriteConstantBytes(GV.getInitializer(), GlobalAddr[&GV] - B.dataSegOffset);
    }
    uint64_t totalMemEnd = B.dataSegOffset + cursor;
    B.initialPages = std::max<uint32_t>(
        2u, static_cast<uint32_t>((totalMemEnd + kPageSize - 1) / kPageSize));

    // 4. Lower every defined function body
    for (Function &F : M) {
      if (F.isDeclaration() || F.isIntrinsic()) continue;
      if (!LowerFunction(F, FuncIdx[&F])) return false;
    }

    if (!B.isLdl && B.entryFunc == kNoEntryIndex) {
      errs() << "[rbc-ld] Error: no entry function ('_start' or 'main') found\n";
      return false;
    }
    return true;
  }
};

} // namespace

static cl::list<std::string> InputFiles(cl::Positional, cl::OneOrMore,
                                        cl::desc("<input bitcode/.o/.a files>"));
static cl::opt<std::string> OutputFile("o", cl::desc("Output .ran/.ldl file"),
                                       cl::value_desc("filename"), cl::init("a.ran"));
static cl::opt<bool> BuildLdl("ldl", cl::desc("Emit shared library (.ldl)"));
static cl::opt<std::string> EntrySym("entry", cl::desc("Entry symbol name"), cl::init(""));
static cl::opt<std::string> DefImportMod("default-import-module",
                                         cl::desc("Default module for external imports"),
                                         cl::init("libc.ldl"));

int main(int argc, char **argv) {
  InitLLVM X(argc, argv);
  cl::ParseCommandLineOptions(argc, argv, "Runner SubOS Direct LLVM IR -> RBC64 Linker\n");

  LLVMContext Ctx;
  auto Composite = std::make_unique<Module>("rbc_module", Ctx);
  Composite->setDataLayout("e-m:e-p:64:64-i64:64-n32:64-S128");
  Composite->setTargetTriple(Triple("rbc64-unknown-runner"));
  Linker L(*Composite);

  for (const std::string &Path : InputFiles) {
    SMDiagnostic Err;
    auto Mod = parseIRFile(Path, Err, Ctx);
    if (!Mod) {
      Err.print(argv[0], errs());
      return 1;
    }
    if (L.linkInModule(std::move(Mod))) {
      errs() << "[rbc-ld] Failed to link '" << Path << "'\n";
      return 1;
    }
  }

  RbcBuilder B;
  B.isLdl = BuildLdl;
  ModuleEmitter Emitter(*Composite, B, DefImportMod);
  if (!Emitter.Emit(EntrySym)) return 1;

  std::vector<uint8_t> bin = B.Serialize();
  std::error_code EC;
  raw_fd_ostream OS(OutputFile, EC, sys::fs::OF_None);
  if (EC) {
    errs() << "[rbc-ld] Cannot write '" << OutputFile << "': " << EC.message() << "\n";
    return 1;
  }
  OS.write(reinterpret_cast<const char *>(bin.data()), bin.size());
  OS.flush();

  outs() << "[rbc-ld] OK -> '" << OutputFile << "' (" << bin.size()
         << " B | rbc64 native | funcs=" << B.funcs.size()
         << " imp=" << B.imports.size() << " insts=" << B.insts.size()
         << " data=" << B.dataSegBytes.size() << " B)\n";
  return 0;
}
