//===--- rbc-ld.cpp - Direct LLVM IR -> Runner SubOS RBC64 Emitter/Linker -===//
//
// Links LLVM Bitcode (.o/.bc/.ll/.a) produced by `clang --target=rbc64-runner`
// and emits native Runner SubOS `.ran` / `.ldl` bytecode directly without WASM.
//
//===----------------------------------------------------------------------===//

#include "llvm/ADT/BitVector.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringMap.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/Bitcode/BitcodeReader.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/GlobalAlias.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Operator.h"
#include "llvm/Analysis/TargetTransformInfo.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/PassInstrumentation.h"
#include "llvm/IR/PassManager.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/Linker/Linker.h"
#include "llvm/Object/Archive.h"
#include "llvm/Transforms/IPO/GlobalDCE.h"
#include "llvm/Transforms/IPO/Internalize.h"
#include "llvm/Transforms/Scalar/Scalarizer.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/InitLLVM.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/StringSaver.h"
#include "llvm/Support/raw_ostream.h"

#include <algorithm>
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
static constexpr uint32_t kPermDefault   = 0x0000000Fu;
static constexpr uint32_t kPageSize      = 65536u;
static constexpr uint32_t kMainStackPages = 32u; // 2 MB main thread stack for native .ran executables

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
  OP_CallIndirect      = 0x88,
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
  OP_MemSize           = 0xAB,
  OP_MemGrow           = 0xAC,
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
  OP_RotL64            = 0xB8,
  OP_RotR64            = 0xB9,
  OP_RotL32            = 0xBA,
  OP_RotR32            = 0xBB,
  OP_Select            = 0xBC,
  OP_AtomicCas64       = 0xBD,
  OP_AtomicCas32       = 0xBE,
  OP_AtomicAdd32       = 0xBF,
  OP_FAddF32           = 0xC0,
  OP_FSubF32           = 0xC1,
  OP_FMulF32           = 0xC2,
  OP_FDivF32           = 0xC3,
  OP_FNegF32           = 0xC4,
  OP_FAbsF32           = 0xC5,
  OP_FSqrtF32          = 0xC6,
  OP_FCmpEqF32         = 0xC7,
  OP_FCmpLtF32         = 0xC8,
  OP_FCmpLeF32         = 0xC9,
  OP_F32ToF64          = 0xCA,
  OP_F64ToF32          = 0xCB,
  OP_SIToF32           = 0xCC,
  OP_UIToF32           = 0xCD,
  OP_F32ToSISat        = 0xCE,
  OP_F32ToUISat        = 0xCF,
  OP_FAbsF64           = 0xD0,
  OP_FSqrtF64          = 0xD1,
  OP_FMinF64           = 0xD2,
  OP_FMaxF64           = 0xD3,
  OP_FMinF32           = 0xD4,
  OP_FMaxF32           = 0xD5,
  OP_FTruncF64         = 0xD6,
  OP_FFloorF64         = 0xD7,
  OP_FCeilF64          = 0xD8,
  OP_FNearestF64       = 0xD9,
  OP_FTruncF32         = 0xDA,
  OP_FFloorF32         = 0xDB,
  OP_FCeilF32          = 0xDC,
  OP_FNearestF32       = 0xDD,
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
  OP_ExPushHandler     = 0xEA,
  OP_ExPopHandler      = 0xEB,
  OP_ExThrow           = 0xEC,
  OP_ExCatch           = 0xED,
  OP_JmpWide           = 0xEE,
  OP_BrTrueWide        = 0xEF,
  OP_BrFalseWide       = 0xF0,
  OP_ExPushHandlerWide = 0xF1,
  OP_LoadConst32       = 0xF2,
  OP_Call32            = 0xF3,
  OP_MemLoad64Slot     = 0xF4,
  OP_MemStore64Slot    = 0xF5,
  OP_AddI64Imm         = 0xF6,
  OP_ICmpEqImm         = 0xF7,
  OP_ICmpNeImm         = 0xF8,
  OP_AndImm8           = 0xF9,
  OP_PushArg2          = 0xFA,
  OP_PushArg3          = 0xFB,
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
  static RbcInst RawU32(uint32_t v) {
    return {static_cast<uint8_t>(v & 0xFFu),
            static_cast<uint8_t>((v >> 8) & 0xFFu),
            static_cast<uint8_t>((v >> 16) & 0xFFu),
            static_cast<uint8_t>((v >> 24) & 0xFFu)};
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
  uint32_t requiredPermissions = kPermDefault;
  uint32_t entryFunc = kNoEntryIndex;
  uint32_t startFuncIdx = kNoEntryIndex;
  uint32_t initialPages = 2;
  uint32_t spGlobalIdx = 0;
  uint32_t memBaseGlobalIdx = kNoEntryIndex;
  uint32_t tlsBaseGlobalIdx = kNoEntryIndex;
  uint32_t tlsTemplateSize = 0;
  std::vector<int64_t> globals;
  std::vector<uint32_t> indirectTable;
  std::vector<uint8_t> dataSegBytes;
  uint32_t dataSegOffset = kPageSize;
  std::vector<uint8_t> tlsSegBytes;
  uint32_t tlsSegOffset = 0;
  std::vector<RbcImportDesc> imports;
  std::vector<RbcFuncDesc> funcs;
  std::vector<RbcConstDesc> consts;
  std::vector<RbcInst> insts;
  std::string strtab;
  StringMap<uint32_t> strCache;
  DenseMap<int64_t, uint32_t> intConstCache;
  // Safe ICF: wyhash64(code bytes) -> list of (firstInstruction, instructionCount)
  DenseMap<uint64_t, SmallVector<std::pair<uint32_t, uint32_t>, 2>> icfMap;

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

  bool HasIntConst(int64_t v) const {
    return intConstCache.count(v) != 0;
  }

  uint32_t AddIntConst(int64_t v) {
    auto it = intConstCache.find(v);
    if (it != intConstCache.end()) return it->second;
    uint32_t idx = static_cast<uint32_t>(consts.size());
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
    // Build __rbc.abi v2/v3 blob
    std::vector<uint8_t> abi;
    const bool hasTls = (tlsBaseGlobalIdx != kNoEntryIndex || tlsTemplateSize != 0u);
    uint32_t abiMagic = kAbiMagic, abiVer = hasTls ? 3u : 2u, abiFlags = isLdl ? 1u : 0u;
    uint32_t tblBaseG = kNoEntryIndex;
    uint32_t gCnt = static_cast<uint32_t>(globals.size());
    uint32_t tCnt = static_cast<uint32_t>(indirectTable.size());
    uint32_t sCnt = (dataSegBytes.empty() ? 0u : 1u) + (tlsSegBytes.empty() ? 0u : 1u);
    Append(abi, &abiMagic, 4);
    Append(abi, &abiVer, 4);
    Append(abi, &abiFlags, 4);
    Append(abi, &initialPages, 4);
    Append(abi, &startFuncIdx, 4);
    Append(abi, &memBaseGlobalIdx, 4);
    Append(abi, &tblBaseG, 4);
    Append(abi, &spGlobalIdx, 4);
    if (abiVer >= 3u) {
      Append(abi, &tlsBaseGlobalIdx, 4);
      Append(abi, &tlsTemplateSize, 4);
    }
    Append(abi, &gCnt, 4);
    Append(abi, &tCnt, 4);
    Append(abi, &sCnt, 4);
    if (gCnt > 0) Append(abi, globals.data(), gCnt * sizeof(int64_t));
    if (tCnt > 0) Append(abi, indirectTable.data(), tCnt * sizeof(uint32_t));
    if (!dataSegBytes.empty()) {
      uint32_t sLen = static_cast<uint32_t>(dataSegBytes.size());
      Append(abi, &dataSegOffset, 4);
      Append(abi, &sLen, 4);
      Append(abi, dataSegBytes.data(), sLen);
    }
    if (!tlsSegBytes.empty()) {
      uint32_t tLen = static_cast<uint32_t>(tlsSegBytes.size());
      Append(abi, &tlsSegOffset, 4);
      Append(abi, &tLen, 4);
      Append(abi, tlsSegBytes.data(), tLen);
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
    hdr.requiredPermissions = requiredPermissions;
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
  uint32_t PicStackPages = 2;

  DenseMap<const Function *, uint32_t> FuncIdx;
  DenseMap<const Function *, uint16_t> ImportIdx;
  DenseMap<const Function *, uint32_t> IndirectSlot;
  DenseMap<const GlobalVariable *, uint64_t> GlobalAddr;
  DenseMap<const GlobalVariable *, uint64_t> TlsAddr;
  DenseMap<const Constant *, int32_t> EhTypeIds;
  int32_t NextEhTypeId = 1;
  uint32_t EhMatchFuncIdx = kNoEntryIndex;
  uint16_t EhMatchImportIdx = 0xFFFFu;
  StringMap<uint16_t> LibmImports;

  uint16_t GetOrAddLibmImport(StringRef name, uint16_t nParams) {
    auto it = LibmImports.find(name);
    if (it != LibmImports.end()) return it->second;
    uint16_t idx = B.AddImport(DefaultImportMod, name, nParams);
    LibmImports[name] = idx;
    return idx;
  }
  std::vector<uint64_t> DataPtrRelocs; // offsets in dataSegBytes needing += __memory_base

  int32_t GetEhTypeId(const Constant *C) {
    C = UnwrapAliases(C);
    if (!C || isa<ConstantPointerNull>(C)) C = nullptr;
    else if (auto *CE = dyn_cast<ConstantExpr>(C)) {
      if (CE->getOpcode() == Instruction::BitCast) C = UnwrapAliases(CE->getOperand(0));
    }
    auto it = EhTypeIds.find(C);
    if (it != EhTypeIds.end()) return it->second;
    int32_t id = NextEhTypeId++;
    EhTypeIds[C] = id;
    return id;
  }

  void EnsureEhMatchCallee() {
    if (EhMatchFuncIdx != kNoEntryIndex || EhMatchImportIdx != 0xFFFFu) return;
    if (Function *F = M.getFunction("__rbc_eh_match")) {
      if (FuncIdx.count(F)) { EhMatchFuncIdx = FuncIdx[F]; return; }
      if (ImportIdx.count(F)) { EhMatchImportIdx = ImportIdx[F]; return; }
    }
    EhMatchImportIdx = B.AddImport("libc++.ldl", "__rbc_eh_match", 2);
  }

  ModuleEmitter(Module &Mod, RbcBuilder &Bld, StringRef DefMod, uint32_t PicStk)
      : M(Mod), DL(Mod.getDataLayout()), B(Bld), DefaultImportMod(DefMod),
        PicStackPages(PicStk) {}

  static const Constant *UnwrapAliases(const Constant *C) {
    while (auto *GA = dyn_cast_or_null<GlobalAlias>(C))
      C = GA->getAliasee();
    return C;
  }

  static const Function *ResolveDirectCallee(const Value *V) {
    while (V) {
      if (auto *F = dyn_cast<Function>(V)) return F;
      if (auto *GA = dyn_cast<GlobalAlias>(V)) { V = GA->getAliasee(); continue; }
      if (auto *CE = dyn_cast<ConstantExpr>(V)) {
        if (CE->getOpcode() == Instruction::BitCast) { V = CE->getOperand(0); continue; }
      }
      break;
    }
    return nullptr;
  }

  uint32_t GetIndirectSlot(const Function *F) {
    auto it = IndirectSlot.find(F);
    if (it != IndirectSlot.end()) return it->second;
    if (B.indirectTable.empty()) B.indirectTable.push_back(kNoEntryIndex); // slot 0 = NULL
    // Itanium 64-bit C++ ABI uses bit 0 of member-function pointers to distinguish
    // virtual vtable offsets (odd) from direct function pointers (even).
    if (B.indirectTable.size() & 1u) B.indirectTable.push_back(kNoEntryIndex);
    uint32_t slot = static_cast<uint32_t>(B.indirectTable.size());
    uint32_t fIdx = kNoEntryIndex;
    if (FuncIdx.count(F)) {
      fIdx = FuncIdx[F];
    } else if (ImportIdx.count(F)) {
      // Address-taken imported function (e.g. &stat, &lstat, &free): emit a small local forwarding thunk
      uint16_t impIdx = ImportIdx[F];
      uint8_t nParams = static_cast<uint8_t>(F->arg_size() + (F->isVarArg() ? 1 : 0));
      uint8_t retReg = nParams;
      RbcFuncDesc fd{};
      fd.nameStrOffset = 0u;
      fd.firstInstruction = static_cast<uint32_t>(B.insts.size());
      uint8_t p = 0;
      while (p + 3 <= nParams) {
        B.insts.push_back(RbcInst::RRR(OP_PushArg3, p, static_cast<uint8_t>(p + 1), static_cast<uint8_t>(p + 2)));
        p += 3;
      }
      if (p + 2 <= nParams) {
        B.insts.push_back(RbcInst::RRR(OP_PushArg2, p, static_cast<uint8_t>(p + 1), 0));
        p += 2;
      }
      if (p < nParams)
        B.insts.push_back(RbcInst::RRR(OP_PushArg, p, 0, 0));
      B.insts.push_back(RbcInst::RI16(OP_CallImport, retReg, impIdx));
      if (F->getReturnType()->isVoidTy())
        B.insts.push_back(RbcInst::RRR(OP_RetVoid, 0, 0));
      else
        B.insts.push_back(RbcInst::RRR(OP_Ret, retReg, 0));
      fd.instructionCount = static_cast<uint32_t>(B.insts.size()) - fd.firstInstruction;
      fd.paramCount = nParams;
      fd.registerCount = std::max<uint8_t>(1, nParams + 1);
      fd.isPublicExport = 0;
      fIdx = static_cast<uint32_t>(B.funcs.size());
      B.funcs.push_back(fd);
    }
    B.indirectTable.push_back(fIdx);
    IndirectSlot[F] = slot;
    return slot;
  }

  struct EvalResult {
    uint64_t val = 0;
    bool relocGlobal = false; // true if value is relative to __memory_base in PIC .ldl
    bool relocTls = false;    // true if value is relative to __tls_base
  };

  EvalResult EvalConstExpr(const Constant *C) {
    C = UnwrapAliases(C);
    if (!C || isa<ConstantPointerNull>(C) || isa<UndefValue>(C) ||
        isa<ConstantAggregateZero>(C))
      return {0, false, false};
    if (auto *CS = dyn_cast<ConstantStruct>(C); CS && CS->getNumOperands() >= 1)
      return EvalConstExpr(CS->getOperand(0));
    if (auto *CI = dyn_cast<ConstantInt>(C))
      return {CI->getZExtValue(), false, false};
    if (auto *CF = dyn_cast<ConstantFP>(C)) {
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
      return {bits, false, false};
    }
    if (auto *GV = dyn_cast<GlobalVariable>(C)) {
      auto tit = TlsAddr.find(GV);
      if (tit != TlsAddr.end()) return {tit->second, false, true};
      auto it = GlobalAddr.find(GV);
      if (it == GlobalAddr.end()) return {0, false, false};
      return {it->second, B.isLdl, false};
    }
    if (auto *Fn = dyn_cast<Function>(C)) {
      if (Fn->isDeclaration() && Fn->hasExternalWeakLinkage() && !ImportIdx.count(Fn))
        return {0, false, false};
      return {GetIndirectSlot(Fn), false, false};
    }
    if (auto *CE = dyn_cast<ConstantExpr>(C)) {
      switch (CE->getOpcode()) {
      case Instruction::BitCast:
      case Instruction::PtrToInt:
      case Instruction::PtrToAddr:
      case Instruction::IntToPtr:
      case Instruction::AddrSpaceCast:
        return EvalConstExpr(CE->getOperand(0));
      case Instruction::GetElementPtr: {
        EvalResult base = EvalConstExpr(CE->getOperand(0));
        APInt off(64, 0);
        if (cast<GEPOperator>(CE)->accumulateConstantOffset(DL, off))
          return {base.val + off.getZExtValue(), base.relocGlobal, base.relocTls};
        return base;
      }
      case Instruction::Add: {
        EvalResult a = EvalConstExpr(CE->getOperand(0));
        EvalResult b = EvalConstExpr(CE->getOperand(1));
        return {a.val + b.val, a.relocGlobal || b.relocGlobal, a.relocTls || b.relocTls};
      }
      case Instruction::Sub: {
        EvalResult a = EvalConstExpr(CE->getOperand(0));
        EvalResult b = EvalConstExpr(CE->getOperand(1));
        bool rel = a.relocGlobal && !b.relocGlobal;
        bool relT = a.relocTls && !b.relocTls;
        return {a.val - b.val, rel, relT};
      }
      case Instruction::Mul: {
        EvalResult a = EvalConstExpr(CE->getOperand(0));
        EvalResult b = EvalConstExpr(CE->getOperand(1));
        return {a.val * b.val, false, false};
      }
      case Instruction::Trunc: {
        EvalResult a = EvalConstExpr(CE->getOperand(0));
        unsigned bw = CE->getType()->getIntegerBitWidth();
        uint64_t mask = (bw >= 64) ? ~0ULL : ((1ULL << bw) - 1ULL);
        return {a.val & mask, false, false};
      }
      case Instruction::ZExt:
        return EvalConstExpr(CE->getOperand(0));
      case Instruction::SExt: {
        EvalResult a = EvalConstExpr(CE->getOperand(0));
        unsigned bw = CE->getOperand(0)->getType()->getIntegerBitWidth();
        uint64_t v = a.val;
        if (bw < 64 && (v & (1ULL << (bw - 1))))
          v |= ~((1ULL << bw) - 1ULL);
        return {v, false, false};
      }
      default:
        return {0, false, false};
      }
    }
    return {0, false, false};
  }

  void WriteConstantBytesInto(const Constant *C, std::vector<uint8_t> &buf,
                              uint64_t offset, bool recordRelocs) {
    C = UnwrapAliases(C);
    if (!C || isa<UndefValue>(C) || isa<ConstantAggregateZero>(C)) return;
    if (auto *CI = dyn_cast<ConstantInt>(C)) {
      uint64_t v = CI->getZExtValue();
      size_t sz = (CI->getBitWidth() + 7) / 8;
      if (sz > 8) sz = 8;
      std::memcpy(buf.data() + offset, &v, sz);
    } else if (auto *CF = dyn_cast<ConstantFP>(C)) {
      if (CF->getType()->isFloatTy()) {
        float f = CF->getValueAPF().convertToFloat();
        std::memcpy(buf.data() + offset, &f, 4);
      } else {
        double d = CF->getValueAPF().convertToDouble();
        std::memcpy(buf.data() + offset, &d, 8);
      }
    } else if (auto *CDS = dyn_cast<ConstantDataSequential>(C)) {
      StringRef raw = CDS->getRawDataValues();
      std::memcpy(buf.data() + offset, raw.data(), raw.size());
    } else if (auto *CA = dyn_cast<ConstantArray>(C)) {
      uint64_t elemSz = DL.getTypeAllocSize(CA->getType()->getElementType());
      for (unsigned i = 0; i < CA->getNumOperands(); ++i)
        WriteConstantBytesInto(CA->getOperand(i), buf, offset + i * elemSz, recordRelocs);
    } else if (auto *CS = dyn_cast<ConstantStruct>(C)) {
      const StructLayout *SL = DL.getStructLayout(CS->getType());
      for (unsigned i = 0; i < CS->getNumOperands(); ++i)
        WriteConstantBytesInto(CS->getOperand(i), buf, offset + SL->getElementOffset(i), recordRelocs);
    } else if (auto *CV = dyn_cast<ConstantVector>(C)) {
      uint64_t elemSz = DL.getTypeAllocSize(CV->getType()->getElementType());
      for (unsigned i = 0; i < CV->getNumOperands(); ++i)
        WriteConstantBytesInto(CV->getOperand(i), buf, offset + i * elemSz, recordRelocs);
    } else {
      EvalResult r = EvalConstExpr(C);
      size_t sz = DL.getTypeStoreSize(C->getType());
      if (sz > 8) sz = 8;
      std::memcpy(buf.data() + offset, &r.val, sz);
      if (recordRelocs && r.relocGlobal && sz == 8)
        DataPtrRelocs.push_back(offset);
    }
  }

  static bool IsPairAggregateType(Type *T) {
    if (auto *ST = dyn_cast<StructType>(T))
      return ST->getNumElements() == 2;
    return false;
  }

  bool LowerFunction(Function &F, uint32_t outIdx, bool useWideBranches = false) {
    std::vector<RbcInst> code;

    struct VLoc {
      bool spilled = false;
      uint8_t reg = 0;
      uint64_t off = 0;
      bool operator==(const VLoc &o) const {
        return spilled == o.spilled && (spilled ? off == o.off : reg == o.reg);
      }
      bool operator!=(const VLoc &o) const { return !(*this == o); }
    };

    DenseMap<const Value *, VLoc> vloc;
    DenseMap<const Value *, VLoc> vlocHi; // 2nd slot for 2-element aggregates (cmpxchg, overflow, pair structs)
    DenseMap<const AllocaInst *, uint64_t> allocaOff;
    DenseMap<const GetElementPtrInst *, uint64_t> fusedGeps;
    // Maps (icmp eq/ne i64/ptr %x, 0) whose every user is a CondBrInst condition -> { %x, isEq }
    DenseMap<const ICmpInst *, std::pair<const Value *, bool>> fusedCmps;
    // Zero-cost identity aliases (no-op casts, freeze, expect, redundant zext) -> root Value*
    DenseMap<const Instruction *, const Value *> aliasOf;

    auto resolveAlias = [&](const Value *V) -> const Value * {
      for (unsigned depth = 0; depth < 64; ++depth) {
        auto *I = dyn_cast_or_null<Instruction>(V);
        if (!I) break;
        auto it = aliasOf.find(I);
        if (it == aliasOf.end()) break;
        V = it->second;
      }
      return V;
    };

    auto isGuaranteedZExt = [&](const Value *V, unsigned maxBits) -> bool {
      V = resolveAlias(V);
      if (isa<ICmpInst>(V) || isa<FCmpInst>(V)) return maxBits >= 1;
      if (auto *ZI = dyn_cast<ZExtInst>(V))
        return ZI->getOperand(0)->getType()->getIntegerBitWidth() <= maxBits;
      if (auto *TI = dyn_cast<TruncInst>(V))
        return TI->getType()->getIntegerBitWidth() <= maxBits;
      if (auto *LI = dyn_cast<LoadInst>(V)) {
        if (LI->getType()->isIntegerTy()) {
          unsigned bw = LI->getType()->getIntegerBitWidth();
          return (bw == 8 || bw == 16 || bw == 32) && bw <= maxBits;
        }
        return false;
      }
      if (auto *BO = dyn_cast<BinaryOperator>(V)) {
        if (!BO->getType()->isIntegerTy()) return false;
        unsigned bw = BO->getType()->getIntegerBitWidth();
        if (BO->getOpcode() == Instruction::And) {
          uint64_t lim = (maxBits >= 64) ? ~0ULL : ((1ULL << maxBits) - 1ULL);
          if (auto *CI = dyn_cast<ConstantInt>(BO->getOperand(0)); CI && CI->getBitWidth() <= 64 && CI->getZExtValue() <= lim) return true;
          if (auto *CI = dyn_cast<ConstantInt>(BO->getOperand(1)); CI && CI->getBitWidth() <= 64 && CI->getZExtValue() <= lim) return true;
          return false;
        }
        if (bw < 64 && bw <= maxBits && BO->getOpcode() != Instruction::Or)
          return true;
      }
      return false;
    };

    auto canFuseMemOff = [](uint64_t sz, uint64_t off) -> bool {
      if (sz == 8 && off <= 2040 && (off & 7) == 0) return true;
      return (sz == 1 || sz == 2 || sz == 4 || sz == 8) && off <= 255;
    };

    auto isZeroConst = [](const Value *V) -> bool {
      if (isa<ConstantPointerNull>(V)) return true;
      if (auto *CI = dyn_cast<ConstantInt>(V)) return CI->isZero();
      return false;
    };

    // Pre-pass 1: collect zero-cost identity aliases (eliminates redundant Mov / ZExt / SSA slots)
    for (BasicBlock &BB : F) {
      for (Instruction &I : BB) {
        if (I.getType()->isVoidTy() || IsPairAggregateType(I.getType())) continue;
        const Value *candSrc = nullptr;
        if (auto *CI = dyn_cast<CastInst>(&I)) {
          const Value *src = CI->getOperand(0);
          if (IsPairAggregateType(src->getType())) continue;
          switch (CI->getOpcode()) {
          case Instruction::PtrToInt:
          case Instruction::PtrToAddr:
            if (CI->getType()->isIntegerTy(64)) candSrc = src;
            break;
          case Instruction::IntToPtr:
            if (src->getType()->isIntegerTy(64)) candSrc = src;
            break;
          case Instruction::AddrSpaceCast:
            candSrc = src;
            break;
          case Instruction::BitCast:
            if ((CI->getType()->isIntegerTy(64) || CI->getType()->isDoubleTy()) &&
                (src->getType()->isIntegerTy(64) || src->getType()->isDoubleTy()))
              candSrc = src;
            break;
          case Instruction::ZExt: {
            unsigned srcBw = src->getType()->getIntegerBitWidth();
            if (isGuaranteedZExt(src, srcBw)) candSrc = src;
            break;
          }
          default: break;
          }
        } else if (auto *FI = dyn_cast<FreezeInst>(&I)) {
          if (!IsPairAggregateType(FI->getOperand(0)->getType()))
            candSrc = FI->getOperand(0);
        } else if (auto *II = dyn_cast<IntrinsicInst>(&I)) {
          if (II->getIntrinsicID() == Intrinsic::expect ||
              II->getIntrinsicID() == Intrinsic::expect_with_probability)
            candSrc = II->getArgOperand(0);
        }
        if (candSrc) {
          const Value *root = resolveAlias(candSrc);
          if (root != &I && (isa<Argument>(root) || isa<Instruction>(root)))
            aliasOf[&I] = root;
        }
      }
    }

    for (BasicBlock &BB : F) {
      for (Instruction &I : BB) {
        if (aliasOf.count(&I)) continue;
        if (auto *GEP = dyn_cast<GetElementPtrInst>(&I)) {
          if (GEP->use_empty()) continue;
          APInt apOff(64, 0);
          if (!GEP->accumulateConstantOffset(DL, apOff)) continue;
          int64_t sOff = apOff.getSExtValue();
          if (sOff < 0 || sOff > 2040) continue;
          uint64_t uOff = static_cast<uint64_t>(sOff);
          bool allFusable = true;
          for (const Use &U : GEP->uses()) {
            const User *Usr = U.getUser();
            if (auto *LI = dyn_cast<LoadInst>(Usr)) {
              if (U.getOperandNo() != LoadInst::getPointerOperandIndex() ||
                  IsPairAggregateType(LI->getType()) ||
                  !canFuseMemOff(DL.getTypeStoreSize(LI->getType()), uOff)) {
                allFusable = false;
                break;
              }
            } else if (auto *SI = dyn_cast<StoreInst>(Usr)) {
              if (U.getOperandNo() != StoreInst::getPointerOperandIndex() ||
                  IsPairAggregateType(SI->getValueOperand()->getType()) ||
                  !canFuseMemOff(DL.getTypeStoreSize(SI->getValueOperand()->getType()), uOff)) {
                allFusable = false;
                break;
              }
            } else {
              allFusable = false;
              break;
            }
          }
          if (allFusable) fusedGeps[GEP] = uOff;
          continue;
        }
        if (auto *IC = dyn_cast<ICmpInst>(&I)) {
          auto pred = IC->getPredicate();
          if ((pred != CmpInst::ICMP_EQ && pred != CmpInst::ICMP_NE) || IC->use_empty())
            continue;
          Type *OpTy = IC->getOperand(0)->getType();
          if (!OpTy->isPointerTy() && !(OpTy->isIntegerTy() && OpTy->getIntegerBitWidth() == 64))
            continue;
          const Value *lhsV = IC->getOperand(0);
          const Value *rhsV = IC->getOperand(1);
          const Value *nonZeroVal = nullptr;
          if (isZeroConst(rhsV) && !isZeroConst(lhsV)) nonZeroVal = lhsV;
          else if (isZeroConst(lhsV) && !isZeroConst(rhsV)) nonZeroVal = rhsV;
          if (!nonZeroVal) continue;
          bool allCondBr = true;
          for (const Use &U : IC->uses()) {
            auto *CB = dyn_cast<CondBrInst>(U.getUser());
            if (!CB || U.getOperandNo() != 0) {
              allCondBr = false;
              break;
            }
          }
          if (allCondBr) fusedCmps[IC] = {nonZeroVal, pred == CmpInst::ICMP_EQ};
        }
      }
    }

    // Number basic blocks and instructions in emission order for linear-scan register allocation
    SmallVector<BasicBlock *, 32> bbList;
    DenseMap<const BasicBlock *, uint32_t> bbIdx;
    SmallVector<uint32_t, 32> bbStart, bbEnd;
    DenseMap<const Instruction *, uint32_t> instPos;
    uint32_t curPos = 1; // pos 0 is reserved for incoming parameters
    for (BasicBlock &BB : F) {
      uint32_t b = static_cast<uint32_t>(bbList.size());
      bbList.push_back(&BB);
      bbIdx[&BB] = b;
      bbStart.push_back(curPos++); // PHIs defined at bbStart[b]
      for (Instruction &I : BB) {
        if (isa<PHINode>(&I) || aliasOf.count(&I)) continue;
        instPos[&I] = curPos++;
      }
      bbEnd.push_back(curPos++); // Edge PHI moves occur at bbEnd[b]
    }
    const uint32_t numBBs = static_cast<uint32_t>(bbList.size());

    // Assign SSA slot IDs
    DenseMap<const Value *, uint32_t> slotLo, slotHi;
    SmallVector<uint32_t, 64> slotDefPos;
    SmallVector<uint8_t, 64> slotParamIdx;
    SmallVector<const Value *, 64> slotVal;
    SmallVector<bool, 64> slotIsHi;
    auto addSlot = [&](const Value *V, bool isHi, uint32_t dPos, uint8_t pIdx) -> uint32_t {
      uint32_t id = static_cast<uint32_t>(slotDefPos.size());
      slotDefPos.push_back(dPos);
      slotParamIdx.push_back(pIdx);
      slotVal.push_back(V);
      slotIsHi.push_back(isHi);
      if (V) {
        if (isHi) slotHi[V] = id;
        else slotLo[V] = id;
      }
      return id;
    };

    const uint8_t paramCount = static_cast<uint8_t>(F.arg_size() + (F.isVarArg() ? 1 : 0));
    SmallVector<uint32_t, 8> paramSlotIds;
    {
      uint8_t pIdx = 0;
      for (Argument &Arg : F.args())
        paramSlotIds.push_back(addSlot(&Arg, false, 0, pIdx++));
    }
    uint32_t vaPtrSlot = UINT32_MAX;
    if (F.isVarArg()) {
      vaPtrSlot = addSlot(nullptr, false, 0, static_cast<uint8_t>(paramCount - 1));
      paramSlotIds.push_back(vaPtrSlot);
    }

    bool hasDynamicAlloca = false;
    bool hasLandingPad = false;
    for (uint32_t b = 0; b < numBBs; ++b) {
      BasicBlock *BB = bbList[b];
      for (Instruction &I : *BB) {
        if (auto *AI = dyn_cast<AllocaInst>(&I))
          if (!AI->isStaticAlloca()) hasDynamicAlloca = true;
        if (isa<LandingPadInst>(&I)) hasLandingPad = true;
        if (I.getType()->isVoidTy()) continue;
        if (aliasOf.count(&I)) continue;
        if (auto *GEP = dyn_cast<GetElementPtrInst>(&I); GEP && fusedGeps.count(GEP)) continue;
        if (auto *IC = dyn_cast<ICmpInst>(&I); IC && fusedCmps.count(IC)) continue;
        uint32_t dPos = isa<PHINode>(&I) ? bbStart[b] : instPos[&I];
        addSlot(&I, false, dPos, 0xFFu);
        if (IsPairAggregateType(I.getType()))
          addSlot(&I, true, dPos, 0xFFu);
      }
    }

    const uint32_t numSlots = static_cast<uint32_t>(slotDefPos.size());
    static constexpr uint8_t kMaxSsaRegs = 244u; // r0..r243; leaves sc0..sc7 + frameReg (<= 253)
    std::vector<VLoc> slotLoc(numSlots);
    uint8_t maxRegPlusOne = std::max<uint8_t>(paramCount, 1);
    uint64_t spillBytes = 0;

    if (numSlots <= 16u) {
      for (uint32_t s = 0; s < numSlots; ++s) {
        uint8_t r = static_cast<uint8_t>(s);
        slotLoc[s] = VLoc{false, r, 0};
        if (r + 1 > maxRegPlusOne) maxRegPlusOne = static_cast<uint8_t>(r + 1);
      }
    } else {
      // Compute live intervals [intervalStart[s], intervalEnd[s]] via backward dataflow liveness
      SmallVector<uint32_t, 64> intervalStart(numSlots), intervalEnd(numSlots);
      for (uint32_t s = 0; s < numSlots; ++s) {
        intervalStart[s] = slotDefPos[s];
        intervalEnd[s] = slotDefPos[s];
      }

      auto emitValueSlots = [&](const Value *V, auto &&fn) {
        V = resolveAlias(V);
        auto it = slotLo.find(V);
        if (it != slotLo.end()) fn(it->second);
        auto itH = slotHi.find(V);
        if (itH != slotHi.end()) fn(itH->second);
      };

      auto forEachUsedSlot = [&](const Instruction &I, auto &&fn) {
        if (auto *LI = dyn_cast<LoadInst>(&I)) {
          const Value *p = LI->getPointerOperand();
          if (auto *G = dyn_cast<GetElementPtrInst>(p); G && fusedGeps.count(G))
            p = G->getPointerOperand();
          emitValueSlots(p, fn);
        } else if (auto *SI = dyn_cast<StoreInst>(&I)) {
          const Value *p = SI->getPointerOperand();
          if (auto *G = dyn_cast<GetElementPtrInst>(p); G && fusedGeps.count(G))
            p = G->getPointerOperand();
          emitValueSlots(p, fn);
          emitValueSlots(SI->getValueOperand(), fn);
        } else if (auto *CB = dyn_cast<CondBrInst>(&I)) {
          const Value *c = CB->getCondition();
          if (auto *IC = dyn_cast<ICmpInst>(c)) {
            auto fit = fusedCmps.find(IC);
            if (fit != fusedCmps.end()) c = fit->second.first;
          }
          emitValueSlots(c, fn);
        } else {
          for (const Use &U : I.operands())
            emitValueSlots(U.get(), fn);
          if (auto *II = dyn_cast<IntrinsicInst>(&I)) {
            if (II->getIntrinsicID() == Intrinsic::vastart && vaPtrSlot != UINT32_MAX)
              fn(vaPtrSlot);
          }
        }
      };

      if (static_cast<uint64_t>(numSlots) * static_cast<uint64_t>(numBBs) <= 32000000ULL) {
        std::vector<BitVector> phiDefs(numBBs, BitVector(numSlots));
        std::vector<BitVector> defSet(numBBs, BitVector(numSlots));
        std::vector<BitVector> useSet(numBBs, BitVector(numSlots));
        std::vector<BitVector> liveIn(numBBs, BitVector(numSlots));
        std::vector<BitVector> liveOut(numBBs, BitVector(numSlots));

        for (uint32_t b = 0; b < numBBs; ++b) {
          BasicBlock *BB = bbList[b];
          for (PHINode &PN : BB->phis()) {
            auto it = slotLo.find(&PN);
            if (it != slotLo.end()) { phiDefs[b].set(it->second); defSet[b].set(it->second); }
            auto itH = slotHi.find(&PN);
            if (itH != slotHi.end()) { phiDefs[b].set(itH->second); defSet[b].set(itH->second); }
          }
          for (Instruction &I : *BB) {
            if (isa<PHINode>(&I) || aliasOf.count(&I)) continue;
            if (auto *GEP = dyn_cast<GetElementPtrInst>(&I); GEP && fusedGeps.count(GEP)) continue;
            if (auto *IC = dyn_cast<ICmpInst>(&I); IC && fusedCmps.count(IC)) continue;
            uint32_t pos = instPos[&I];
            forEachUsedSlot(I, [&](uint32_t s) {
              if (!defSet[b].test(s)) useSet[b].set(s);
              if (pos > intervalEnd[s]) intervalEnd[s] = pos;
              if (pos < intervalStart[s]) intervalStart[s] = pos;
            });
            auto it = slotLo.find(&I);
            if (it != slotLo.end()) defSet[b].set(it->second);
            auto itH = slotHi.find(&I);
            if (itH != slotHi.end()) defSet[b].set(itH->second);
          }
        }

        BitVector tmp(numSlots), newOut(numSlots), newIn(numSlots);
        bool changed = true;
        while (changed) {
          changed = false;
          for (int b = static_cast<int>(numBBs) - 1; b >= 0; --b) {
            newOut.reset();
            BasicBlock *BB = bbList[b];
            for (BasicBlock *Succ : successors(BB)) {
              uint32_t sb = bbIdx[Succ];
              tmp = liveIn[sb];
              tmp.reset(phiDefs[sb]);
              newOut |= tmp;
              for (const PHINode &PN : Succ->phis()) {
                const Value *V = PN.getIncomingValueForBlock(BB);
                emitValueSlots(V, [&](uint32_t s) { newOut.set(s); });
              }
            }
            liveOut[b] = newOut;
            newIn = newOut;
            newIn.reset(defSet[b]);
            newIn |= useSet[b];
            if (newIn != liveIn[b]) {
              liveIn[b] = newIn;
              changed = true;
            }
          }
        }

        for (uint32_t b = 0; b < numBBs; ++b) {
          for (int s = liveIn[b].find_first(); s >= 0; s = liveIn[b].find_next(s)) {
            if (bbStart[b] < intervalStart[s]) intervalStart[s] = bbStart[b];
            if (bbStart[b] > intervalEnd[s]) intervalEnd[s] = bbStart[b];
          }
          for (int s = liveOut[b].find_first(); s >= 0; s = liveOut[b].find_next(s)) {
            if (bbEnd[b] > intervalEnd[s]) intervalEnd[s] = bbEnd[b];
          }
        }
      } else {
        // Conservative linear fallback for gigantic generated functions
        for (uint32_t b = 0; b < numBBs; ++b) {
          BasicBlock *BB = bbList[b];
          for (Instruction &I : *BB) {
            if (isa<PHINode>(&I) || aliasOf.count(&I)) continue;
            if (auto *GEP = dyn_cast<GetElementPtrInst>(&I); GEP && fusedGeps.count(GEP)) continue;
            if (auto *IC = dyn_cast<ICmpInst>(&I); IC && fusedCmps.count(IC)) continue;
            uint32_t pos = instPos[&I];
            forEachUsedSlot(I, [&](uint32_t s) {
              if (pos > intervalEnd[s]) intervalEnd[s] = pos;
              if (pos < intervalStart[s]) intervalStart[s] = pos;
            });
          }
          for (BasicBlock *Succ : successors(BB)) {
            for (const PHINode &PN : Succ->phis()) {
              const Value *V = PN.getIncomingValueForBlock(BB);
              emitValueSlots(V, [&](uint32_t s) {
                if (bbEnd[b] > intervalEnd[s]) intervalEnd[s] = bbEnd[b];
                if (bbEnd[b] < intervalStart[s]) intervalStart[s] = bbEnd[b];
              });
            }
          }
        }
        SmallVector<std::pair<uint32_t, uint32_t>, 32> backEdges;
        for (uint32_t b = 0; b < numBBs; ++b) {
          for (BasicBlock *Succ : successors(bbList[b])) {
            uint32_t sb = bbIdx[Succ];
            if (bbStart[sb] <= bbEnd[b])
              backEdges.push_back({bbStart[sb], bbEnd[b]});
          }
        }
        bool extChanged = true;
        while (extChanged) {
          extChanged = false;
          for (auto [lo, hi] : backEdges) {
            for (uint32_t s = 0; s < numSlots; ++s) {
              if (intervalStart[s] < hi && intervalEnd[s] >= lo) {
                if (intervalEnd[s] < hi) { intervalEnd[s] = hi; extChanged = true; }
              }
            }
          }
        }
      }

      // Collect register coalescing hints for PHINodes (all incoming values)
      SmallVector<SmallVector<uint32_t, 4>, 64> hintsOf(numSlots);
      for (BasicBlock &BB : F) {
        for (PHINode &PN : BB.phis()) {
          auto itD = slotLo.find(&PN);
          if (itD == slotLo.end()) continue;
          for (unsigned i = 0; i < PN.getNumIncomingValues(); ++i) {
            auto itS = slotLo.find(resolveAlias(PN.getIncomingValue(i)));
            if (itS != slotLo.end() && itS->second != itD->second) {
              hintsOf[itD->second].push_back(itS->second);
              hintsOf[itS->second].push_back(itD->second);
            }
          }
          auto itDH = slotHi.find(&PN);
          if (itDH != slotHi.end()) {
            for (unsigned i = 0; i < PN.getNumIncomingValues(); ++i) {
              auto itSH = slotHi.find(resolveAlias(PN.getIncomingValue(i)));
              if (itSH != slotHi.end() && itSH->second != itDH->second) {
                hintsOf[itDH->second].push_back(itSH->second);
                hintsOf[itSH->second].push_back(itDH->second);
              }
            }
          }
        }
      }

      struct LiveInterval {
        uint32_t slot;
        uint32_t start;
        uint32_t end;
        uint8_t  paramIdx;
      };
      std::vector<LiveInterval> intervals;
      intervals.reserve(numSlots);
      for (uint32_t s = 0; s < numSlots; ++s)
        intervals.push_back({s, intervalStart[s], intervalEnd[s], slotParamIdx[s]});

      std::sort(intervals.begin(), intervals.end(), [](const LiveInterval &a, const LiveInterval &b) {
        if (a.start != b.start) return a.start < b.start;
        if (a.paramIdx != b.paramIdx) return a.paramIdx < b.paramIdx;
        if (a.end != b.end) return a.end < b.end;
        return a.slot < b.slot;
      });

      struct ActiveReg { uint32_t slot; uint32_t start; uint32_t end; uint8_t reg; };
      struct ActiveSpill { uint32_t end; uint64_t off; };
      SmallVector<ActiveReg, 64> active;
      SmallVector<ActiveSpill, 32> activeSpills;
      SmallVector<std::pair<uint64_t, uint32_t>, 32> freeSpillOffs; // {off, freedAtEnd}
      bool regInUse[256] = {};
      SmallVector<bool, 64> slotAssigned(numSlots, false);

      auto allocSpillOff = [&](uint32_t neededFromStart) -> uint64_t {
        for (size_t i = 0; i < freeSpillOffs.size(); ++i) {
          if (freeSpillOffs[i].second < neededFromStart) {
            uint64_t off = freeSpillOffs[i].first;
            freeSpillOffs.erase(freeSpillOffs.begin() + i);
            return off;
          }
        }
        uint64_t off = spillBytes;
        spillBytes += 8;
        return off;
      };

      for (const LiveInterval &iv : intervals) {
        // Expire finished intervals (strict '<' so dst never aliases an operand of the same inst)
        for (size_t i = 0; i < active.size(); ) {
          if (active[i].end < iv.start) {
            regInUse[active[i].reg] = false;
            active[i] = active.back();
            active.pop_back();
          } else {
            ++i;
          }
        }
        for (size_t i = 0; i < activeSpills.size(); ) {
          if (activeSpills[i].end < iv.start) {
            freeSpillOffs.push_back({activeSpills[i].off, activeSpills[i].end});
            activeSpills[i] = activeSpills.back();
            activeSpills.pop_back();
          } else {
            ++i;
          }
        }

        // Incoming parameters start pre-pinned to r0..r[paramCount-1]
        if (iv.paramIdx != 0xFFu) {
          uint8_t r = iv.paramIdx;
          slotLoc[iv.slot] = VLoc{false, r, 0};
          slotAssigned[iv.slot] = true;
          regInUse[r] = true;
          if (r + 1 > maxRegPlusOne) maxRegPlusOne = static_cast<uint8_t>(r + 1);
          active.push_back({iv.slot, iv.start, iv.end, r});
          continue;
        }

        // Try coalescing hints first, otherwise lowest free register in [0, kMaxSsaRegs)
        int chosen = -1;
        for (uint32_t h : hintsOf[iv.slot]) {
          if (slotAssigned[h] && !slotLoc[h].spilled && !regInUse[slotLoc[h].reg]) {
            chosen = slotLoc[h].reg;
            break;
          }
        }
        if (chosen < 0) {
          for (uint8_t r = 0; r < kMaxSsaRegs; ++r) {
            if (!regInUse[r]) { chosen = r; break; }
          }
        }

        if (chosen >= 0) {
          uint8_t r = static_cast<uint8_t>(chosen);
          slotLoc[iv.slot] = VLoc{false, r, 0};
          slotAssigned[iv.slot] = true;
          regInUse[r] = true;
          if (r + 1 > maxRegPlusOne) maxRegPlusOne = static_cast<uint8_t>(r + 1);
          active.push_back({iv.slot, iv.start, iv.end, r});
        } else {
          // Spill the interval ending farthest in the future (Poletto-Sarkar)
          size_t bestIdx = 0;
          for (size_t i = 1; i < active.size(); ++i)
            if (active[i].end > active[bestIdx].end) bestIdx = i;
          if (!active.empty() && active[bestIdx].end > iv.end) {
            ActiveReg vic = active[bestIdx];
            uint64_t off = allocSpillOff(vic.start);
            slotLoc[vic.slot] = VLoc{true, 0, off};
            activeSpills.push_back({vic.end, off});
            slotLoc[iv.slot] = VLoc{false, vic.reg, 0};
            slotAssigned[iv.slot] = true;
            active[bestIdx] = {iv.slot, iv.start, iv.end, vic.reg};
          } else {
            uint64_t off = allocSpillOff(iv.start);
            slotLoc[iv.slot] = VLoc{true, 0, off};
            slotAssigned[iv.slot] = true;
            activeSpills.push_back({iv.end, off});
          }
        }
      }
    }

    // Populate vloc / vlocHi / paramSlots from allocated slotLoc
    SmallVector<VLoc, 8> paramSlots;
    for (uint32_t pid : paramSlotIds)
      paramSlots.push_back(slotLoc[pid]);
    VLoc vaPtrLoc = (vaPtrSlot != UINT32_MAX) ? slotLoc[vaPtrSlot] : VLoc{};
    for (uint32_t s = 0; s < numSlots; ++s) {
      if (!slotVal[s]) continue;
      if (slotIsHi[s]) vlocHi[slotVal[s]] = slotLoc[s];
      else vloc[slotVal[s]] = slotLoc[s];
    }

    // Place spilled SSA slots first (0..spillBytes -> hits 4-byte MemLoad64Slot/MemStore64Slot),
    // then lay out static allocas after them.
    uint64_t frameSize = spillBytes;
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
      }
    }
    frameSize = (frameSize + 15) & ~15ULL;

    // Reserve 8 scratch registers + optional frameReg above allocated SSA registers
    uint8_t baseScratch = std::max<uint8_t>(maxRegPlusOne, std::max<uint8_t>(paramCount, 1));
    uint8_t sc0 = baseScratch + 0;
    uint8_t sc1 = baseScratch + 1;
    uint8_t sc2 = baseScratch + 2;
    uint8_t sc3 = baseScratch + 3;
    uint8_t sc4 = baseScratch + 4;
    uint8_t sc5 = baseScratch + 5;
    uint8_t sc6 = baseScratch + 6;
    uint8_t sc7 = baseScratch + 7;
    const bool needFrame = (frameSize > 0) || hasDynamicAlloca || hasLandingPad;
    uint8_t frameReg = needFrame ? (baseScratch + 8) : 0;
    uint8_t totalRegs = needFrame ? (baseScratch + 9) : (baseScratch + 8);
    if (totalRegs > 254) {
      errs() << "[rbc-ld] Error: register overflow in '" << F.getName() << "'\n";
      return false;
    }

    auto emit = [&](RbcInst ins) -> uint32_t {
      uint32_t pc = static_cast<uint32_t>(code.size());
      code.push_back(ins);
      return pc;
    };

    auto emitBr = [&](uint8_t narrowOp, uint8_t reg, uint32_t tgt) -> uint32_t {
      if (!useWideBranches) {
        return emit(RbcInst::RI16(narrowOp, reg, static_cast<uint16_t>(tgt)));
      }
      uint8_t wideOp = (narrowOp == OP_Jmp) ? OP_JmpWide
                     : (narrowOp == OP_BrTrue) ? OP_BrTrueWide
                     : (narrowOp == OP_BrFalse) ? OP_BrFalseWide
                     : OP_ExPushHandlerWide;
      uint32_t pc = emit(RbcInst::RRR(wideOp, reg, 0, 0));
      emit(RbcInst::RawU32(tgt));
      return pc;
    };

    auto patchBr = [&](uint32_t pc, uint32_t tgt) {
      if (!useWideBranches) {
        code[pc].a = static_cast<uint8_t>(tgt & 0xFFu);
        code[pc].b = static_cast<uint8_t>((tgt >> 8) & 0xFFu);
      } else {
        code[pc + 1u] = RbcInst::RawU32(tgt);
      }
    };

    auto emitLoadImm = [&](uint8_t dst, int64_t val) {
      if (val >= -32768LL && val <= 32767LL) {
        emit(RbcInst::RI16(OP_LoadImm16, dst, static_cast<uint16_t>(static_cast<int16_t>(val))));
      } else {
        uint32_t cIdx = B.AddIntConst(val);
        if (cIdx <= 65535u) {
          emit(RbcInst::RI16(OP_LoadConst, dst, static_cast<uint16_t>(cIdx)));
        } else {
          emit(RbcInst::RRR(OP_LoadConst32, dst, 0, 0));
          emit(RbcInst::RawU32(cIdx));
        }
      }
    };

    auto emitCallByIdx = [&](uint8_t dst, uint32_t fIdx) {
      if (fIdx <= 65535u) {
        emit(RbcInst::RI16(OP_Call, dst, static_cast<uint16_t>(fIdx)));
      } else {
        emit(RbcInst::RRR(OP_Call32, dst, 0, 0));
        emit(RbcInst::RawU32(fIdx));
      }
    };

    auto loadLoc = [&](const VLoc &loc, uint8_t tmp) -> uint8_t {
      if (!loc.spilled) return loc.reg;
      if (loc.off == 0) {
        emit(RbcInst::RRR(OP_MemLoad64, tmp, frameReg, 0));
      } else if (loc.off <= 2040 && (loc.off & 7) == 0) {
        emit(RbcInst::RRR(OP_MemLoad64Slot, tmp, frameReg, static_cast<uint8_t>(loc.off / 8)));
      } else {
        emitLoadImm(sc5, static_cast<int64_t>(loc.off));
        emit(RbcInst::RRR(OP_AddI64, sc5, frameReg, sc5));
        emit(RbcInst::RRR(OP_MemLoad64, tmp, sc5, 0));
      }
      return tmp;
    };

    auto storeLoc = [&](const VLoc &loc, uint8_t valReg) {
      if (!loc.spilled) {
        if (loc.reg != valReg) emit(RbcInst::RRR(OP_Mov, loc.reg, valReg));
        return;
      }
      if (loc.off == 0) {
        emit(RbcInst::RRR(OP_MemStore64, frameReg, valReg, 0));
      } else if (loc.off <= 2040 && (loc.off & 7) == 0) {
        emit(RbcInst::RRR(OP_MemStore64Slot, frameReg, valReg, static_cast<uint8_t>(loc.off / 8)));
      } else {
        emitLoadImm(sc5, static_cast<int64_t>(loc.off));
        emit(RbcInst::RRR(OP_AddI64, sc5, frameReg, sc5));
        emit(RbcInst::RRR(OP_MemStore64, sc5, valReg, 0));
      }
    };

    auto dstRegOf = [&](const Value *V, uint8_t tmp) -> uint8_t {
      const VLoc &loc = vloc[V];
      return loc.spilled ? tmp : loc.reg;
    };

    auto commitDst = [&](const Value *V, uint8_t valReg) {
      const VLoc &loc = vloc[V];
      if (loc.spilled) storeLoc(loc, valReg);
      else if (loc.reg != valReg) emit(RbcInst::RRR(OP_Mov, loc.reg, valReg));
    };

    auto materializeConst = [&](const Constant *C, uint8_t tmp) {
      EvalResult r = EvalConstExpr(C);
      if (r.relocTls && B.tlsBaseGlobalIdx != kNoEntryIndex) {
        emit(RbcInst::RI16(OP_LoadGlobal, tmp, static_cast<uint16_t>(B.tlsBaseGlobalIdx)));
        if (r.val != 0) {
          emitLoadImm(sc5, static_cast<int64_t>(r.val));
          emit(RbcInst::RRR(OP_AddI64, tmp, tmp, sc5));
        }
      } else if (r.relocGlobal && B.memBaseGlobalIdx != kNoEntryIndex) {
        emit(RbcInst::RI16(OP_LoadGlobal, tmp, static_cast<uint16_t>(B.memBaseGlobalIdx)));
        if (r.val != 0) {
          emitLoadImm(sc5, static_cast<int64_t>(r.val));
          emit(RbcInst::RRR(OP_AddI64, tmp, tmp, sc5));
        }
      } else {
        emitLoadImm(tmp, static_cast<int64_t>(r.val));
      }
    };

    auto materializeConstHi = [&](const Constant *C, uint8_t tmp) {
      if (auto *CS = dyn_cast<ConstantStruct>(C); CS && CS->getNumOperands() >= 2) {
        materializeConst(CS->getOperand(1), tmp);
      } else {
        emitLoadImm(tmp, 0);
      }
    };

    auto materialize = [&](const Value *V, uint8_t tmp) -> uint8_t {
      V = resolveAlias(V);
      auto it = vloc.find(V);
      if (it != vloc.end()) return loadLoc(it->second, tmp);
      if (auto *C = dyn_cast<Constant>(V)) {
        materializeConst(C, tmp);
        return tmp;
      }
      emitLoadImm(tmp, 0);
      return tmp;
    };

    auto materializeHi = [&](const Value *V, uint8_t tmp) -> uint8_t {
      V = resolveAlias(V);
      auto it = vlocHi.find(V);
      if (it != vlocHi.end()) return loadLoc(it->second, tmp);
      if (auto *C = dyn_cast<Constant>(V)) {
        materializeConstHi(C, tmp);
        return tmp;
      }
      emitLoadImm(tmp, 0);
      return tmp;
    };

    auto emitAddImm = [&](uint8_t dst, uint8_t src, int64_t imm, uint8_t tmp) {
      if (imm == 0) {
        if (dst != src) emit(RbcInst::RRR(OP_Mov, dst, src));
      } else if (imm >= -128LL && imm <= 127LL) {
        emit(RbcInst::RRR(OP_AddI64Imm, dst, src, static_cast<uint8_t>(static_cast<int8_t>(imm))));
      } else {
        emitLoadImm(tmp, imm);
        emit(RbcInst::RRR(OP_AddI64, dst, src, tmp));
      }
    };

    // Prologue: allocate linear stack frame & spill only spilled incoming params
    if (needFrame) {
      emit(RbcInst::RI16(OP_LoadGlobal, frameReg, static_cast<uint16_t>(B.spGlobalIdx)));
      if (frameSize > 0) {
        emitAddImm(frameReg, frameReg, -static_cast<int64_t>(frameSize), sc0);
        emit(RbcInst::RI16(OP_StoreGlobal, frameReg, static_cast<uint16_t>(B.spGlobalIdx)));
      }
      for (uint8_t p = 0; p < paramCount; ++p)
        if (paramSlots[p].spilled) storeLoc(paramSlots[p], p);
    }

    auto emitEpilogue = [&]() {
      if (needFrame) {
        if (frameSize > 0) {
          emitAddImm(sc1, frameReg, static_cast<int64_t>(frameSize), sc0);
          emit(RbcInst::RI16(OP_StoreGlobal, sc1, static_cast<uint16_t>(B.spGlobalIdx)));
        } else {
          emit(RbcInst::RI16(OP_StoreGlobal, frameReg, static_cast<uint16_t>(B.spGlobalIdx)));
        }
      }
    };

    DenseMap<const BasicBlock *, uint32_t> bbPc;
    struct Patch { uint32_t pc; const BasicBlock *target; };
    std::vector<Patch> patches;

    // Unified hybrid (reg + spill) parallel PHI move emitter using sc0/sc4/sc5
    auto emitPhiMoves = [&](const BasicBlock *From, const BasicBlock *To) {
      if (To->phis().empty()) return;
      SmallVector<std::pair<VLoc, VLoc>, 8> moves;
      SmallVector<std::pair<VLoc, const Value *>, 8> constMoves;
      SmallVector<std::pair<VLoc, const Value *>, 8> constMovesHi;
      for (const PHINode &PN : To->phis()) {
        VLoc dst = vloc[&PN];
        const Value *V = resolveAlias(PN.getIncomingValueForBlock(From));
        auto it = vloc.find(V);
        if (it != vloc.end()) {
          if (it->second != dst) moves.push_back({dst, it->second});
          if (IsPairAggregateType(PN.getType())) {
            VLoc dHi = vlocHi[&PN];
            VLoc sHi = vlocHi[V];
            if (sHi != dHi) moves.push_back({dHi, sHi});
          }
        } else {
          constMoves.push_back({dst, V});
          if (IsPairAggregateType(PN.getType()))
            constMovesHi.push_back({vlocHi[&PN], V});
        }
      }
      auto copyLoc = [&](const VLoc &dst, const VLoc &src) {
        if (dst == src) return;
        if (!dst.spilled && !src.spilled) {
          emit(RbcInst::RRR(OP_Mov, dst.reg, src.reg));
        } else if (!dst.spilled && src.spilled) {
          loadLoc(src, dst.reg);
        } else if (dst.spilled && !src.spilled) {
          storeLoc(dst, src.reg);
        } else {
          loadLoc(src, sc0);
          storeLoc(dst, sc0);
        }
      };
      while (!moves.empty()) {
        size_t ready = moves.size();
        for (size_t i = 0; i < moves.size(); ++i) {
          const VLoc &d = moves[i].first;
          bool usedAsSrc = false;
          for (size_t j = 0; j < moves.size(); ++j)
            if (j != i && moves[j].second == d) { usedAsSrc = true; break; }
          if (!usedAsSrc) { ready = i; break; }
        }
        if (ready < moves.size()) {
          copyLoc(moves[ready].first, moves[ready].second);
          moves.erase(moves.begin() + ready);
        } else {
          VLoc saved = moves[0].first;
          VLoc tmpLoc{false, sc4, 0};
          copyLoc(tmpLoc, saved);
          for (auto &m : moves)
            if (m.second == saved) m.second = tmpLoc;
        }
      }
      for (auto &cm : constMoves) {
        if (!cm.first.spilled) materialize(cm.second, cm.first.reg);
        else {
          uint8_t r = materialize(cm.second, sc0);
          storeLoc(cm.first, r);
        }
      }
      for (auto &cm : constMovesHi) {
        if (!cm.first.spilled) materializeHi(cm.second, cm.first.reg);
        else {
          uint8_t r = materializeHi(cm.second, sc0);
          storeLoc(cm.first, r);
        }
      }
    };

    auto maskFrom = [&](uint8_t dst, uint8_t src, unsigned bits) {
      if (bits >= 64) {
        if (dst != src) emit(RbcInst::RRR(OP_Mov, dst, src));
      } else if (bits == 32) {
        emit(RbcInst::RRR(OP_ZExt32To64, dst, src));
      } else if (bits <= 8) {
        emit(RbcInst::RRR(OP_AndImm8, dst, src, static_cast<uint8_t>((1u << bits) - 1u)));
      } else {
        uint64_t mask = (1ULL << bits) - 1ULL;
        emitLoadImm(sc5, static_cast<int64_t>(mask));
        emit(RbcInst::RRR(OP_And, dst, src, sc5));
      }
    };

    auto maskForBits = [&](uint8_t dst, unsigned bits) {
      if (bits >= 64) return;
      maskFrom(dst, dst, bits);
    };

    auto sextForBits = [&](uint8_t dst, uint8_t src, unsigned bits) {
      if (bits == 8) emit(RbcInst::RRR(OP_SExt8To64, dst, src));
      else if (bits == 16) emit(RbcInst::RRR(OP_SExt16To64, dst, src));
      else if (bits == 32) emit(RbcInst::RRR(OP_SExt32To64, dst, src));
      else if (bits < 64) {
        int64_t sh = 64 - bits;
        emitLoadImm(sc5, sh);
        emit(RbcInst::RRR(OP_Shl, dst, src, sc5));
        emit(RbcInst::RRR(OP_ShrS, dst, dst, sc5));
      } else if (dst != src) {
        emit(RbcInst::RRR(OP_Mov, dst, src));
      }
    };

    auto emitMemLoadSized = [&](uint8_t dst, uint8_t ptr, uint64_t sz) {
      if (sz == 1 || sz == 2 || sz == 4 || sz == 8) {
        uint8_t op = (sz == 1) ? OP_MemLoad8U : (sz == 2) ? OP_MemLoad16U
                   : (sz == 4) ? OP_MemLoad32U : OP_MemLoad64;
        emit(RbcInst::RRR(op, dst, ptr, 0));
        return;
      }
      if (sz > 8) {
        errs() << "[rbc-ld] WARNING: load of size " << sz << " in '" << F.getName() << "'\n";
        sz = 8;
      }
      // Exact little-endian load for non-power-of-two bitfield widths (3, 5, 6, 7 bytes)
      if (ptr != sc4) emit(RbcInst::RRR(OP_Mov, sc4, ptr));
      emitLoadImm(sc5, 0);
      uint64_t off = 0;
      while (off < sz) {
        uint64_t rem = sz - off;
        uint64_t step = (rem >= 4) ? 4 : (rem >= 2) ? 2 : 1;
        uint8_t op = (step == 4) ? OP_MemLoad32U : (step == 2) ? OP_MemLoad16U : OP_MemLoad8U;
        uint8_t addrReg = sc4;
        if (off > 0) {
          emitLoadImm(sc6, static_cast<int64_t>(off));
          emit(RbcInst::RRR(OP_AddI64, sc6, sc4, sc6));
          addrReg = sc6;
        }
        emit(RbcInst::RRR(op, sc7, addrReg, 0));
        if (off > 0) {
          emitLoadImm(sc6, static_cast<int64_t>(off * 8));
          emit(RbcInst::RRR(OP_Shl, sc7, sc7, sc6));
        }
        emit(RbcInst::RRR(OP_Or, sc5, sc5, sc7));
        off += step;
      }
      if (dst != sc5) emit(RbcInst::RRR(OP_Mov, dst, sc5));
    };

    auto emitMemStoreSized = [&](uint8_t ptr, uint8_t val, uint64_t sz) {
      if (sz == 1 || sz == 2 || sz == 4 || sz == 8) {
        uint8_t op = (sz == 1) ? OP_MemStore8 : (sz == 2) ? OP_MemStore16
                   : (sz == 4) ? OP_MemStore32 : OP_MemStore64;
        emit(RbcInst::RRR(op, ptr, val, 0));
        return;
      }
      if (sz > 8) {
        errs() << "[rbc-ld] WARNING: store of size " << sz << " in '" << F.getName() << "'\n";
        sz = 8;
      }
      // Exact little-endian store for non-power-of-two bitfield widths (3, 5, 6, 7 bytes)
      // so adjacent struct/bitfield bytes are never overwritten.
      if (ptr != sc4) emit(RbcInst::RRR(OP_Mov, sc4, ptr));
      if (val != sc5) emit(RbcInst::RRR(OP_Mov, sc5, val));
      uint64_t off = 0;
      while (off < sz) {
        uint64_t rem = sz - off;
        uint64_t step = (rem >= 4) ? 4 : (rem >= 2) ? 2 : 1;
        uint8_t op = (step == 4) ? OP_MemStore32 : (step == 2) ? OP_MemStore16 : OP_MemStore8;
        uint8_t addrReg = sc4;
        if (off > 0) {
          emitLoadImm(sc6, static_cast<int64_t>(off));
          emit(RbcInst::RRR(OP_AddI64, sc6, sc4, sc6));
          addrReg = sc6;
        }
        uint8_t valReg = sc5;
        if (off > 0) {
          emitLoadImm(sc7, static_cast<int64_t>(off * 8));
          emit(RbcInst::RRR(OP_ShrU, sc7, sc5, sc7));
          valReg = sc7;
        }
        emit(RbcInst::RRR(op, addrReg, valReg, 0));
        off += step;
      }
    };

    auto emitMemLoadWithOff = [&](uint8_t dst, uint8_t ptr, uint64_t sz, uint64_t off) {
      if (sz == 8 && off > 0 && off <= 2040 && (off & 7) == 0) {
        emit(RbcInst::RRR(OP_MemLoad64Slot, dst, ptr, static_cast<uint8_t>(off / 8)));
        return;
      }
      if ((sz == 1 || sz == 2 || sz == 4 || sz == 8) && off <= 255) {
        uint8_t op = (sz == 1) ? OP_MemLoad8U : (sz == 2) ? OP_MemLoad16U
                   : (sz == 4) ? OP_MemLoad32U : OP_MemLoad64;
        emit(RbcInst::RRR(op, dst, ptr, static_cast<uint8_t>(off)));
        return;
      }
      if (off != 0) {
        emitAddImm(sc4, ptr, static_cast<int64_t>(off), sc5);
        ptr = sc4;
      }
      emitMemLoadSized(dst, ptr, sz);
    };

    auto emitMemStoreWithOff = [&](uint8_t ptr, uint8_t val, uint64_t sz, uint64_t off) {
      if (sz == 8 && off > 0 && off <= 2040 && (off & 7) == 0) {
        emit(RbcInst::RRR(OP_MemStore64Slot, ptr, val, static_cast<uint8_t>(off / 8)));
        return;
      }
      if ((sz == 1 || sz == 2 || sz == 4 || sz == 8) && off <= 255) {
        uint8_t op = (sz == 1) ? OP_MemStore8 : (sz == 2) ? OP_MemStore16
                   : (sz == 4) ? OP_MemStore32 : OP_MemStore64;
        emit(RbcInst::RRR(op, ptr, val, static_cast<uint8_t>(off)));
        return;
      }
      if (off != 0) {
        emitAddImm(sc4, ptr, static_cast<int64_t>(off), sc5);
        ptr = sc4;
      }
      emitMemStoreSized(ptr, val, sz);
    };

    for (uint32_t bi = 0; bi < numBBs; ++bi) {
      BasicBlock &BB = *bbList[bi];
      const BasicBlock *nextBB = (bi + 1u < numBBs) ? bbList[bi + 1u] : nullptr;
      bbPc[&BB] = static_cast<uint32_t>(code.size());
      for (Instruction &I : BB) {
        if (isa<PHINode>(&I) || aliasOf.count(&I)) continue;

        if (auto *AI = dyn_cast<AllocaInst>(&I)) {
          uint8_t dst = dstRegOf(AI, sc0);
          if (AI->isStaticAlloca()) {
            uint64_t off = allocaOff.lookup(AI);
            emitAddImm(dst, frameReg, static_cast<int64_t>(off), sc1);
          } else {
            uint8_t cnt = materialize(AI->getArraySize(), sc1);
            uint64_t elemSz = DL.getTypeAllocSize(AI->getAllocatedType());
            emitLoadImm(sc2, static_cast<int64_t>(elemSz));
            emit(RbcInst::RRR(OP_MulI64, sc1, cnt, sc2));
            emitLoadImm(sc2, 15);
            emit(RbcInst::RRR(OP_AddI64, sc1, sc1, sc2));
            emitLoadImm(sc2, ~15LL);
            emit(RbcInst::RRR(OP_And, sc1, sc1, sc2));
            emit(RbcInst::RI16(OP_LoadGlobal, sc2, static_cast<uint16_t>(B.spGlobalIdx)));
            emit(RbcInst::RRR(OP_SubI64, dst, sc2, sc1));
            emit(RbcInst::RI16(OP_StoreGlobal, dst, static_cast<uint16_t>(B.spGlobalIdx)));
          }
          commitDst(AI, dst);
          continue;
        }

        if (auto *BO = dyn_cast<BinaryOperator>(&I)) {
          uint8_t dst = dstRegOf(BO, sc2);
          unsigned bw = BO->getType()->isIntegerTy() ? BO->getType()->getIntegerBitWidth() : 64;
          bool is32 = (bw == 32);
          bool isF32 = BO->getType()->isFloatTy();

          // Compact immediate fast paths for Add / Sub / And
          if (BO->getOpcode() == Instruction::Add) {
            const Value *op0 = BO->getOperand(0), *op1 = BO->getOperand(1);
            const ConstantInt *ci = dyn_cast<ConstantInt>(op1);
            const Value *varOp = op0;
            if (!ci) { ci = dyn_cast<ConstantInt>(op0); varOp = op1; }
            if (ci && ci->getBitWidth() <= 64) {
              int64_t imm = ci->getSExtValue();
              if (imm >= -128LL && imm <= 127LL) {
                uint8_t lhs = materialize(varOp, sc0);
                emitAddImm(dst, lhs, imm, sc1);
                maskForBits(dst, bw);
                commitDst(BO, dst);
                continue;
              }
            }
          } else if (BO->getOpcode() == Instruction::Sub) {
            if (auto *ci = dyn_cast<ConstantInt>(BO->getOperand(1)); ci && ci->getBitWidth() <= 64) {
              int64_t imm = ci->getSExtValue();
              if (imm >= -127LL && imm <= 128LL) {
                uint8_t lhs = materialize(BO->getOperand(0), sc0);
                emitAddImm(dst, lhs, -imm, sc1);
                maskForBits(dst, bw);
                commitDst(BO, dst);
                continue;
              }
            }
          } else if (BO->getOpcode() == Instruction::And) {
            const Value *op0 = BO->getOperand(0), *op1 = BO->getOperand(1);
            const ConstantInt *ci = dyn_cast<ConstantInt>(op1);
            const Value *varOp = op0;
            if (!ci) { ci = dyn_cast<ConstantInt>(op0); varOp = op1; }
            if (ci && ci->getBitWidth() <= 64 && ci->getZExtValue() <= 255ULL) {
              uint8_t lhs = materialize(varOp, sc0);
              emit(RbcInst::RRR(OP_AndImm8, dst, lhs, static_cast<uint8_t>(ci->getZExtValue())));
              commitDst(BO, dst);
              continue;
            }
          }

          uint8_t lhs = materialize(BO->getOperand(0), sc0);
          uint8_t rhs = materialize(BO->getOperand(1), sc1);

          switch (BO->getOpcode()) {
          case Instruction::Add:  emit(RbcInst::RRR(OP_AddI64, dst, lhs, rhs)); maskForBits(dst, bw); break;
          case Instruction::Sub:  emit(RbcInst::RRR(OP_SubI64, dst, lhs, rhs)); maskForBits(dst, bw); break;
          case Instruction::Mul:  emit(RbcInst::RRR(OP_MulI64, dst, lhs, rhs)); maskForBits(dst, bw); break;
          case Instruction::SDiv:
            if (bw < 32) {
              sextForBits(sc3, lhs, bw);
              sextForBits(sc4, rhs, bw);
              emit(RbcInst::RRR(OP_SDivI64, dst, sc3, sc4));
              maskForBits(dst, bw);
            } else {
              emit(RbcInst::RRR(is32 ? OP_SDivI32 : OP_SDivI64, dst, lhs, rhs));
              maskForBits(dst, bw);
            }
            break;
          case Instruction::UDiv:
            if (bw < 32) {
              if (lhs != sc3) emit(RbcInst::RRR(OP_Mov, sc3, lhs));
              maskForBits(sc3, bw);
              if (rhs != sc4) emit(RbcInst::RRR(OP_Mov, sc4, rhs));
              maskForBits(sc4, bw);
              emit(RbcInst::RRR(OP_UDivI64, dst, sc3, sc4));
              maskForBits(dst, bw);
            } else {
              emit(RbcInst::RRR(is32 ? OP_UDivI32 : OP_UDivI64, dst, lhs, rhs));
              maskForBits(dst, bw);
            }
            break;
          case Instruction::SRem:
            if (bw < 32) {
              sextForBits(sc3, lhs, bw);
              sextForBits(sc4, rhs, bw);
              emit(RbcInst::RRR(OP_SRemI64, dst, sc3, sc4));
              maskForBits(dst, bw);
            } else {
              emit(RbcInst::RRR(is32 ? OP_SRemI32 : OP_SRemI64, dst, lhs, rhs));
              maskForBits(dst, bw);
            }
            break;
          case Instruction::URem:
            if (bw < 32) {
              if (lhs != sc3) emit(RbcInst::RRR(OP_Mov, sc3, lhs));
              maskForBits(sc3, bw);
              if (rhs != sc4) emit(RbcInst::RRR(OP_Mov, sc4, rhs));
              maskForBits(sc4, bw);
              emit(RbcInst::RRR(OP_URemI64, dst, sc3, sc4));
              maskForBits(dst, bw);
            } else {
              emit(RbcInst::RRR(is32 ? OP_URemI32 : OP_URemI64, dst, lhs, rhs));
              maskForBits(dst, bw);
            }
            break;
          case Instruction::And:  emit(RbcInst::RRR(OP_And, dst, lhs, rhs)); break;
          case Instruction::Or:   emit(RbcInst::RRR(OP_Or, dst, lhs, rhs)); break;
          case Instruction::Xor:  emit(RbcInst::RRR(OP_Xor, dst, lhs, rhs)); maskForBits(dst, bw); break;
          case Instruction::Shl:  emit(RbcInst::RRR(is32 ? OP_Shl32 : OP_Shl, dst, lhs, rhs)); maskForBits(dst, bw); break;
          case Instruction::LShr:
            if (bw < 64 && bw != 32) {
              if (lhs != sc3) emit(RbcInst::RRR(OP_Mov, sc3, lhs));
              maskForBits(sc3, bw);
              emit(RbcInst::RRR(OP_ShrU, dst, sc3, rhs));
            } else {
              emit(RbcInst::RRR(is32 ? OP_ShrU32 : OP_ShrU, dst, lhs, rhs));
            }
            break;
          case Instruction::AShr:
            if (is32) { emit(RbcInst::RRR(OP_ShrS32, dst, lhs, rhs)); emit(RbcInst::RRR(OP_ZExt32To64, dst, dst)); }
            else { sextForBits(sc3, lhs, bw); emit(RbcInst::RRR(OP_ShrS, dst, sc3, rhs)); maskForBits(dst, bw); }
            break;
          case Instruction::FAdd: emit(RbcInst::RRR(isF32 ? OP_FAddF32 : OP_FAddF64, dst, lhs, rhs)); break;
          case Instruction::FSub: emit(RbcInst::RRR(isF32 ? OP_FSubF32 : OP_FSubF64, dst, lhs, rhs)); break;
          case Instruction::FMul: emit(RbcInst::RRR(isF32 ? OP_FMulF32 : OP_FMulF64, dst, lhs, rhs)); break;
          case Instruction::FDiv: emit(RbcInst::RRR(isF32 ? OP_FDivF32 : OP_FDivF64, dst, lhs, rhs)); break;
          default:
            errs() << "[rbc-ld] Unsupported binop in '" << F.getName() << "': " << BO->getOpcodeName() << "\n";
            return false;
          }
          commitDst(BO, dst);
          continue;
        }

        if (auto *UO = dyn_cast<UnaryOperator>(&I)) {
          if (UO->getOpcode() == Instruction::FNeg) {
            uint8_t dst = dstRegOf(UO, sc1);
            uint8_t src = materialize(UO->getOperand(0), sc0);
            emit(RbcInst::RRR(UO->getType()->isFloatTy() ? OP_FNegF32 : OP_FNegF64, dst, src));
            commitDst(UO, dst);
            continue;
          }
        }

        if (auto *IC = dyn_cast<ICmpInst>(&I)) {
          if (fusedCmps.count(IC)) continue;
          uint8_t dst = dstRegOf(IC, sc2);
          unsigned bw = IC->getOperand(0)->getType()->isIntegerTy()
                            ? IC->getOperand(0)->getType()->getIntegerBitWidth()
                            : 64;
          auto pred = IC->getPredicate();

          // Compact immediate equality / inequality (4 bytes vs 8..24 bytes)
          if (pred == CmpInst::ICMP_EQ || pred == CmpInst::ICMP_NE) {
            auto tryConstI8 = [&](const Value *V, int8_t &outImm) -> bool {
              if (isa<ConstantPointerNull>(V)) { outImm = 0; return true; }
              if (auto *CI = dyn_cast<ConstantInt>(V); CI && CI->getBitWidth() <= 64) {
                int64_t v = (bw < 64) ? static_cast<int64_t>(CI->getZExtValue()) : CI->getSExtValue();
                if (v >= -128LL && v <= 127LL) { outImm = static_cast<int8_t>(v); return true; }
              }
              return false;
            };
            int8_t imm8 = 0;
            const Value *varOp = nullptr;
            if (tryConstI8(IC->getOperand(1), imm8)) varOp = IC->getOperand(0);
            else if (tryConstI8(IC->getOperand(0), imm8)) varOp = IC->getOperand(1);
            if (varOp) {
              uint8_t lhs = materialize(varOp, sc0);
              if (bw < 64 && !isGuaranteedZExt(varOp, bw)) {
                maskFrom(sc3, lhs, bw);
                lhs = sc3;
              }
              emit(RbcInst::RRR(pred == CmpInst::ICMP_EQ ? OP_ICmpEqImm : OP_ICmpNeImm,
                                dst, lhs, static_cast<uint8_t>(imm8)));
              commitDst(IC, dst);
              continue;
            }
          }

          uint8_t lhs = materialize(IC->getOperand(0), sc0);
          uint8_t rhs = materialize(IC->getOperand(1), sc1);
          if (IC->isSigned() && bw < 64) {
            if (auto *CI = dyn_cast<ConstantInt>(IC->getOperand(0)); CI && CI->getBitWidth() <= 64) {
              emitLoadImm(sc3, CI->getSExtValue()); lhs = sc3;
            } else {
              sextForBits(sc3, lhs, bw); lhs = sc3;
            }
            if (auto *CI = dyn_cast<ConstantInt>(IC->getOperand(1)); CI && CI->getBitWidth() <= 64) {
              emitLoadImm(sc4, CI->getSExtValue()); rhs = sc4;
            } else {
              sextForBits(sc4, rhs, bw); rhs = sc4;
            }
          } else if (bw < 64) {
            if (!isa<ConstantInt>(IC->getOperand(0)) && !isGuaranteedZExt(IC->getOperand(0), bw)) {
              maskFrom(sc3, lhs, bw);
              lhs = sc3;
            }
            if (!isa<ConstantInt>(IC->getOperand(1)) && !isGuaranteedZExt(IC->getOperand(1), bw)) {
              maskFrom(sc4, rhs, bw);
              rhs = sc4;
            }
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
          default:
            errs() << "[rbc-ld] Unsupported icmp pred in '" << F.getName() << "'\n";
            return false;
          }
          commitDst(IC, dst);
          continue;
        }

        if (auto *FC = dyn_cast<FCmpInst>(&I)) {
          uint8_t dst = dstRegOf(FC, sc2);
          uint8_t lhs = materialize(FC->getOperand(0), sc0);
          uint8_t rhs = materialize(FC->getOperand(1), sc1);
          bool f32 = FC->getOperand(0)->getType()->isFloatTy();
          uint8_t opEq = f32 ? OP_FCmpEqF32 : OP_FCmpEq;
          uint8_t opLt = f32 ? OP_FCmpLtF32 : OP_FCmpLt;
          uint8_t opLe = f32 ? OP_FCmpLeF32 : OP_FCmpLe;
          auto emitOrd = [&](uint8_t outReg) {
            emit(RbcInst::RRR(opEq, sc3, lhs, lhs));
            emit(RbcInst::RRR(opEq, sc4, rhs, rhs));
            emit(RbcInst::RRR(OP_And, outReg, sc3, sc4));
          };
          switch (FC->getPredicate()) {
          case CmpInst::FCMP_FALSE: emitLoadImm(dst, 0); break;
          case CmpInst::FCMP_TRUE:  emitLoadImm(dst, 1); break;
          case CmpInst::FCMP_OEQ:   emit(RbcInst::RRR(opEq, dst, lhs, rhs)); break;
          case CmpInst::FCMP_OLT:   emit(RbcInst::RRR(opLt, dst, lhs, rhs)); break;
          case CmpInst::FCMP_OLE:   emit(RbcInst::RRR(opLe, dst, lhs, rhs)); break;
          case CmpInst::FCMP_OGT:   emit(RbcInst::RRR(opLt, dst, rhs, lhs)); break;
          case CmpInst::FCMP_OGE:   emit(RbcInst::RRR(opLe, dst, rhs, lhs)); break;
          case CmpInst::FCMP_ORD:   emitOrd(dst); break;
          case CmpInst::FCMP_UNO:
            emitOrd(dst);
            emitLoadImm(sc5, 1);
            emit(RbcInst::RRR(OP_Xor, dst, dst, sc5));
            break;
          case CmpInst::FCMP_ONE:
            emitOrd(sc3);
            emit(RbcInst::RRR(opEq, dst, lhs, rhs));
            emitLoadImm(sc5, 1);
            emit(RbcInst::RRR(OP_Xor, dst, dst, sc5));
            emit(RbcInst::RRR(OP_And, dst, dst, sc3));
            break;
          case CmpInst::FCMP_UNE:
            emit(RbcInst::RRR(opEq, dst, lhs, rhs));
            emitLoadImm(sc5, 1);
            emit(RbcInst::RRR(OP_Xor, dst, dst, sc5));
            break;
          case CmpInst::FCMP_UEQ:
            emitOrd(sc3);
            emitLoadImm(sc5, 1);
            emit(RbcInst::RRR(OP_Xor, sc3, sc3, sc5)); // uno
            emit(RbcInst::RRR(opEq, dst, lhs, rhs));
            emit(RbcInst::RRR(OP_Or, dst, dst, sc3));
            break;
          case CmpInst::FCMP_ULT:
            emit(RbcInst::RRR(opLe, dst, rhs, lhs));
            emitLoadImm(sc5, 1);
            emit(RbcInst::RRR(OP_Xor, dst, dst, sc5));
            break;
          case CmpInst::FCMP_ULE:
            emit(RbcInst::RRR(opLt, dst, rhs, lhs));
            emitLoadImm(sc5, 1);
            emit(RbcInst::RRR(OP_Xor, dst, dst, sc5));
            break;
          case CmpInst::FCMP_UGT:
            emit(RbcInst::RRR(opLe, dst, lhs, rhs));
            emitLoadImm(sc5, 1);
            emit(RbcInst::RRR(OP_Xor, dst, dst, sc5));
            break;
          case CmpInst::FCMP_UGE:
            emit(RbcInst::RRR(opLt, dst, lhs, rhs));
            emitLoadImm(sc5, 1);
            emit(RbcInst::RRR(OP_Xor, dst, dst, sc5));
            break;
          default: emitLoadImm(dst, 0); break;
          }
          commitDst(FC, dst);
          continue;
        }

        if (auto *CI = dyn_cast<CastInst>(&I)) {
          uint8_t dst = dstRegOf(CI, sc2);
          uint8_t src = materialize(CI->getOperand(0), sc0);
          switch (CI->getOpcode()) {
          case Instruction::Trunc:
            maskFrom(dst, src, CI->getType()->getIntegerBitWidth());
            break;
          case Instruction::ZExt: {
            unsigned srcBw = CI->getOperand(0)->getType()->getIntegerBitWidth();
            if (isGuaranteedZExt(CI->getOperand(0), srcBw)) {
              if (dst != src) emit(RbcInst::RRR(OP_Mov, dst, src));
            } else {
              maskFrom(dst, src, srcBw);
            }
            break;
          }
          case Instruction::SExt:
            sextForBits(dst, src, CI->getOperand(0)->getType()->getIntegerBitWidth());
            maskForBits(dst, CI->getType()->getIntegerBitWidth());
            break;
          case Instruction::SIToFP:
            sextForBits(sc1, src, CI->getOperand(0)->getType()->getIntegerBitWidth());
            emit(RbcInst::RRR(CI->getType()->isFloatTy() ? OP_SIToF32 : OP_SIToF64, dst, sc1));
            break;
          case Instruction::UIToFP:
            if (src != sc1) emit(RbcInst::RRR(OP_Mov, sc1, src));
            maskForBits(sc1, CI->getOperand(0)->getType()->getIntegerBitWidth());
            emit(RbcInst::RRR(CI->getType()->isFloatTy() ? OP_UIToF32 : OP_UIToF64, dst, sc1));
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
          case Instruction::PtrToAddr:
          case Instruction::IntToPtr:
          case Instruction::BitCast:
          case Instruction::AddrSpaceCast:
            if (dst != src) emit(RbcInst::RRR(OP_Mov, dst, src));
            if (CI->getType()->isIntegerTy())
              maskForBits(dst, CI->getType()->getIntegerBitWidth());
            break;
          default:
            errs() << "[rbc-ld] Unsupported cast in '" << F.getName() << "': " << CI->getOpcodeName() << "\n";
            return false;
          }
          commitDst(CI, dst);
          continue;
        }

        if (auto *FI = dyn_cast<FreezeInst>(&I)) {
          uint8_t dst = dstRegOf(FI, sc1);
          uint8_t src = materialize(FI->getOperand(0), sc0);
          if (dst != src) emit(RbcInst::RRR(OP_Mov, dst, src));
          commitDst(FI, dst);
          if (vlocHi.count(FI)) {
            uint8_t hi = materializeHi(FI->getOperand(0), sc0);
            storeLoc(vlocHi[FI], hi);
          }
          continue;
        }

        if (auto *Sel = dyn_cast<SelectInst>(&I)) {
          uint8_t dst = dstRegOf(Sel, sc3);
          uint8_t c = materialize(Sel->getCondition(), sc0);
          uint8_t t = materialize(Sel->getTrueValue(), sc1);
          uint8_t f = materialize(Sel->getFalseValue(), sc2);
          emit(RbcInst::RRR(OP_Mov, dst, c));
          emit(RbcInst::RRR(OP_Select, dst, t, f));
          commitDst(Sel, dst);
          if (vlocHi.count(Sel)) {
            uint8_t c2 = materialize(Sel->getCondition(), sc0);
            uint8_t t2 = materializeHi(Sel->getTrueValue(), sc1);
            uint8_t f2 = materializeHi(Sel->getFalseValue(), sc2);
            emit(RbcInst::RRR(OP_Mov, sc3, c2));
            emit(RbcInst::RRR(OP_Select, sc3, t2, f2));
            storeLoc(vlocHi[Sel], sc3);
          }
          continue;
        }

        if (auto *EV = dyn_cast<ExtractValueInst>(&I)) {
          uint8_t dst = dstRegOf(EV, sc1);
          unsigned idx = EV->getIndices()[0];
          const Value *Agg = EV->getAggregateOperand();
          if (idx == 0) {
            uint8_t s = materialize(Agg, sc0);
            if (dst != s) emit(RbcInst::RRR(OP_Mov, dst, s));
          } else {
            uint8_t s = materializeHi(Agg, sc0);
            if (dst != s) emit(RbcInst::RRR(OP_Mov, dst, s));
          }
          commitDst(EV, dst);
          continue;
        }

        if (auto *IV = dyn_cast<InsertValueInst>(&I)) {
          unsigned idx = IV->getIndices()[0];
          const Value *Agg = IV->getAggregateOperand();
          const Value *Val = IV->getInsertedValueOperand();
          uint8_t lo = (idx == 0) ? materialize(Val, sc0) : materialize(Agg, sc0);
          storeLoc(vloc[IV], lo);
          if (vlocHi.count(IV)) {
            uint8_t hi = (idx == 1) ? materialize(Val, sc1) : materializeHi(Agg, sc1);
            storeLoc(vlocHi[IV], hi);
          }
          continue;
        }

        if (auto *GEP = dyn_cast<GetElementPtrInst>(&I)) {
          if (fusedGeps.count(GEP)) continue;
          uint8_t dst = dstRegOf(GEP, sc3);
          uint8_t base = materialize(GEP->getPointerOperand(), sc0);
          APInt constOff(64, 0);
          if (GEP->accumulateConstantOffset(DL, constOff)) {
            int64_t off = constOff.getSExtValue();
            emitAddImm(dst, base, off, sc1);
          } else {
            if (dst != base) emit(RbcInst::RRR(OP_Mov, dst, base));
            Type *CurTy = GEP->getSourceElementType();
            auto IdxIt = GEP->idx_begin();
            for (unsigned i = 0; IdxIt != GEP->idx_end(); ++IdxIt, ++i) {
              Value *IdxV = *IdxIt;
              if (i == 0) {
                uint64_t stride = DL.getTypeAllocSize(CurTy);
                if (auto *CI = dyn_cast<ConstantInt>(IdxV)) {
                  int64_t off = CI->getSExtValue() * static_cast<int64_t>(stride);
                  if (off != 0) emitAddImm(dst, dst, off, sc1);
                } else {
                  uint8_t ir = materialize(IdxV, sc1);
                  sextForBits(sc2, ir, IdxV->getType()->getIntegerBitWidth());
                  if (stride != 1) {
                    emitLoadImm(sc1, static_cast<int64_t>(stride));
                    emit(RbcInst::RRR(OP_MulI64, sc2, sc2, sc1));
                  }
                  emit(RbcInst::RRR(OP_AddI64, dst, dst, sc2));
                }
              } else if (auto *ST = dyn_cast<StructType>(CurTy)) {
                unsigned fld = static_cast<unsigned>(cast<ConstantInt>(IdxV)->getZExtValue());
                uint64_t off = DL.getStructLayout(ST)->getElementOffset(fld);
                if (off != 0) emitAddImm(dst, dst, static_cast<int64_t>(off), sc1);
                CurTy = ST->getElementType(fld);
              } else if (auto *AT = dyn_cast<ArrayType>(CurTy)) {
                CurTy = AT->getElementType();
                uint64_t stride = DL.getTypeAllocSize(CurTy);
                if (auto *CI = dyn_cast<ConstantInt>(IdxV)) {
                  int64_t off = CI->getSExtValue() * static_cast<int64_t>(stride);
                  if (off != 0) emitAddImm(dst, dst, off, sc1);
                } else {
                  uint8_t ir = materialize(IdxV, sc1);
                  sextForBits(sc2, ir, IdxV->getType()->getIntegerBitWidth());
                  if (stride != 1) {
                    emitLoadImm(sc1, static_cast<int64_t>(stride));
                    emit(RbcInst::RRR(OP_MulI64, sc2, sc2, sc1));
                  }
                  emit(RbcInst::RRR(OP_AddI64, dst, dst, sc2));
                }
              }
            }
          }
          commitDst(GEP, dst);
          continue;
        }

        if (auto *LI = dyn_cast<LoadInst>(&I)) {
          const Value *ptrVal = LI->getPointerOperand();
          uint64_t fusedOff = 0;
          if (auto *G = dyn_cast<GetElementPtrInst>(ptrVal)) {
            auto fit = fusedGeps.find(G);
            if (fit != fusedGeps.end()) {
              ptrVal = G->getPointerOperand();
              fusedOff = fit->second;
            }
          }
          uint8_t ptr = materialize(ptrVal, sc0);
          if (LI->isAtomic()) emit(RbcInst::RRR(OP_Fence, 0, 0));
          if (auto *ST = dyn_cast<StructType>(LI->getType()); ST && ST->getNumElements() == 2) {
            const StructLayout *SL = DL.getStructLayout(ST);
            uint64_t sz0 = DL.getTypeStoreSize(ST->getElementType(0));
            uint64_t sz1 = DL.getTypeStoreSize(ST->getElementType(1));
            uint64_t off1 = SL->getElementOffset(1);
            emitMemLoadWithOff(sc1, ptr, sz0, 0);
            storeLoc(vloc[LI], sc1);
            emitMemLoadWithOff(sc1, ptr, sz1, off1);
            storeLoc(vlocHi[LI], sc1);
          } else {
            uint8_t dst = dstRegOf(LI, sc1);
            uint64_t sz = DL.getTypeStoreSize(LI->getType());
            emitMemLoadWithOff(dst, ptr, sz, fusedOff);
            commitDst(LI, dst);
          }
          if (LI->isAtomic()) emit(RbcInst::RRR(OP_Fence, 0, 0));
          continue;
        }

        if (auto *SI = dyn_cast<StoreInst>(&I)) {
          const Value *ptrVal = SI->getPointerOperand();
          uint64_t fusedOff = 0;
          if (auto *G = dyn_cast<GetElementPtrInst>(ptrVal)) {
            auto fit = fusedGeps.find(G);
            if (fit != fusedGeps.end()) {
              ptrVal = G->getPointerOperand();
              fusedOff = fit->second;
            }
          }
          uint8_t ptr = materialize(ptrVal, sc1);
          Type *VTy = SI->getValueOperand()->getType();
          if (SI->isAtomic()) emit(RbcInst::RRR(OP_Fence, 0, 0));
          if (auto *ST = dyn_cast<StructType>(VTy); ST && ST->getNumElements() == 2) {
            const StructLayout *SL = DL.getStructLayout(ST);
            uint64_t sz0 = DL.getTypeStoreSize(ST->getElementType(0));
            uint64_t sz1 = DL.getTypeStoreSize(ST->getElementType(1));
            uint64_t off1 = SL->getElementOffset(1);
            uint8_t lo = materialize(SI->getValueOperand(), sc0);
            emitMemStoreWithOff(ptr, lo, sz0, 0);
            uint8_t hi = materializeHi(SI->getValueOperand(), sc0);
            emitMemStoreWithOff(ptr, hi, sz1, off1);
          } else {
            uint8_t val = materialize(SI->getValueOperand(), sc0);
            uint64_t sz = DL.getTypeStoreSize(VTy);
            emitMemStoreWithOff(ptr, val, sz, fusedOff);
          }
          if (SI->isAtomic()) emit(RbcInst::RRR(OP_Fence, 0, 0));
          continue;
        }

        if (auto *VA = dyn_cast<VAArgInst>(&I)) {
          uint8_t dst = dstRegOf(VA, sc2);
          uint8_t apAddr = materialize(VA->getPointerOperand(), sc0);
          emit(RbcInst::RRR(OP_MemLoad64, sc1, apAddr, 0)); // cur = *ap
          uint64_t sz = DL.getTypeStoreSize(VA->getType());
          emitMemLoadSized(dst, sc1, sz);
          emit(RbcInst::RRR(OP_AddI64Imm, sc1, sc1, 8));
          emit(RbcInst::RRR(OP_MemStore64, apAddr, sc1, 0)); // *ap = cur + 8
          commitDst(VA, dst);
          continue;
        }

        if (auto *CAS = dyn_cast<AtomicCmpXchgInst>(&I)) {
          uint8_t ptr = materialize(CAS->getPointerOperand(), sc0);
          uint8_t cmp = materialize(CAS->getCompareOperand(), sc1);
          uint8_t nv  = materialize(CAS->getNewValOperand(), sc2);
          uint64_t sz = DL.getTypeStoreSize(CAS->getNewValOperand()->getType());
          if (sz < 4) {
            // Sub-word (1B / 2B) atomic CAS over containing 4-byte aligned word
            int64_t subMask = (sz == 1) ? 0xFFLL : 0xFFFFLL;
            if (ptr != sc0) emit(RbcInst::RRR(OP_Mov, sc0, ptr));
            if (cmp != sc1) emit(RbcInst::RRR(OP_Mov, sc1, cmp));
            if (nv  != sc2) emit(RbcInst::RRR(OP_Mov, sc2, nv));
            emitLoadImm(sc7, subMask);
            emit(RbcInst::RRR(OP_And, sc1, sc1, sc7)); // cmpMasked
            emit(RbcInst::RRR(OP_And, sc2, sc2, sc7)); // nvMasked
            emitLoadImm(sc7, 3);
            emit(RbcInst::RRR(OP_And, sc4, sc0, sc7));
            emitLoadImm(sc7, 3);
            emit(RbcInst::RRR(OP_Shl, sc4, sc4, sc7)); // sh = (ptr & 3) * 8
            emitLoadImm(sc7, ~3LL);
            emit(RbcInst::RRR(OP_And, sc0, sc0, sc7)); // alignedPtr
            uint32_t loopPc = static_cast<uint32_t>(code.size());
            emit(RbcInst::RRR(OP_MemLoad32U, sc3, sc0, 0)); // word
            emit(RbcInst::RRR(OP_ShrU32, sc5, sc3, sc4));
            emitLoadImm(sc7, subMask);
            emit(RbcInst::RRR(OP_And, sc5, sc5, sc7)); // oldSub
            emit(RbcInst::RRR(OP_ICmpEq, sc6, sc5, sc1));
            uint32_t brFail = emitBr(OP_BrFalse, sc6, 0);
            emit(RbcInst::RRR(OP_Shl32, sc7, sc7, sc4)); // shiftedMask
            emit(RbcInst::RRR(OP_Not, sc7, sc7));
            emit(RbcInst::RRR(OP_And, sc6, sc3, sc7));
            emit(RbcInst::RRR(OP_Shl32, sc7, sc2, sc4));
            emit(RbcInst::RRR(OP_Or, sc6, sc6, sc7)); // newWord
            emit(RbcInst::RRR(OP_Mov, sc7, sc3));
            emit(RbcInst::RRR(OP_AtomicCas32, sc7, sc0, sc6));
            emit(RbcInst::RRR(OP_ICmpNe, sc6, sc7, sc3));
            emitBr(OP_BrTrue, sc6, loopPc);
            emitLoadImm(sc6, 1);
            uint32_t jmpDone = emitBr(OP_Jmp, 0, 0);
            patchBr(brFail, static_cast<uint32_t>(code.size()));
            emitLoadImm(sc6, 0);
            patchBr(jmpDone, static_cast<uint32_t>(code.size()));
            storeLoc(vloc[CAS], sc5);
            if (vlocHi.count(CAS)) storeLoc(vlocHi[CAS], sc6);
            continue;
          }
          emit(RbcInst::RRR(OP_Mov, sc3, cmp));
          if (sz == 4) {
            emit(RbcInst::RRR(OP_AtomicCas32, sc3, ptr, nv));
            emit(RbcInst::RRR(OP_ZExt32To64, sc4, cmp));
            emit(RbcInst::RRR(OP_ICmpEq, sc4, sc3, sc4));
          } else {
            emit(RbcInst::RRR(OP_AtomicCas64, sc3, ptr, nv));
            emit(RbcInst::RRR(OP_ICmpEq, sc4, sc3, cmp));
          }
          storeLoc(vloc[CAS], sc3);
          if (vlocHi.count(CAS)) storeLoc(vlocHi[CAS], sc4);
          continue;
        }

        if (auto *RMW = dyn_cast<AtomicRMWInst>(&I)) {
          uint8_t ptr = materialize(RMW->getPointerOperand(), sc0);
          uint8_t val = materialize(RMW->getValOperand(), sc1);
          uint64_t sz = DL.getTypeStoreSize(RMW->getValOperand()->getType());
          uint8_t dst = dstRegOf(RMW, sc2);
          if (sz == 4 && RMW->getOperation() == AtomicRMWInst::Add) {
            emit(RbcInst::RRR(OP_AtomicAdd32, dst, ptr, val));
            commitDst(RMW, dst);
            continue;
          }
          if (sz < 4) {
            // Sub-word (1B / 2B) atomic RMW via 32-bit CAS loop
            int64_t subMask = (sz == 1) ? 0xFFLL : 0xFFFFLL;
            if (ptr != sc0) emit(RbcInst::RRR(OP_Mov, sc0, ptr));
            if (val != sc1) emit(RbcInst::RRR(OP_Mov, sc1, val));
            emitLoadImm(sc7, 3);
            emit(RbcInst::RRR(OP_And, sc4, sc0, sc7));
            emitLoadImm(sc7, 3);
            emit(RbcInst::RRR(OP_Shl, sc4, sc4, sc7)); // sh
            emitLoadImm(sc7, ~3LL);
            emit(RbcInst::RRR(OP_And, sc0, sc0, sc7)); // alignedPtr
            uint32_t loopPc = static_cast<uint32_t>(code.size());
            emit(RbcInst::RRR(OP_MemLoad32U, sc3, sc0, 0)); // word
            emit(RbcInst::RRR(OP_ShrU32, sc5, sc3, sc4));
            emitLoadImm(sc7, subMask);
            emit(RbcInst::RRR(OP_And, sc5, sc5, sc7)); // oldSub
            switch (RMW->getOperation()) {
            case AtomicRMWInst::Xchg: emit(RbcInst::RRR(OP_Mov, sc6, sc1)); break;
            case AtomicRMWInst::Add:  emit(RbcInst::RRR(OP_AddI64, sc6, sc5, sc1)); break;
            case AtomicRMWInst::Sub:  emit(RbcInst::RRR(OP_SubI64, sc6, sc5, sc1)); break;
            case AtomicRMWInst::And:  emit(RbcInst::RRR(OP_And, sc6, sc5, sc1)); break;
            case AtomicRMWInst::Or:   emit(RbcInst::RRR(OP_Or, sc6, sc5, sc1)); break;
            case AtomicRMWInst::Xor:  emit(RbcInst::RRR(OP_Xor, sc6, sc5, sc1)); break;
            case AtomicRMWInst::Nand: emit(RbcInst::RRR(OP_And, sc6, sc5, sc1)); emit(RbcInst::RRR(OP_Not, sc6, sc6)); break;
            default:
              errs() << "[rbc-ld] Unsupported sub-word atomicrmw in '" << F.getName() << "'\n";
              return false;
            }
            emitLoadImm(sc7, subMask);
            emit(RbcInst::RRR(OP_And, sc6, sc6, sc7));
            emit(RbcInst::RRR(OP_Shl32, sc6, sc6, sc4)); // newSub << sh
            emit(RbcInst::RRR(OP_Shl32, sc7, sc7, sc4)); // mask << sh
            emit(RbcInst::RRR(OP_Not, sc7, sc7));
            emit(RbcInst::RRR(OP_And, sc7, sc3, sc7));
            emit(RbcInst::RRR(OP_Or, sc6, sc7, sc6)); // newWord
            emit(RbcInst::RRR(OP_Mov, sc7, sc3));
            emit(RbcInst::RRR(OP_AtomicCas32, sc7, sc0, sc6));
            emit(RbcInst::RRR(OP_ICmpNe, sc6, sc7, sc3));
            emitBr(OP_BrTrue, sc6, loopPc);
            commitDst(RMW, sc5);
            continue;
          }
          // CAS retry loop for all linear-memory AtomicRMW ops (32-bit & 64-bit)
          bool is32 = (sz == 4);
          uint32_t loopPc = static_cast<uint32_t>(code.size());
          emit(RbcInst::RRR(is32 ? OP_MemLoad32U : OP_MemLoad64, sc3, ptr, 0)); // old
          switch (RMW->getOperation()) {
          case AtomicRMWInst::Xchg: emit(RbcInst::RRR(OP_Mov, sc4, val)); break;
          case AtomicRMWInst::Add:  emit(RbcInst::RRR(OP_AddI64, sc4, sc3, val)); break;
          case AtomicRMWInst::Sub:  emit(RbcInst::RRR(OP_SubI64, sc4, sc3, val)); break;
          case AtomicRMWInst::And:  emit(RbcInst::RRR(OP_And, sc4, sc3, val)); break;
          case AtomicRMWInst::Or:   emit(RbcInst::RRR(OP_Or, sc4, sc3, val)); break;
          case AtomicRMWInst::Xor:  emit(RbcInst::RRR(OP_Xor, sc4, sc3, val)); break;
          case AtomicRMWInst::Nand:
            emit(RbcInst::RRR(OP_And, sc4, sc3, val));
            emit(RbcInst::RRR(OP_Not, sc4, sc4));
            break;
          default:
            errs() << "[rbc-ld] Unsupported atomicrmw op in '" << F.getName() << "'\n";
            return false;
          }
          emit(RbcInst::RRR(OP_Mov, dst, sc3)); // expected
          emit(RbcInst::RRR(is32 ? OP_AtomicCas32 : OP_AtomicCas64, dst, ptr, sc4));
          emit(RbcInst::RRR(OP_ICmpNe, sc4, dst, sc3));
          emitBr(OP_BrTrue, sc4, loopPc);
          commitDst(RMW, dst);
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

        if (auto *II = dyn_cast<IntrinsicInst>(&I)) {
          Intrinsic::ID id = II->getIntrinsicID();
          if (id == Intrinsic::lifetime_start || id == Intrinsic::lifetime_end ||
              id == Intrinsic::assume || id == Intrinsic::experimental_noalias_scope_decl ||
              id == Intrinsic::vaend || id == Intrinsic::prefetch ||
              id == Intrinsic::invariant_start || id == Intrinsic::invariant_end)
            continue;
          if (id == Intrinsic::trap || id == Intrinsic::ubsantrap || id == Intrinsic::debugtrap) {
            emit(RbcInst::RI16(OP_Trap, 0, 0));
            continue;
          }
          if (id == Intrinsic::vastart) {
            uint8_t apAddr = materialize(II->getArgOperand(0), sc0);
            uint8_t vp = loadLoc(vaPtrLoc, sc1);
            emit(RbcInst::RRR(OP_MemStore64, apAddr, vp, 0));
            continue;
          }
          if (id == Intrinsic::vacopy) {
            uint8_t dstAp = materialize(II->getArgOperand(0), sc0);
            uint8_t srcAp = materialize(II->getArgOperand(1), sc1);
            emit(RbcInst::RRR(OP_MemLoad64, sc2, srcAp, 0));
            emit(RbcInst::RRR(OP_MemStore64, dstAp, sc2, 0));
            continue;
          }
          if (id == Intrinsic::stacksave) {
            uint8_t dst = dstRegOf(II, sc0);
            emit(RbcInst::RI16(OP_LoadGlobal, dst, static_cast<uint16_t>(B.spGlobalIdx)));
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::stackrestore) {
            uint8_t sp = materialize(II->getArgOperand(0), sc0);
            emit(RbcInst::RI16(OP_StoreGlobal, sp, static_cast<uint16_t>(B.spGlobalIdx)));
            continue;
          }
          if (id == Intrinsic::expect || id == Intrinsic::expect_with_probability ||
              id == Intrinsic::threadlocal_address) {
            uint8_t dst = dstRegOf(II, sc1);
            uint8_t v = materialize(II->getArgOperand(0), sc0);
            if (dst != v) emit(RbcInst::RRR(OP_Mov, dst, v));
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::is_constant) {
            uint8_t dst = dstRegOf(II, sc0);
            emitLoadImm(dst, isa<Constant>(II->getArgOperand(0)) ? 1 : 0);
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::objectsize) {
            uint8_t dst = dstRegOf(II, sc0);
            bool minMode = cast<ConstantInt>(II->getArgOperand(1))->isOne();
            emitLoadImm(dst, minMode ? 0 : -1);
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::ctlz || id == Intrinsic::cttz || id == Intrinsic::ctpop) {
            uint8_t dst = dstRegOf(II, sc1), src = materialize(II->getArgOperand(0), sc0);
            unsigned bw = II->getType()->getIntegerBitWidth();
            bool is32 = (bw <= 32);
            if (bw < 32) {
              if (src != sc2) emit(RbcInst::RRR(OP_Mov, sc2, src));
              maskForBits(sc2, bw);
              src = sc2;
            }
            uint8_t op = (id == Intrinsic::ctlz) ? (is32 ? OP_Clz32 : OP_Clz64)
                       : (id == Intrinsic::cttz) ? (is32 ? OP_Ctz32 : OP_Ctz64)
                                                 : (is32 ? OP_Popcnt32 : OP_Popcnt64);
            emit(RbcInst::RRR(op, dst, src));
            if (id == Intrinsic::ctlz && bw < 32) {
              emitLoadImm(sc3, static_cast<int64_t>(32 - bw));
              emit(RbcInst::RRR(OP_SubI64, dst, dst, sc3));
            }
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::fshl || id == Intrinsic::fshr) {
            uint8_t dst = dstRegOf(II, sc3);
            uint8_t a = materialize(II->getArgOperand(0), sc0);
            uint8_t b = materialize(II->getArgOperand(1), sc1);
            uint8_t sh = materialize(II->getArgOperand(2), sc2);
            unsigned bw = II->getType()->getIntegerBitWidth();
            if (II->getArgOperand(0) == II->getArgOperand(1) && (bw == 32 || bw == 64)) {
              uint8_t op = (id == Intrinsic::fshl)
                               ? (bw == 32 ? OP_RotL32 : OP_RotL64)
                               : (bw == 32 ? OP_RotR32 : OP_RotR64);
              emit(RbcInst::RRR(op, dst, a, sh));
            } else {
              emitLoadImm(sc4, static_cast<int64_t>(bw - 1));
              emit(RbcInst::RRR(OP_And, sc4, sh, sc4)); // s = sh % bw
              emitLoadImm(sc5, static_cast<int64_t>(bw));
              emit(RbcInst::RRR(OP_SubI64, sc5, sc5, sc4)); // inv = bw - s
              if (id == Intrinsic::fshl) {
                emit(RbcInst::RRR(bw == 32 ? OP_Shl32 : OP_Shl, dst, a, sc4));
                emit(RbcInst::RRR(bw == 32 ? OP_ShrU32 : OP_ShrU, sc1, b, sc5));
                // if s == 0, inv == bw -> b>>bw should be 0
                emitLoadImm(sc5, 0);
                emit(RbcInst::RRR(OP_Select, sc4, sc1, sc5));
                emit(RbcInst::RRR(OP_Or, dst, dst, sc4));
              } else {
                emit(RbcInst::RRR(bw == 32 ? OP_ShrU32 : OP_ShrU, dst, b, sc4));
                emit(RbcInst::RRR(bw == 32 ? OP_Shl32 : OP_Shl, sc0, a, sc5));
                emitLoadImm(sc5, 0);
                emit(RbcInst::RRR(OP_Select, sc4, sc0, sc5));
                emit(RbcInst::RRR(OP_Or, dst, dst, sc4));
              }
              maskForBits(dst, bw);
            }
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::eh_typeid_for) {
            uint8_t dst = dstRegOf(II, sc0);
            const Constant *C = dyn_cast<Constant>(II->getArgOperand(0));
            emitLoadImm(dst, static_cast<int64_t>(GetEhTypeId(C)));
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::bitreverse) {
            uint8_t dst = dstRegOf(II, sc3);
            uint8_t x = materialize(II->getArgOperand(0), sc0);
            unsigned bw = II->getType()->getIntegerBitWidth();
            emitLoadImm(dst, 0);
            for (unsigned i = 0; i < bw; ++i) {
              emitLoadImm(sc1, static_cast<int64_t>(i));
              emit(RbcInst::RRR(OP_ShrU, sc2, x, sc1));
              emitLoadImm(sc1, 1);
              emit(RbcInst::RRR(OP_And, sc2, sc2, sc1));
              emitLoadImm(sc1, static_cast<int64_t>(bw - 1 - i));
              emit(RbcInst::RRR(OP_Shl, sc2, sc2, sc1));
              emit(RbcInst::RRR(OP_Or, dst, dst, sc2));
            }
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::bswap) {
            uint8_t dst = dstRegOf(II, sc3);
            uint8_t x = materialize(II->getArgOperand(0), sc0);
            unsigned bw = II->getType()->getIntegerBitWidth();
            emitLoadImm(dst, 0);
            unsigned bytes = bw / 8;
            for (unsigned i = 0; i < bytes; ++i) {
              emitLoadImm(sc1, static_cast<int64_t>(i * 8));
              emit(RbcInst::RRR(OP_ShrU, sc2, x, sc1));
              emitLoadImm(sc1, 0xFF);
              emit(RbcInst::RRR(OP_And, sc2, sc2, sc1));
              emitLoadImm(sc1, static_cast<int64_t>((bytes - 1 - i) * 8));
              emit(RbcInst::RRR(OP_Shl, sc2, sc2, sc1));
              emit(RbcInst::RRR(OP_Or, dst, dst, sc2));
            }
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::scmp || id == Intrinsic::ucmp) {
            uint8_t dst = dstRegOf(II, sc3);
            uint8_t a = materialize(II->getArgOperand(0), sc0);
            uint8_t b = materialize(II->getArgOperand(1), sc1);
            unsigned inBw = II->getArgOperand(0)->getType()->getIntegerBitWidth();
            unsigned outBw = II->getType()->getIntegerBitWidth();
            if (id == Intrinsic::scmp && inBw < 64) {
              sextForBits(sc0, a, inBw); a = sc0;
              sextForBits(sc1, b, inBw); b = sc1;
            } else if (inBw < 64) {
              if (a != sc0) emit(RbcInst::RRR(OP_Mov, sc0, a));
              maskForBits(sc0, inBw); a = sc0;
              if (b != sc1) emit(RbcInst::RRR(OP_Mov, sc1, b));
              maskForBits(sc1, inBw); b = sc1;
            }
            uint8_t ltOp = (id == Intrinsic::scmp) ? OP_ICmpSLt : OP_ICmpULt;
            emit(RbcInst::RRR(ltOp, sc2, b, a)); // a > b ? 1 : 0
            emit(RbcInst::RRR(ltOp, sc4, a, b)); // a < b ? 1 : 0
            emit(RbcInst::RRR(OP_SubI64, dst, sc2, sc4));
            maskForBits(dst, outBw);
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::usub_sat || id == Intrinsic::uadd_sat) {
            uint8_t dst = dstRegOf(II, sc3);
            uint8_t a = materialize(II->getArgOperand(0), sc0);
            uint8_t b = materialize(II->getArgOperand(1), sc1);
            unsigned bw = II->getType()->getIntegerBitWidth();
            if (bw < 64) {
              if (a != sc0) emit(RbcInst::RRR(OP_Mov, sc0, a));
              maskForBits(sc0, bw); a = sc0;
              if (b != sc1) emit(RbcInst::RRR(OP_Mov, sc1, b));
              maskForBits(sc1, bw); b = sc1;
            }
            if (id == Intrinsic::usub_sat) {
              emit(RbcInst::RRR(OP_ICmpULt, sc2, a, b));
              emit(RbcInst::RRR(OP_SubI64, sc4, a, b));
              emitLoadImm(sc5, 0);
              emit(RbcInst::RRR(OP_Mov, dst, sc2));
              emit(RbcInst::RRR(OP_Select, dst, sc5, sc4));
            } else {
              emit(RbcInst::RRR(OP_AddI64, sc4, a, b));
              maskForBits(sc4, bw);
              emit(RbcInst::RRR(OP_ICmpULt, sc2, sc4, a));
              int64_t maxU = (bw >= 64) ? -1LL : static_cast<int64_t>((1ULL << bw) - 1ULL);
              emitLoadImm(sc5, maxU);
              emit(RbcInst::RRR(OP_Mov, dst, sc2));
              emit(RbcInst::RRR(OP_Select, dst, sc5, sc4));
            }
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::umulh || id == Intrinsic::smulh) {
            uint8_t dst = dstRegOf(II, sc3);
            uint8_t a = materialize(II->getArgOperand(0), sc0);
            uint8_t b = materialize(II->getArgOperand(1), sc1);
            unsigned bw = II->getType()->getIntegerBitWidth();
            if (bw <= 32) {
              if (id == Intrinsic::smulh) {
                sextForBits(sc0, a, bw);
                sextForBits(sc1, b, bw);
              } else {
                if (a != sc0) emit(RbcInst::RRR(OP_Mov, sc0, a));
                maskForBits(sc0, bw);
                if (b != sc1) emit(RbcInst::RRR(OP_Mov, sc1, b));
                maskForBits(sc1, bw);
              }
              emit(RbcInst::RRR(OP_MulI64, sc2, sc0, sc1));
              emitLoadImm(sc4, static_cast<int64_t>(bw));
              emit(RbcInst::RRR(id == Intrinsic::smulh ? OP_ShrS : OP_ShrU, dst, sc2, sc4));
              maskForBits(dst, bw);
            } else {
              // 64x64 -> high 64 bits via 32-bit partial products (unsigned)
              emit(RbcInst::RRR(OP_ZExt32To64, sc2, a));      // aLo
              emitLoadImm(sc5, 32);
              emit(RbcInst::RRR(OP_ShrU, sc0, a, sc5));       // aHi
              emit(RbcInst::RRR(OP_ZExt32To64, sc4, b));      // bLo
              emit(RbcInst::RRR(OP_ShrU, sc1, b, sc5));       // bHi
              emit(RbcInst::RRR(OP_MulI64, dst, sc2, sc4));   // ll = aLo*bLo
              emit(RbcInst::RRR(OP_ShrU, dst, dst, sc5));     // ll >> 32
              emit(RbcInst::RRR(OP_MulI64, sc2, sc2, sc1));   // lh = aLo*bHi
              emit(RbcInst::RRR(OP_AddI64, dst, dst, sc2));   // t = (ll>>32) + lh
              emit(RbcInst::RRR(OP_MulI64, sc4, sc0, sc4));   // hl = aHi*bLo
              emit(RbcInst::RRR(OP_ZExt32To64, sc2, dst));    // tLo
              emit(RbcInst::RRR(OP_AddI64, sc2, sc2, sc4));   // tLo + hl
              emit(RbcInst::RRR(OP_ShrU, dst, dst, sc5));     // tHi
              emit(RbcInst::RRR(OP_ShrU, sc2, sc2, sc5));     // (tLo + hl) >> 32
              emit(RbcInst::RRR(OP_AddI64, dst, dst, sc2));
              emit(RbcInst::RRR(OP_MulI64, sc0, sc0, sc1));   // hh = aHi*bHi
              emit(RbcInst::RRR(OP_AddI64, dst, dst, sc0));
            }
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::smax || id == Intrinsic::smin || id == Intrinsic::umax || id == Intrinsic::umin) {
            uint8_t dst = dstRegOf(II, sc3);
            uint8_t a = materialize(II->getArgOperand(0), sc0);
            uint8_t b = materialize(II->getArgOperand(1), sc1);
            unsigned bw = II->getType()->getIntegerBitWidth();
            bool isSigned = (id == Intrinsic::smax || id == Intrinsic::smin);
            if (isSigned && bw < 64) {
              sextForBits(sc0, a, bw); a = sc0;
              sextForBits(sc1, b, bw); b = sc1;
            }
            uint8_t cmpOp = isSigned ? OP_ICmpSLt : OP_ICmpULt;
            bool wantMax = (id == Intrinsic::smax || id == Intrinsic::umax);
            emit(RbcInst::RRR(cmpOp, sc2, wantMax ? b : a, wantMax ? a : b));
            emit(RbcInst::RRR(OP_Mov, dst, sc2));
            emit(RbcInst::RRR(OP_Select, dst, a, b));
            maskForBits(dst, bw);
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::abs) {
            uint8_t dst = dstRegOf(II, sc3);
            uint8_t a = materialize(II->getArgOperand(0), sc0);
            unsigned bw = II->getType()->getIntegerBitWidth();
            if (bw < 64) { sextForBits(sc0, a, bw); a = sc0; }
            emitLoadImm(sc1, 0);
            emit(RbcInst::RRR(OP_ICmpSLt, sc2, a, sc1));
            emit(RbcInst::RRR(OP_NegI64, sc1, a));
            emit(RbcInst::RRR(OP_Mov, dst, sc2));
            emit(RbcInst::RRR(OP_Select, dst, sc1, a));
            maskForBits(dst, bw);
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::fabs || id == Intrinsic::sqrt ||
              id == Intrinsic::floor || id == Intrinsic::ceil ||
              id == Intrinsic::trunc || id == Intrinsic::rint ||
              id == Intrinsic::nearbyint || id == Intrinsic::roundeven) {
            uint8_t dst = dstRegOf(II, sc1), a = materialize(II->getArgOperand(0), sc0);
            bool f32 = II->getType()->isFloatTy();
            uint8_t op = OP_Nop;
            if (id == Intrinsic::fabs) op = f32 ? OP_FAbsF32 : OP_FAbsF64;
            else if (id == Intrinsic::sqrt) op = f32 ? OP_FSqrtF32 : OP_FSqrtF64;
            else if (id == Intrinsic::floor) op = f32 ? OP_FFloorF32 : OP_FFloorF64;
            else if (id == Intrinsic::ceil) op = f32 ? OP_FCeilF32 : OP_FCeilF64;
            else if (id == Intrinsic::trunc) op = f32 ? OP_FTruncF32 : OP_FTruncF64;
            else op = f32 ? OP_FNearestF32 : OP_FNearestF64;
            emit(RbcInst::RRR(op, dst, a));
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::minnum || id == Intrinsic::maxnum ||
              id == Intrinsic::minimum || id == Intrinsic::maximum) {
            uint8_t dst = dstRegOf(II, sc2);
            uint8_t a = materialize(II->getArgOperand(0), sc0);
            uint8_t b = materialize(II->getArgOperand(1), sc1);
            bool f32 = II->getType()->isFloatTy();
            bool isMin = (id == Intrinsic::minnum || id == Intrinsic::minimum);
            uint8_t op = isMin ? (f32 ? OP_FMinF32 : OP_FMinF64)
                               : (f32 ? OP_FMaxF32 : OP_FMaxF64);
            emit(RbcInst::RRR(op, dst, a, b));
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::copysign) {
            uint8_t dst = dstRegOf(II, sc3);
            uint8_t mag = materialize(II->getArgOperand(0), sc0);
            uint8_t sgn = materialize(II->getArgOperand(1), sc1);
            bool f32 = II->getType()->isFloatTy();
            int64_t signMask = f32 ? 0x80000000LL : static_cast<int64_t>(0x8000000000000000ULL);
            int64_t magMask  = f32 ? 0x7FFFFFFFLL : 0x7FFFFFFFFFFFFFFFLL;
            emitLoadImm(sc2, magMask);
            emit(RbcInst::RRR(OP_And, dst, mag, sc2));
            emitLoadImm(sc2, signMask);
            emit(RbcInst::RRR(OP_And, sc2, sgn, sc2));
            emit(RbcInst::RRR(OP_Or, dst, dst, sc2));
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::fmuladd || id == Intrinsic::fma) {
            uint8_t dst = dstRegOf(II, sc3);
            uint8_t a = materialize(II->getArgOperand(0), sc0);
            uint8_t b = materialize(II->getArgOperand(1), sc1);
            uint8_t c = materialize(II->getArgOperand(2), sc2);
            bool f32 = II->getType()->isFloatTy();
            emit(RbcInst::RRR(f32 ? OP_FMulF32 : OP_FMulF64, sc0, a, b));
            emit(RbcInst::RRR(f32 ? OP_FAddF32 : OP_FAddF64, dst, sc0, c));
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::modf) {
            // llvm.modf returns {frac, intpart} where intpart = trunc(x), frac = x - intpart
            uint8_t x = materialize(II->getArgOperand(0), sc0);
            bool f32 = II->getArgOperand(0)->getType()->isFloatTy();
            emit(RbcInst::RRR(f32 ? OP_FTruncF32 : OP_FTruncF64, sc1, x));
            emit(RbcInst::RRR(f32 ? OP_FSubF32 : OP_FSubF64, sc2, x, sc1));
            storeLoc(vloc[II], sc2);
            if (vlocHi.count(II)) storeLoc(vlocHi[II], sc1);
            continue;
          }
          if (id == Intrinsic::frameaddress) {
            uint8_t dst = dstRegOf(II, sc0);
            emit(RbcInst::RI16(OP_LoadGlobal, dst, static_cast<uint16_t>(B.spGlobalIdx)));
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::returnaddress) {
            uint8_t dst = dstRegOf(II, sc0);
            emitLoadImm(dst, 0);
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::lround || id == Intrinsic::llround ||
              id == Intrinsic::lrint || id == Intrinsic::llrint) {
            uint8_t dst = dstRegOf(II, sc1);
            uint8_t a = materialize(II->getArgOperand(0), sc0);
            bool f32 = II->getArgOperand(0)->getType()->isFloatTy();
            const char *fnName = (id == Intrinsic::lround || id == Intrinsic::llround)
                                     ? (f32 ? "lroundf" : "lround")
                                     : (f32 ? "lrintf" : "lrint");
            uint16_t imp = GetOrAddLibmImport(fnName, 1);
            emit(RbcInst::RRR(OP_PushArg, a, 0));
            emit(RbcInst::RI16(OP_CallImport, dst, imp));
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::round || id == Intrinsic::log || id == Intrinsic::log2 ||
              id == Intrinsic::log10 || id == Intrinsic::exp || id == Intrinsic::exp2 ||
              id == Intrinsic::sin || id == Intrinsic::cos) {
            uint8_t dst = dstRegOf(II, sc1);
            uint8_t a = materialize(II->getArgOperand(0), sc0);
            bool f32 = II->getType()->isFloatTy();
            const char *fnName = nullptr;
            if (id == Intrinsic::round) fnName = f32 ? "roundf" : "round";
            else if (id == Intrinsic::log) fnName = f32 ? "logf" : "log";
            else if (id == Intrinsic::log2) fnName = f32 ? "log2f" : "log2";
            else if (id == Intrinsic::log10) fnName = f32 ? "log10f" : "log10";
            else if (id == Intrinsic::exp) fnName = f32 ? "expf" : "exp";
            else if (id == Intrinsic::exp2) fnName = f32 ? "exp2f" : "exp2";
            else if (id == Intrinsic::sin) fnName = f32 ? "sinf" : "sin";
            else fnName = f32 ? "cosf" : "cos";
            uint16_t imp = GetOrAddLibmImport(fnName, 1);
            emit(RbcInst::RRR(OP_PushArg, a, 0));
            emit(RbcInst::RI16(OP_CallImport, dst, imp));
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::pow || id == Intrinsic::ldexp) {
            uint8_t dst = dstRegOf(II, sc2);
            uint8_t a = materialize(II->getArgOperand(0), sc0);
            uint8_t b = materialize(II->getArgOperand(1), sc1);
            bool f32 = II->getType()->isFloatTy();
            const char *fnName = (id == Intrinsic::pow) ? (f32 ? "powf" : "pow")
                                                        : (f32 ? "ldexpf" : "ldexp");
            uint16_t imp = GetOrAddLibmImport(fnName, 2);
            emit(RbcInst::RRR(OP_PushArg, a, 0));
            emit(RbcInst::RRR(OP_PushArg, b, 0));
            emit(RbcInst::RI16(OP_CallImport, dst, imp));
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::sincos) {
            uint8_t x = materialize(II->getArgOperand(0), sc0);
            bool f32 = II->getArgOperand(0)->getType()->isFloatTy();
            uint16_t sinImp = GetOrAddLibmImport(f32 ? "sinf" : "sin", 1);
            uint16_t cosImp = GetOrAddLibmImport(f32 ? "cosf" : "cos", 1);
            if (x != sc5) emit(RbcInst::RRR(OP_Mov, sc5, x));
            emit(RbcInst::RRR(OP_PushArg, sc5, 0));
            emit(RbcInst::RI16(OP_CallImport, sc1, sinImp));
            emit(RbcInst::RRR(OP_PushArg, sc5, 0));
            emit(RbcInst::RI16(OP_CallImport, sc2, cosImp));
            storeLoc(vloc[II], sc1);
            if (vlocHi.count(II)) storeLoc(vlocHi[II], sc2);
            continue;
          }
          if (id == Intrinsic::uadd_sat || id == Intrinsic::usub_sat ||
              id == Intrinsic::sadd_sat || id == Intrinsic::ssub_sat) {
            uint8_t dst = dstRegOf(II, sc5);
            uint8_t a = materialize(II->getArgOperand(0), sc0);
            uint8_t b = materialize(II->getArgOperand(1), sc1);
            unsigned bw = II->getType()->getIntegerBitWidth();
            if (id == Intrinsic::uadd_sat) {
              emit(RbcInst::RRR(OP_AddI64, sc2, a, b));
              maskForBits(sc2, bw);
              emit(RbcInst::RRR(OP_ICmpULt, sc3, sc2, a));
              int64_t umax = (bw >= 64) ? -1LL : ((1LL << bw) - 1LL);
              emitLoadImm(sc4, umax);
              emit(RbcInst::RRR(OP_Mov, dst, sc3));
              emit(RbcInst::RRR(OP_Select, dst, sc4, sc2));
            } else if (id == Intrinsic::usub_sat) {
              emit(RbcInst::RRR(OP_SubI64, sc2, a, b));
              maskForBits(sc2, bw);
              emit(RbcInst::RRR(OP_ICmpULt, sc3, a, b));
              emitLoadImm(sc4, 0);
              emit(RbcInst::RRR(OP_Mov, dst, sc3));
              emit(RbcInst::RRR(OP_Select, dst, sc4, sc2));
            } else {
              bool isAdd = (id == Intrinsic::sadd_sat);
              sextForBits(sc0, a, bw);
              sextForBits(sc1, b, bw);
              emit(RbcInst::RRR(isAdd ? OP_AddI64 : OP_SubI64, sc2, sc0, sc1));
              sextForBits(sc4, sc2, bw);
              if (isAdd) {
                emit(RbcInst::RRR(OP_Xor, sc3, sc0, sc4));
                emit(RbcInst::RRR(OP_Xor, sc6, sc1, sc4));
              } else {
                emit(RbcInst::RRR(OP_Xor, sc3, sc0, sc1));
                emit(RbcInst::RRR(OP_Xor, sc6, sc0, sc4));
              }
              emit(RbcInst::RRR(OP_And, sc3, sc3, sc6));
              emitLoadImm(sc6, 0);
              emit(RbcInst::RRR(OP_ICmpSLt, sc3, sc3, sc6)); // sc3 = overflow
              emit(RbcInst::RRR(OP_ICmpSLt, sc7, sc0, sc6)); // sc7 = (a < 0)
              int64_t smin = (bw >= 64) ? INT64_MIN : -(1LL << (bw - 1));
              int64_t smax = (bw >= 64) ? INT64_MAX : ((1LL << (bw - 1)) - 1LL);
              emitLoadImm(sc6, smin);
              emitLoadImm(sc2, smax);
              emit(RbcInst::RRR(OP_Select, sc7, sc6, sc2)); // sc7 = satVal
              emit(RbcInst::RRR(OP_Mov, dst, sc3));
              emit(RbcInst::RRR(OP_Select, dst, sc7, sc4));
              maskForBits(dst, bw);
            }
            commitDst(II, dst);
            continue;
          }
          if (id == Intrinsic::uadd_with_overflow || id == Intrinsic::usub_with_overflow ||
              id == Intrinsic::sadd_with_overflow || id == Intrinsic::ssub_with_overflow ||
              id == Intrinsic::umul_with_overflow || id == Intrinsic::smul_with_overflow) {
            uint8_t a = materialize(II->getArgOperand(0), sc0);
            uint8_t b = materialize(II->getArgOperand(1), sc1);
            unsigned bw = II->getArgOperand(0)->getType()->getIntegerBitWidth();
            if (id == Intrinsic::uadd_with_overflow) {
              emit(RbcInst::RRR(OP_AddI64, sc2, a, b));
              maskForBits(sc2, bw);
              emit(RbcInst::RRR(OP_ICmpULt, sc3, sc2, a));
            } else if (id == Intrinsic::usub_with_overflow) {
              emit(RbcInst::RRR(OP_SubI64, sc2, a, b));
              maskForBits(sc2, bw);
              emit(RbcInst::RRR(OP_ICmpULt, sc3, a, b));
            } else if (id == Intrinsic::sadd_with_overflow) {
              sextForBits(sc0, a, bw);
              sextForBits(sc1, b, bw);
              emit(RbcInst::RRR(OP_AddI64, sc2, sc0, sc1));
              sextForBits(sc4, sc2, bw);
              // overflow iff (a^res) & (b^res) < 0
              emit(RbcInst::RRR(OP_Xor, sc3, sc0, sc4));
              emit(RbcInst::RRR(OP_Xor, sc4, sc1, sc4));
              emit(RbcInst::RRR(OP_And, sc3, sc3, sc4));
              emitLoadImm(sc4, 0);
              emit(RbcInst::RRR(OP_ICmpSLt, sc3, sc3, sc4));
              maskForBits(sc2, bw);
            } else if (id == Intrinsic::ssub_with_overflow) {
              sextForBits(sc0, a, bw);
              sextForBits(sc1, b, bw);
              emit(RbcInst::RRR(OP_SubI64, sc2, sc0, sc1));
              sextForBits(sc4, sc2, bw);
              emit(RbcInst::RRR(OP_Xor, sc3, sc0, sc1));
              emit(RbcInst::RRR(OP_Xor, sc4, sc0, sc4));
              emit(RbcInst::RRR(OP_And, sc3, sc3, sc4));
              emitLoadImm(sc4, 0);
              emit(RbcInst::RRR(OP_ICmpSLt, sc3, sc3, sc4));
              maskForBits(sc2, bw);
            } else if (id == Intrinsic::umul_with_overflow) {
              emit(RbcInst::RRR(OP_MulI64, sc2, a, b));
              maskForBits(sc2, bw);
              // overflow if a != 0 && (res / a) != b
              emitLoadImm(sc3, 0);
              emit(RbcInst::RRR(OP_ICmpEq, sc4, a, sc3));
              uint32_t brZero = emitBr(OP_BrTrue, sc4, 0);
              emit(RbcInst::RRR(bw == 32 ? OP_UDivI32 : OP_UDivI64, sc4, sc2, a));
              emit(RbcInst::RRR(OP_ICmpNe, sc3, sc4, b));
              patchBr(brZero, static_cast<uint32_t>(code.size()));
            } else { // smul_with_overflow
              sextForBits(sc0, a, bw);
              sextForBits(sc1, b, bw);
              emit(RbcInst::RRR(OP_MulI64, sc2, sc0, sc1));
              sextForBits(sc4, sc2, bw);
              emitLoadImm(sc3, 0);
              emit(RbcInst::RRR(OP_ICmpEq, sc5, sc0, sc3));
              uint32_t brZero = emitBr(OP_BrTrue, sc5, 0);
              emit(RbcInst::RRR(OP_SDivI64, sc5, sc4, sc0));
              emit(RbcInst::RRR(OP_ICmpNe, sc3, sc5, sc1));
              patchBr(brZero, static_cast<uint32_t>(code.size()));
              maskForBits(sc2, bw);
            }
            storeLoc(vloc[II], sc2);
            if (vlocHi.count(II)) storeLoc(vlocHi[II], sc3);
            continue;
          }
        }

        if (auto *CB = dyn_cast<CallBase>(&I)) {
          auto *Inv = dyn_cast<InvokeInst>(CB);
          const Function *Callee = ResolveDirectCallee(CB->getCalledOperand());
          // Native RBC64 intrinsics
          if (!Inv && Callee && Callee->getName() == "__rbc_memory_size") {
            uint8_t dst = dstRegOf(CB, sc0);
            emit(RbcInst::RRR(OP_MemSize, dst, 0));
            commitDst(CB, dst);
            continue;
          }
          if (!Inv && Callee && Callee->getName() == "__rbc_memory_grow") {
            uint8_t dst = dstRegOf(CB, sc1);
            uint8_t pages = materialize(CB->getArgOperand(0), sc0);
            emit(RbcInst::RRR(OP_MemGrow, dst, pages));
            commitDst(CB, dst);
            continue;
          }
          if (Callee && Callee->getName() == "__rbc_ex_throw") {
            uint8_t tag = materialize(CB->getArgOperand(0), sc0);
            uint8_t pay = materialize(CB->getArgOperand(1), sc1);
            emit(RbcInst::RRR(OP_ExThrow, tag, pay));
            continue;
          }

          FunctionType *FTy = CB->getFunctionType();
          const unsigned nFixed = FTy->getNumParams();
          const unsigned nTotal = CB->arg_size();
          const bool isVarArgCall = FTy->isVarArg();
          uint64_t vaBytes = 0;
          unsigned nVar = 0;
          if (isVarArgCall) {
            nVar = (nTotal > nFixed) ? (nTotal - nFixed) : 0;
            vaBytes = ((static_cast<uint64_t>(std::max(1u, nVar)) * 8ULL) + 15ULL) & ~15ULL;
          }

          // Materialize private stack copies for LLVM `byval` aggregate arguments
          // so callee mutations never corrupt the caller's object or constants.
          SmallVector<std::pair<uint64_t, uint64_t>, 8> byvalSlots(nFixed, {0, 0});
          uint64_t byvalBytes = 0;
          for (unsigned a = 0; a < nFixed; ++a) {
            Type *bvTy = CB->getParamByValType(a);
            if (!bvTy && Callee && a < Callee->arg_size())
              bvTy = Callee->getParamByValType(a);
            if (bvTy) {
              uint64_t sz = DL.getTypeAllocSize(bvTy);
              if (sz > 0) {
                byvalBytes = (byvalBytes + 15ULL) & ~15ULL;
                byvalSlots[a] = {vaBytes + byvalBytes, sz};
                byvalBytes += sz;
              }
            }
          }
          byvalBytes = (byvalBytes + 15ULL) & ~15ULL;
          uint64_t callStackBytes = vaBytes + byvalBytes;

          if (callStackBytes > 0) {
            emit(RbcInst::RI16(OP_LoadGlobal, sc3, static_cast<uint16_t>(B.spGlobalIdx)));
            emitLoadImm(sc0, static_cast<int64_t>(callStackBytes));
            emit(RbcInst::RRR(OP_SubI64, sc3, sc3, sc0));
            emit(RbcInst::RI16(OP_StoreGlobal, sc3, static_cast<uint16_t>(B.spGlobalIdx)));
          }

          if (isVarArgCall) {
            for (unsigned i = 0; i < nVar; ++i) {
              uint8_t vr = materialize(CB->getArgOperand(nFixed + i), sc0);
              if (i == 0) {
                emit(RbcInst::RRR(OP_MemStore64, sc3, vr, 0));
              } else if (i <= 255) {
                emit(RbcInst::RRR(OP_MemStore64Slot, sc3, vr, static_cast<uint8_t>(i)));
              } else {
                emitLoadImm(sc1, static_cast<int64_t>(i * 8));
                emit(RbcInst::RRR(OP_AddI64, sc1, sc3, sc1));
                emit(RbcInst::RRR(OP_MemStore64, sc1, vr, 0));
              }
            }
          }

          // Pack consecutive argument pushes into PushArg3 / PushArg2 / PushArg
          SmallVector<uint8_t, 4> pendingPush;
          uint8_t nextTmp = 0;
          auto flushPush = [&]() {
            size_t i = 0;
            while (i + 3 <= pendingPush.size()) {
              emit(RbcInst::RRR(OP_PushArg3, pendingPush[i], pendingPush[i + 1], pendingPush[i + 2]));
              i += 3;
            }
            if (i + 2 <= pendingPush.size()) {
              emit(RbcInst::RRR(OP_PushArg2, pendingPush[i], pendingPush[i + 1], 0));
              i += 2;
            }
            if (i < pendingPush.size())
              emit(RbcInst::RRR(OP_PushArg, pendingPush[i], 0, 0));
            pendingPush.clear();
            nextTmp = 0;
          };
          for (unsigned a = 0; a < nFixed; ++a) {
            if (byvalSlots[a].second > 0) {
              flushPush();
              uint8_t srcPtr = materialize(CB->getArgOperand(a), sc0);
              uint64_t slotOff = byvalSlots[a].first;
              uint8_t dstPtr = sc3;
              if (slotOff > 0) {
                emitAddImm(sc1, sc3, static_cast<int64_t>(slotOff), sc1);
                dstPtr = sc1;
              }
              emitLoadImm(sc2, static_cast<int64_t>(byvalSlots[a].second));
              emit(RbcInst::RRR(OP_MemCopy, dstPtr, srcPtr, sc2));
              emit(RbcInst::RRR(OP_PushArg, dstPtr, 0));
            } else {
              uint8_t tmp = (nextTmp == 0) ? sc0 : (nextTmp == 1) ? sc1 : sc2;
              uint8_t ar = materialize(CB->getArgOperand(a), tmp);
              if (ar == tmp) ++nextTmp;
              pendingPush.push_back(ar);
              if (pendingPush.size() == 3) flushPush();
            }
          }
          if (isVarArgCall) {
            pendingPush.push_back(sc3); // trailing va_ptr param
          }
          flushPush();

          uint32_t pushHandlerPc = 0;
          if (Inv)
            pushHandlerPc = emitBr(OP_ExPushHandler, 0, 0);

          uint8_t dst = CB->getType()->isVoidTy() ? sc0 : dstRegOf(CB, sc2);
          if (Callee) {
            if (FuncIdx.count(Callee)) {
              emitCallByIdx(dst, FuncIdx[Callee]);
            } else if (ImportIdx.count(Callee)) {
              emit(RbcInst::RI16(OP_CallImport, dst, ImportIdx[Callee]));
            } else {
              errs() << "[rbc-ld] Unresolved call target: " << Callee->getName() << "\n";
              return false;
            }
          } else {
            uint8_t fnReg = materialize(CB->getCalledOperand(), sc1);
            emit(RbcInst::RRR(OP_CallTableIndirect, dst, fnReg));
          }

          if (Inv)
            emit(RbcInst::RRR(OP_ExPopHandler, 0, 0));

          if (callStackBytes > 0) {
            emit(RbcInst::RI16(OP_LoadGlobal, sc0, static_cast<uint16_t>(B.spGlobalIdx)));
            emitAddImm(sc0, sc0, static_cast<int64_t>(callStackBytes), sc1);
            emit(RbcInst::RI16(OP_StoreGlobal, sc0, static_cast<uint16_t>(B.spGlobalIdx)));
          }
          if (!CB->getType()->isVoidTy())
            commitDst(CB, dst);

          if (Inv) {
            BasicBlock *NormBB = Inv->getNormalDest();
            BasicBlock *UnwBB  = Inv->getUnwindDest();
            emitPhiMoves(&BB, NormBB);
            if (!UnwBB->phis().empty() || NormBB != nextBB) {
              uint32_t jNorm = emitBr(OP_Jmp, 0, 0);
              patches.push_back({jNorm, NormBB});
            }
            if (UnwBB->phis().empty()) {
              patches.push_back({pushHandlerPc, UnwBB});
            } else {
              uint32_t stubPc = static_cast<uint32_t>(code.size());
              patchBr(pushHandlerPc, stubPc);
              emitPhiMoves(&BB, UnwBB);
              if (UnwBB != nextBB) {
                uint32_t jUnw = emitBr(OP_Jmp, 0, 0);
                patches.push_back({jUnw, UnwBB});
              }
            }
          }
          continue;
        }

        if (auto *LP = dyn_cast<LandingPadInst>(&I)) {
          // Catch active exception payload into sc6, restore sp to frameReg
          emit(RbcInst::RRR(OP_ExCatch, sc6, sc7));
          if (needFrame)
            emit(RbcInst::RI16(OP_StoreGlobal, frameReg, static_cast<uint16_t>(B.spGlobalIdx)));
          emitLoadImm(sc7, 0); // default selector = 0 (cleanup)
          SmallVector<uint32_t, 8> doneJmps;
          for (unsigned ci = 0; ci < LP->getNumClauses(); ++ci) {
            if (!LP->isCatch(ci)) continue;
            Constant *Clause = LP->getClause(ci);
            EnsureEhMatchCallee();
            if (isa<ConstantPointerNull>(Clause)) {
              emitLoadImm(sc0, 0);
            } else {
              materializeConst(Clause, sc0);
            }
            emit(RbcInst::RRR(OP_PushArg2, sc6, sc0, 0)); // unwind_exc, clause
            if (EhMatchFuncIdx != kNoEntryIndex)
              emitCallByIdx(sc1, EhMatchFuncIdx);
            else
              emit(RbcInst::RI16(OP_CallImport, sc1, EhMatchImportIdx));
            uint32_t brNoMatch = emitBr(OP_BrFalse, sc1, 0);
            emitLoadImm(sc7, static_cast<int64_t>(GetEhTypeId(Clause)));
            doneJmps.push_back(emitBr(OP_Jmp, 0, 0));
            patchBr(brNoMatch, static_cast<uint32_t>(code.size()));
          }
          if (!LP->isCleanup()) {
            // No catch matched and no cleanup -> rethrow up the call stack
            emitEpilogue();
            emitLoadImm(sc0, 0);
            emit(RbcInst::RRR(OP_ExThrow, sc0, sc6));
          }
          uint32_t donePc = static_cast<uint32_t>(code.size());
          for (uint32_t jp : doneJmps)
            patchBr(jp, donePc);
          storeLoc(vloc[LP], sc6);
          if (vlocHi.count(LP)) storeLoc(vlocHi[LP], sc7);
          continue;
        }

        if (auto *Res = dyn_cast<ResumeInst>(&I)) {
          uint8_t exc = materialize(Res->getValue(), sc2);
          emitEpilogue();
          emitLoadImm(sc0, 0);
          emit(RbcInst::RRR(OP_ExThrow, sc0, exc));
          continue;
        }

        if (auto *UB = dyn_cast<UncondBrInst>(&I)) {
          BasicBlock *Succ = UB->getSuccessor(0);
          emitPhiMoves(&BB, Succ);
          if (Succ != nextBB) {
            uint32_t jpc = emitBr(OP_Jmp, 0, 0);
            patches.push_back({jpc, Succ});
          }
          continue;
        }
        if (auto *CB = dyn_cast<CondBrInst>(&I)) {
          const Value *condV = CB->getCondition();
          BasicBlock *TBB = CB->getSuccessor(0);
          BasicBlock *FBB = CB->getSuccessor(1);
          if (auto *IC = dyn_cast<ICmpInst>(condV)) {
            auto fit = fusedCmps.find(IC);
            if (fit != fusedCmps.end()) {
              condV = fit->second.first;
              if (fit->second.second) std::swap(TBB, FBB); // ICMP_EQ: branch on ==0 -> swap T/F
            }
          }
          uint8_t cond = materialize(condV, sc0);
          bool tHasPhi = !TBB->phis().empty();
          bool fHasPhi = !FBB->phis().empty();
          if (!tHasPhi && !fHasPhi) {
            if (FBB == nextBB) {
              uint32_t jT = emitBr(OP_BrTrue, cond, 0);
              patches.push_back({jT, TBB});
            } else if (TBB == nextBB) {
              uint32_t jF = emitBr(OP_BrFalse, cond, 0);
              patches.push_back({jF, FBB});
            } else {
              uint32_t jT = emitBr(OP_BrTrue, cond, 0);
              patches.push_back({jT, TBB});
              uint32_t jF = emitBr(OP_Jmp, 0, 0);
              patches.push_back({jF, FBB});
            }
          } else {
            if (cond != sc2) { emit(RbcInst::RRR(OP_Mov, sc2, cond)); cond = sc2; }
            uint32_t brSkipT = emitBr(OP_BrFalse, cond, 0);
            emitPhiMoves(&BB, TBB);
            uint32_t jT = emitBr(OP_Jmp, 0, 0);
            patches.push_back({jT, TBB});
            uint32_t fStart = static_cast<uint32_t>(code.size());
            patchBr(brSkipT, fStart);
            emitPhiMoves(&BB, FBB);
            if (FBB != nextBB) {
              uint32_t jF = emitBr(OP_Jmp, 0, 0);
              patches.push_back({jF, FBB});
            }
          }
          continue;
        }

        if (auto *SW = dyn_cast<SwitchInst>(&I)) {
          uint8_t cond = materialize(SW->getCondition(), sc3);
          unsigned bw = SW->getCondition()->getType()->getIntegerBitWidth();
          if (bw < 64 && !isGuaranteedZExt(SW->getCondition(), bw)) {
            maskFrom(sc3, cond, bw);
            cond = sc3;
          } else if (cond != sc3) {
            emit(RbcInst::RRR(OP_Mov, sc3, cond));
            cond = sc3;
          }
          for (auto &Case : SW->cases()) {
            uint64_t cv = Case.getCaseValue()->getZExtValue();
            if (cv <= 127ULL) {
              emit(RbcInst::RRR(OP_ICmpEqImm, sc2, cond, static_cast<uint8_t>(cv)));
            } else {
              emitLoadImm(sc1, static_cast<int64_t>(cv));
              emit(RbcInst::RRR(OP_ICmpEq, sc2, cond, sc1));
            }
            uint32_t skip = emitBr(OP_BrFalse, sc2, 0);
            emitPhiMoves(&BB, Case.getCaseSuccessor());
            uint32_t jC = emitBr(OP_Jmp, 0, 0);
            patches.push_back({jC, Case.getCaseSuccessor()});
            patchBr(skip, static_cast<uint32_t>(code.size()));
          }
          BasicBlock *DefBB = SW->getDefaultDest();
          emitPhiMoves(&BB, DefBB);
          if (DefBB != nextBB) {
            uint32_t jD = emitBr(OP_Jmp, 0, 0);
            patches.push_back({jD, DefBB});
          }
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

        if (isa<FenceInst>(&I)) {
          emit(RbcInst::RRR(OP_Fence, 0, 0));
          continue;
        }

        errs() << "[rbc-ld] Unsupported instruction in '" << F.getName()
               << "': " << I.getOpcodeName() << "\n";
        return false;
      }
    }

    if (!useWideBranches && code.size() > 65535u) {
      return LowerFunction(F, outIdx, /*useWideBranches=*/true);
    }

    for (const Patch &p : patches) {
      uint32_t tgt = bbPc[p.target];
      patchBr(p.pc, tgt);
    }

    // Safe ICF: deduplicate identical lowered function bodies (each function keeps its own RbcFuncDesc / pointer identity)
    uint64_t codeHash = ComputeWyhash64(reinterpret_cast<const uint8_t *>(code.data()),
                                        code.size() * sizeof(RbcInst));
    uint32_t reusedFirst = UINT32_MAX;
    auto itIcf = B.icfMap.find(codeHash);
    if (itIcf != B.icfMap.end()) {
      for (auto [fOff, fCnt] : itIcf->second) {
        if (fCnt == code.size() &&
            std::memcmp(B.insts.data() + fOff, code.data(), code.size() * sizeof(RbcInst)) == 0) {
          reusedFirst = fOff;
          break;
        }
      }
    }
    RbcFuncDesc &fd = B.funcs[outIdx];
    if (reusedFirst != UINT32_MAX) {
      fd.firstInstruction = reusedFirst;
    } else {
      fd.firstInstruction = static_cast<uint32_t>(B.insts.size());
      B.insts.insert(B.insts.end(), code.begin(), code.end());
      B.icfMap[codeHash].push_back({fd.firstInstruction, static_cast<uint32_t>(code.size())});
    }
    fd.instructionCount = static_cast<uint32_t>(code.size());
    fd.paramCount = paramCount;
    fd.registerCount = std::max<uint8_t>(1, totalRegs);
    return true;
  }

  void CollectCtors(SmallVectorImpl<std::pair<uint32_t, const Function *>> &ctors) {
    GlobalVariable *GV = M.getGlobalVariable("llvm.global_ctors");
    if (!GV || !GV->hasInitializer()) return;
    auto *CA = dyn_cast<ConstantArray>(GV->getInitializer());
    if (!CA) return;
    for (unsigned i = 0; i < CA->getNumOperands(); ++i) {
      auto *CS = dyn_cast<ConstantStruct>(CA->getOperand(i));
      if (!CS || CS->getNumOperands() < 2) continue;
      uint32_t prio = static_cast<uint32_t>(cast<ConstantInt>(CS->getOperand(0))->getZExtValue());
      if (const Function *Fn = ResolveDirectCallee(CS->getOperand(1))) {
        if (FuncIdx.count(Fn)) ctors.push_back({prio, Fn});
      }
    }
    std::stable_sort(ctors.begin(), ctors.end(),
                     [](const auto &a, const auto &b) { return a.first < b.first; });
  }

  bool Emit(StringRef EntryName) {
    // 1. Setup globals:
    //    Global 0 = __stack_pointer
    //    Global 1 (PIC .ldl only) = __memory_base
    B.spGlobalIdx = 0;
    if (B.isLdl) {
      B.dataSegOffset = 0;
      B.globals.push_back(0); // __stack_pointer initialized by __rbc_start
      B.memBaseGlobalIdx = 1;
      B.globals.push_back(0); // __memory_base patched by RunnerBytecode::InitializeDataSegments
    } else {
      const uint64_t mainStackBytes = static_cast<uint64_t>(kMainStackPages) * kPageSize;
      B.dataSegOffset = mainStackBytes;
      B.globals.push_back(static_cast<int64_t>(mainStackBytes)); // 2 MB stack before .data
    }

    // 2. Assign indices to defined functions & external imports
    for (Function &F : M) {
      if (F.isIntrinsic()) continue;
      if (F.getName() == "__rbc_memory_size" || F.getName() == "__rbc_memory_grow" ||
          F.getName() == "__rbc_ex_throw")
        continue;
      if (F.isDeclaration()) {
        if (F.hasExternalWeakLinkage() && !F.hasFnAttribute("rbc-import-module"))
          continue; // weak undefined symbol -> resolves to NULL
        StringRef modName = DefaultImportMod;
        StringRef symName = F.getName();
        if (F.hasFnAttribute("rbc-import-module"))
          modName = F.getFnAttribute("rbc-import-module").getValueAsString();
        if (F.hasFnAttribute("rbc-import-name"))
          symName = F.getFnAttribute("rbc-import-name").getValueAsString();
        if (F.hasSection()) {
          StringRef sec = F.getSection();
          size_t colon = sec.find(':');
          if (colon != StringRef::npos) {
            modName = sec.substr(0, colon);
            symName = sec.substr(colon + 1);
          }
        }
        if (modName == "Process")
          B.requiredPermissions |= 0x20u; // Host::Permissions::SpawnChild
        uint16_t nParams = static_cast<uint16_t>(F.arg_size() + (F.isVarArg() ? 1 : 0));
        ImportIdx[&F] = B.AddImport(modName, symName, nParams);
      } else {
        uint32_t idx = static_cast<uint32_t>(B.funcs.size());
        FuncIdx[&F] = idx;
        StringRef expName = F.getName();
        if (F.hasFnAttribute("rbc-export-name"))
          expName = F.getFnAttribute("rbc-export-name").getValueAsString();
        RbcFuncDesc fd{};
        fd.isPublicExport = (!F.hasLocalLinkage()) ? 1 : 0;
        fd.nameStrOffset = fd.isPublicExport ? B.Intern(expName) : 0u;
        B.funcs.push_back(fd);
        if (!B.isLdl) {
          if (!EntryName.empty() && F.getName() == EntryName) B.entryFunc = idx;
          else if (EntryName.empty() && (F.getName() == "_start" || F.getName() == "main")) {
            if (B.entryFunc == kNoEntryIndex || F.getName() == "_start") B.entryFunc = idx;
          }
        }
      }
    }

    // 3. Layout globals into linear memory (regular .data + separate .tdata TLS template)
    uint64_t cursor = 0;
    uint64_t tlsCursor = 0;
    for (GlobalVariable &GV : M.globals()) {
      if (GV.isDeclaration()) continue;
      if (GV.getName().starts_with("llvm.")) continue;
      uint64_t align = std::max<uint64_t>(GV.getAlign() ? GV.getAlign()->value() : 8, 8);
      if (GV.isThreadLocal()) {
        tlsCursor = (tlsCursor + align - 1) & ~(align - 1);
        TlsAddr[&GV] = tlsCursor;
        tlsCursor += DL.getTypeAllocSize(GV.getValueType());
      } else {
        cursor = (cursor + align - 1) & ~(align - 1);
        GlobalAddr[&GV] = B.dataSegOffset + cursor;
        cursor += DL.getTypeAllocSize(GV.getValueType());
      }
    }
    B.dataSegBytes.assign(static_cast<size_t>(cursor), 0);
    for (GlobalVariable &GV : M.globals()) {
      if (GV.isDeclaration() || GV.isThreadLocal() || GV.getName().starts_with("llvm.")) continue;
      if (GV.hasInitializer())
        WriteConstantBytesInto(GV.getInitializer(), B.dataSegBytes,
                               GlobalAddr[&GV] - B.dataSegOffset, true);
    }

    uint64_t totalMemEnd = B.dataSegOffset + cursor;
    if (tlsCursor > 0) {
      tlsCursor = (tlsCursor + 15ULL) & ~15ULL;
      uint64_t tlsOff = (totalMemEnd + 15ULL) & ~15ULL;
      B.tlsSegOffset = static_cast<uint32_t>(tlsOff);
      B.tlsTemplateSize = static_cast<uint32_t>(tlsCursor);
      B.tlsSegBytes.assign(static_cast<size_t>(tlsCursor), 0);
      for (GlobalVariable &GV : M.globals()) {
        if (GV.isDeclaration() || !GV.isThreadLocal() || GV.getName().starts_with("llvm.")) continue;
        if (GV.hasInitializer())
          WriteConstantBytesInto(GV.getInitializer(), B.tlsSegBytes, TlsAddr[&GV], false);
      }
      B.tlsBaseGlobalIdx = static_cast<uint32_t>(B.globals.size());
      B.globals.push_back(static_cast<int64_t>(tlsOff));
      totalMemEnd = tlsOff + tlsCursor;
    }

    uint32_t dataPages = static_cast<uint32_t>((totalMemEnd + kPageSize - 1) / kPageSize);
    if (B.isLdl) {
      B.initialPages = std::max<uint32_t>(1u, dataPages) + PicStackPages;
    } else {
      B.initialPages = std::max<uint32_t>(kMainStackPages + 1u, dataPages);
    }

    // 4. Lower every defined function body
    bool allOk = true;
    for (Function &F : M) {
      if (F.isDeclaration() || F.isIntrinsic()) continue;
      if (!LowerFunction(F, FuncIdx[&F])) allOk = false;
    }
    if (!allOk) return false;

    // 5. Emit exported forwarding trampolines for public GlobalAliases (e.g., musl weak_alias)
    StringSet<> exportedNames;
    for (const auto &fd : B.funcs)
      if (fd.isPublicExport) exportedNames.insert(B.strtab.c_str() + fd.nameStrOffset);

    for (GlobalAlias &GA : M.aliases()) {
      if (GA.hasLocalLinkage()) continue;
      if (exportedNames.count(GA.getName())) continue;
      const Function *Target = ResolveDirectCallee(&GA);
      if (!Target || !FuncIdx.count(Target)) continue;
      uint32_t tgtIdx = FuncIdx[Target];
      uint8_t nParams = B.funcs[tgtIdx].paramCount;
      std::vector<RbcInst> tramp;
      for (uint8_t p = 0; p < nParams; ++p)
        tramp.push_back(RbcInst::RRR(OP_PushArg, p, 0));
      uint8_t retReg = nParams;
      if (tgtIdx <= 65535u) {
        tramp.push_back(RbcInst::RI16(OP_Call, retReg, static_cast<uint16_t>(tgtIdx)));
      } else {
        tramp.push_back(RbcInst::RRR(OP_Call32, retReg, 0, 0));
        tramp.push_back(RbcInst::RawU32(tgtIdx));
      }
      if (Target->getReturnType()->isVoidTy())
        tramp.push_back(RbcInst::RRR(OP_RetVoid, 0, 0));
      else
        tramp.push_back(RbcInst::RRR(OP_Ret, retReg, 0));
      RbcFuncDesc fd{};
      fd.nameStrOffset = B.Intern(GA.getName());
      fd.firstInstruction = static_cast<uint32_t>(B.insts.size());
      fd.instructionCount = static_cast<uint32_t>(tramp.size());
      fd.paramCount = nParams;
      fd.registerCount = std::max<uint8_t>(3, nParams + 3);
      fd.isPublicExport = 1;
      B.funcs.push_back(fd);
      B.insts.insert(B.insts.end(), tramp.begin(), tramp.end());
      exportedNames.insert(GA.getName());
    }

    // 6. Emit __rbc_start (PIC stack init + data pointer relocations + @llvm.global_ctors)
    SmallVector<std::pair<uint32_t, const Function *>, 8> ctors;
    CollectCtors(ctors);
    if (B.isLdl || !ctors.empty()) {
      std::vector<RbcInst> startCode;
      auto emitS = [&](RbcInst ins) { startCode.push_back(ins); };
      auto emitImmS = [&](uint8_t dst, int64_t v) {
        if (v >= -32768LL && v <= 32767LL) {
          emitS(RbcInst::RI16(OP_LoadImm16, dst, static_cast<uint16_t>(static_cast<int16_t>(v))));
        } else {
          uint32_t cIdx = B.AddIntConst(v);
          if (cIdx <= 65535u) {
            emitS(RbcInst::RI16(OP_LoadConst, dst, static_cast<uint16_t>(cIdx)));
          } else {
            emitS(RbcInst::RRR(OP_LoadConst32, dst, 0, 0));
            emitS(RbcInst::RawU32(cIdx));
          }
        }
      };
      if (B.isLdl) {
        // r0 = __memory_base; __stack_pointer = r0 + initialPages * 65536
        emitS(RbcInst::RI16(OP_LoadGlobal, 0, static_cast<uint16_t>(B.memBaseGlobalIdx)));
        emitImmS(1, static_cast<int64_t>(B.initialPages) * static_cast<int64_t>(kPageSize));
        emitS(RbcInst::RRR(OP_AddI64, 1, 0, 1));
        emitS(RbcInst::RI16(OP_StoreGlobal, 1, static_cast<uint16_t>(B.spGlobalIdx)));
        // Relocate every 64-bit global pointer initialized inside .data
        for (uint64_t off : DataPtrRelocs) {
          emitImmS(1, static_cast<int64_t>(off));
          emitS(RbcInst::RRR(OP_AddI64, 1, 0, 1));
          emitS(RbcInst::RRR(OP_MemLoad64, 2, 1, 0));
          emitS(RbcInst::RRR(OP_AddI64, 2, 2, 0));
          emitS(RbcInst::RRR(OP_MemStore64, 1, 2, 0));
        }
      }
      for (const auto &c : ctors) {
        uint32_t cIdx = FuncIdx[c.second];
        if (cIdx <= 65535u) {
          emitS(RbcInst::RI16(OP_Call, 0, static_cast<uint16_t>(cIdx)));
        } else {
          emitS(RbcInst::RRR(OP_Call32, 0, 0, 0));
          emitS(RbcInst::RawU32(cIdx));
        }
      }
      emitS(RbcInst::RRR(OP_RetVoid, 0, 0));

      uint32_t sIdx = static_cast<uint32_t>(B.funcs.size());
      RbcFuncDesc fd{};
      fd.nameStrOffset = B.Intern("__rbc_start");
      fd.firstInstruction = static_cast<uint32_t>(B.insts.size());
      fd.instructionCount = static_cast<uint32_t>(startCode.size());
      fd.paramCount = 0;
      fd.registerCount = 4;
      fd.isPublicExport = 0;
      B.funcs.push_back(fd);
      B.insts.insert(B.insts.end(), startCode.begin(), startCode.end());
      B.startFuncIdx = sIdx;
    }

    if (!B.isLdl && B.entryFunc == kNoEntryIndex) {
      errs() << "[rbc-ld] Error: no entry function ('_start' or 'main') found\n";
      return false;
    }
    return true;
  }
};

// Link a bitcode/IR memory buffer or archive (.a) into Composite
static bool LinkBuffer(MemoryBufferRef MBR, Linker &L, Module &Composite,
                       LLVMContext &Ctx, std::vector<std::unique_ptr<MemoryBuffer>> &OwnedBufs,
                       std::vector<std::unique_ptr<object::Archive>> &Archives,
                       const char *Argv0) {
  if (MBR.getBuffer().starts_with("!<arch>\n")) {
    auto ArchOrErr = object::Archive::create(MBR);
    if (!ArchOrErr) {
      errs() << "[rbc-ld] Bad archive '" << MBR.getBufferIdentifier() << "': "
             << toString(ArchOrErr.takeError()) << "\n";
      return false;
    }
    Archives.push_back(std::move(*ArchOrErr));
    return true;
  }
  SMDiagnostic Err;
  auto Mod = parseIR(MBR, Err, Ctx);
  if (!Mod) {
    Err.print(Argv0, errs());
    return false;
  }
  if (L.linkInModule(std::move(Mod))) {
    errs() << "[rbc-ld] Failed to link '" << MBR.getBufferIdentifier() << "'\n";
    return false;
  }
  (void)Composite;
  (void)OwnedBufs;
  return true;
}

static bool ResolveArchives(Linker &L, Module &Composite, LLVMContext &Ctx,
                            std::vector<std::unique_ptr<object::Archive>> &Archives,
                            const char *Argv0) {
  if (Archives.empty()) return true;
  struct MemberInfo {
    MemoryBufferRef buf;
    StringSet<> defs;
    bool linked = false;
  };
  std::vector<MemberInfo> members;
  StringSet<> seenArchives;
  for (auto &Arch : Archives) {
    if (!seenArchives.insert(Arch->getFileName()).second)
      continue; // CMake often repeats static archives on the link line
    Error Err = Error::success();
    for (const auto &C : Arch->children(Err)) {
      auto MBOrErr = C.getMemoryBufferRef();
      if (!MBOrErr) { consumeError(MBOrErr.takeError()); continue; }
      SMDiagnostic DErr;
      auto Mod = parseIR(*MBOrErr, DErr, Ctx);
      if (!Mod) continue;
      MemberInfo mi{*MBOrErr, {}, false};
      for (const Function &F : *Mod)
        if (!F.isDeclaration() && !F.hasLocalLinkage()) mi.defs.insert(F.getName());
      for (const GlobalVariable &G : Mod->globals())
        if (!G.isDeclaration() && !G.hasLocalLinkage()) mi.defs.insert(G.getName());
      for (const GlobalAlias &A : Mod->aliases())
        if (!A.hasLocalLinkage()) mi.defs.insert(A.getName());
      members.push_back(std::move(mi));
    }
    if (Err) { errs() << "[rbc-ld] Archive error: " << toString(std::move(Err)) << "\n"; return false; }
  }

  bool progress = true;
  while (progress) {
    progress = false;
    StringSet<> undefs;
    for (const Function &F : Composite)
      if (F.isDeclaration() && !F.isIntrinsic()) undefs.insert(F.getName());
    for (const GlobalVariable &G : Composite.globals())
      if (G.isDeclaration()) undefs.insert(G.getName());

    for (auto &mi : members) {
      if (mi.linked) continue;
      bool needed = false;
      for (const auto &u : undefs)
        if (mi.defs.count(u.getKey())) { needed = true; break; }
      if (!needed) continue;
      mi.linked = true;
      progress = true;
      for (const auto &d : mi.defs)
        undefs.erase(d.getKey());
      SMDiagnostic DErr;
      auto Mod = parseIR(mi.buf, DErr, Ctx);
      if (!Mod) { DErr.print(Argv0, errs()); return false; }
      if (L.linkInModule(std::move(Mod))) {
        errs() << "[rbc-ld] Failed to link archive member '" << mi.buf.getBufferIdentifier() << "'\n";
        return false;
      }
    }
  }
  return true;
}

} // namespace

static cl::list<std::string> InputFiles(cl::Positional, cl::ZeroOrMore,
                                        cl::desc("<input bitcode/.o/.a files>"));
static cl::opt<std::string> OutputFile("o", cl::desc("Output .ran/.ldl file"),
                                       cl::value_desc("filename"), cl::init("a.ran"));
static cl::opt<bool> BuildLdl("ldl", cl::desc("Emit shared library (.ldl)"));
static cl::opt<std::string> EntrySym("entry", cl::desc("Entry symbol name"), cl::init(""));
static cl::opt<std::string> DefImportMod("default-import-module",
                                         cl::desc("Default module for external imports"),
                                         cl::init("libc.ldl"));
static cl::opt<unsigned> PicStackPagesOpt("pic-stack-pages",
                                          cl::desc("Stack pages reserved in PIC .ldl"),
                                          cl::init(2));
static cl::list<std::string> LibDirs("L", cl::Prefix, cl::desc("Library search directory"));
static cl::list<std::string> LibNames("l", cl::Prefix, cl::desc("Link archive lib<name>.a"));
static cl::opt<bool> AllowUndef("allow-undefined", cl::desc("Allow unresolved imports"));
static cl::opt<bool> NoEntry("no-entry", cl::desc("No entry function"));
static cl::opt<bool> ExportDyn("export-dynamic", cl::desc("Export all non-local symbols"));
static cl::opt<bool> BSymbolic("Bsymbolic", cl::desc("Symbolic internal binding"));
static cl::opt<bool> GcSections("gc-sections", cl::desc("Accepted for linker compatibility"));
static cl::opt<bool> NoGcSections("no-gc-sections", cl::desc("Accepted for linker compatibility"));
static cl::opt<bool> AsNeeded("as-needed", cl::desc("Accepted for linker compatibility"));
static cl::opt<bool> NoAsNeeded("no-as-needed", cl::desc("Accepted for linker compatibility"));
static cl::opt<bool> ColorDiag("color-diagnostics", cl::desc("Accepted for linker compatibility"));
static cl::list<std::string> RPathOpt("rpath", cl::desc("Accepted for linker compatibility"));
static cl::list<std::string> ZOpt("z", cl::Prefix, cl::desc("Accepted for linker compatibility"));
static cl::opt<std::string> VersionScriptOpt("version-script", cl::desc("Accepted for linker compatibility"));

int main(int argc, char **argv) {
  InitLLVM X(argc, argv);

  // Expand @response files cleanly
  BumpPtrAllocator Alloc;
  StringSaver Saver(Alloc);
  SmallVector<const char *, 64> ExpandedArgs(argv, argv + argc);
  cl::ExpansionContext ECtx(Alloc, cl::TokenizeGNUCommandLine);
  if (Error E = ECtx.expandResponseFiles(ExpandedArgs)) {
    errs() << "[rbc-ld] Response file error: " << toString(std::move(E)) << "\n";
    return 1;
  }

  cl::ParseCommandLineOptions(static_cast<int>(ExpandedArgs.size()),
                              ExpandedArgs.data(),
                              "Runner SubOS Direct LLVM IR -> RBC64 Linker\n");

  if (InputFiles.empty()) {
    errs() << "[rbc-ld] Error: no input files\n";
    return 1;
  }

  LLVMContext Ctx;
  auto Composite = std::make_unique<Module>("rbc_module", Ctx);
  Composite->setDataLayout("e-m:e-p:64:64-i64:64-n32:64-S128");
  Composite->setTargetTriple(Triple("rbc64-unknown-runner"));
  Linker L(*Composite);

  std::vector<std::unique_ptr<MemoryBuffer>> OwnedBufs;
  std::vector<std::unique_ptr<object::Archive>> Archives;

  auto LoadAndLinkPath = [&](StringRef Path) -> bool {
    auto BufOrErr = MemoryBuffer::getFileOrSTDIN(Path);
    if (!BufOrErr) {
      errs() << "[rbc-ld] Cannot open '" << Path << "': "
             << BufOrErr.getError().message() << "\n";
      return false;
    }
    MemoryBufferRef MBR = (*BufOrErr)->getMemBufferRef();
    OwnedBufs.push_back(std::move(*BufOrErr));
    return LinkBuffer(MBR, L, *Composite, Ctx, OwnedBufs, Archives, argv[0]);
  };

  for (const std::string &Path : InputFiles) {
    if (!LoadAndLinkPath(Path)) return 1;
  }

  // Resolve -l<name> archives across -L search directories
  for (const std::string &Lib : LibNames) {
    bool found = false;
    for (const std::string &Dir : LibDirs) {
      SmallString<256> Cand(Dir);
      sys::path::append(Cand, "lib" + Lib + ".a");
      if (sys::fs::exists(Cand)) {
        if (!LoadAndLinkPath(Cand)) return 1;
        found = true;
        break;
      }
    }
    if (!found) {
      // If not found as .a, allow unresolved symbols to bind as dynamic .ldl imports
    }
  }

  if (!ResolveArchives(L, *Composite, Ctx, Archives, argv[0])) {
    errs() << "[rbc-ld] ResolveArchives failed\n";
    return 1;
  }

  // Dead-code elimination (--gc-sections / /OPT:REF) for .ran executables:
  // internalize everything except entry points, EH runtime helper, and llvm.* metadata, then prune unreachable code.
  if (!BuildLdl && !ExportDyn) {
    ModuleAnalysisManager MAM;
    InternalizePass([&](const GlobalValue &GV) {
      StringRef N = GV.getName();
      if (N == "_start" || N == "main" || (!EntrySym.empty() && N == EntrySym) ||
          N == "__rbc_start" || N == "__rbc_eh_match" || N.starts_with("llvm."))
        return true;
      if (auto *Fn = dyn_cast<Function>(&GV))
        if (Fn->hasFnAttribute("rbc-export-name")) return true;
      return false;
    }).run(*Composite, MAM);
    GlobalDCEPass().run(*Composite, MAM);
  }

  // Scalarize any LLVM vector ops into pure 64-bit scalar RBC instructions
  {
    FunctionAnalysisManager FAM;
    FAM.registerPass([] { return DominatorTreeAnalysis(); });
    FAM.registerPass([] { return TargetIRAnalysis(); });
    FAM.registerPass([] { return PassInstrumentationAnalysis(); });
    ScalarizerPassOptions Opts;
    Opts.ScalarizeVariableInsertExtract = true;
    Opts.ScalarizeLoadStore = true;
    ScalarizerPass SP(Opts);
    for (Function &F : *Composite)
      if (!F.isDeclaration()) SP.run(F, FAM);
  }

  RbcBuilder B;
  B.isLdl = BuildLdl;
  ModuleEmitter Emitter(*Composite, B, DefImportMod, PicStackPagesOpt);
  if (!Emitter.Emit(EntrySym)) {
    errs() << "[rbc-ld] Emit failed\n";
    return 1;
  }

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
         << " B | rbc64 " << (B.isLdl ? "PIC .ldl" : "native .ran")
         << " | funcs=" << B.funcs.size()
         << " imp=" << B.imports.size()
         << " insts=" << B.insts.size()
         << " data=" << B.dataSegBytes.size() << " B)\n";
  return 0;
}
