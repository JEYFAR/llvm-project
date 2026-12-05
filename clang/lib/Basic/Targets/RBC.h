//===--- RBC.h - Declare Runner SubOS RBC64 target support ------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#ifndef LLVM_CLANG_LIB_BASIC_TARGETS_RBC_H
#define LLVM_CLANG_LIB_BASIC_TARGETS_RBC_H

#include "clang/Basic/MacroBuilder.h"
#include "clang/Basic/TargetInfo.h"
#include "clang/Basic/TargetOptions.h"
#include "llvm/Support/Compiler.h"
#include "llvm/TargetParser/Triple.h"

namespace clang {
namespace targets {

class LLVM_LIBRARY_VISIBILITY RBC64TargetInfo : public TargetInfo {
public:
  RBC64TargetInfo(const llvm::Triple &Triple, const TargetOptions &)
      : TargetInfo(Triple) {
    BigEndian = false;
    TLSSupported = true;
    HasFloat16 = false;
    HasBFloat16 = false;
    IntWidth = 32;
    IntAlign = 32;
    LongWidth = 64;
    LongAlign = 64;
    LongLongWidth = 64;
    LongLongAlign = 64;
    PointerWidth = 64;
    PointerAlign = 64;
    LongDoubleWidth = 64;
    LongDoubleAlign = 64;
    LongDoubleFormat = &llvm::APFloat::IEEEdouble();
    SizeType = UnsignedLong;
    PtrDiffType = SignedLong;
    IntPtrType = SignedLong;
    Int64Type = SignedLong;
    IntMaxType = SignedLong;
    SigAtomicType = SignedInt;
    MaxAtomicPromoteWidth = 64;
    MaxAtomicInlineWidth = 64;
    SuitableAlign = 128;
    NoAsmVariants = true;
    TheCXXABI.set(TargetCXXABI::GenericItanium);
    resetDataLayout("e-m:e-p:64:64-i64:64-n32:64-S128");
  }

  void getTargetDefines(const LangOptions &Opts,
                        MacroBuilder &Builder) const override {
    Builder.defineMacro("__rbc__");
    Builder.defineMacro("__rbc64__");
    Builder.defineMacro("__RUNNER_SUBOS__", "1");
    Builder.defineMacro("__LP64__", "1");
    Builder.defineMacro("_LP64", "1");
    Builder.defineMacro("__LITTLE_ENDIAN__", "1");
    if (Opts.CPlusPlus)
      Builder.defineMacro("_GNU_SOURCE");
  }

  bool hasBitIntType() const override { return true; }

  bool hasFeature(StringRef Feature) const override {
    return Feature == "rbc64" || Feature == "atomics";
  }

  llvm::SmallVector<Builtin::InfosShard> getTargetBuiltins() const override {
    return {};
  }

  std::string_view getClobbers() const override { return ""; }
  ArrayRef<const char *> getGCCRegNames() const override { return {}; }
  ArrayRef<TargetInfo::GCCRegAlias> getGCCRegAliases() const override {
    return {};
  }
  bool validateAsmConstraint(const char *&Name,
                             TargetInfo::ConstraintInfo &Info) const override {
    return false;
  }
  BuiltinVaListKind getBuiltinVaListKind() const override {
    return TargetInfo::VoidPtrBuiltinVaList;
  }
};

} // namespace targets
} // namespace clang

#endif // LLVM_CLANG_LIB_BASIC_TARGETS_RBC_H
