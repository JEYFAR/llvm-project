//===--- rbc_unwind.cpp - Native RBC64 C++ Exception Unwind Runtime -------===//
//
// Bridges Itanium C++ ABI (libc++abi) directly onto Runner SubOS RBC64
// structured exception opcodes (ExPushHandler / ExPopHandler / ExThrow / ExCatch)
// with zero DWARF/LSDA tables and zero WebAssembly dependencies.
//
//===----------------------------------------------------------------------===//

#include "cxa_exception.h"
#include "private_typeinfo.h"
#include <cstdint>
#include <unwind.h>

extern "C" {

// Lowered directly by rbc-ld to OP_ExThrow (tag, payload)
void __rbc_ex_throw(int64_t tag, int64_t payload);

_Unwind_Reason_Code _Unwind_RaiseException(_Unwind_Exception *exc) {
  __rbc_ex_throw(0, static_cast<int64_t>(reinterpret_cast<uintptr_t>(exc)));
  return _URC_END_OF_STACK;
}

void _Unwind_Resume(_Unwind_Exception *exc) {
  __rbc_ex_throw(0, static_cast<int64_t>(reinterpret_cast<uintptr_t>(exc)));
}

void _Unwind_DeleteException(_Unwind_Exception *exc) {
  if (exc && exc->exception_cleanup)
    exc->exception_cleanup(_URC_FOREIGN_EXCEPTION_CAUGHT, exc);
}

_Unwind_Reason_Code __gxx_personality_v0(int, _Unwind_Action, uint64_t,
                                         _Unwind_Exception *,
                                         _Unwind_Context *) {
  return _URC_NO_REASON;
}

int32_t __rbc_eh_match(_Unwind_Exception *unwind_exc, const void *catch_ti_raw) {
  using namespace __cxxabiv1;
  if (!unwind_exc) return 0;

  __cxa_exception *hdr = reinterpret_cast<__cxa_exception *>(unwind_exc + 1) - 1;
  void *adjusted = nullptr;
  const __shim_type_info *thrown_ti = nullptr;

  if (__getExceptionClass(unwind_exc) == kOurDependentExceptionClass) {
    auto *dep = reinterpret_cast<__cxa_dependent_exception *>(unwind_exc + 1) - 1;
    adjusted = dep->primaryException;
    auto *primary = reinterpret_cast<__cxa_exception *>(adjusted) - 1;
    thrown_ti = static_cast<const __shim_type_info *>(primary->exceptionType);
  } else if (__isOurExceptionClass(unwind_exc)) {
    adjusted = reinterpret_cast<void *>(unwind_exc + 1);
    thrown_ti = static_cast<const __shim_type_info *>(hdr->exceptionType);
  } else {
    // Foreign exception: only catch(...) matches
    if (catch_ti_raw == nullptr) {
      hdr->adjustedPtr = unwind_exc;
      return 1;
    }
    return 0;
  }

  if (catch_ti_raw == nullptr) {
    hdr->adjustedPtr = adjusted;
    return 1;
  }

  const auto *catch_ti = static_cast<const __shim_type_info *>(catch_ti_raw);
  if (thrown_ti && catch_ti->can_catch(thrown_ti, adjusted)) {
    hdr->adjustedPtr = adjusted;
    return 1;
  }
  return 0;
}

} // extern "C"
