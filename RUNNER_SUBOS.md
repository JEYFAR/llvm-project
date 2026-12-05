# LLVM / Clang / libc++ for Runner SubOS (`rbc64-runner`)

Fork maintained on branch **`runner-subos`** to compile C and C++20/23 directly to native 64-bit Runner SubOS bytecode (`.ran` / `.ldl`) with **zero WebAssembly** and **zero `wasm2rbc`**.

## What Was Changed

### 1. Target Triple & Data Layout (`rbc64-runner`, LP64)
- `llvm/include/llvm/TargetParser/Triple.h`, `TripleName.def`, `llvm/lib/TargetParser/Triple.cpp`, `TargetDataLayout.cpp`:
  - Added `ArchType::rbc64`, `OSType::Runner`, and data layout `e-m:e-p:64:64-i64:64-n32:64-S128`.
- `clang/lib/Basic/Targets/RBC.h`, `clang/lib/Basic/Targets.cpp`:
  - Added `RBC64TargetInfo` (64-bit little-endian LP64, `long double == IEEEdouble`, `GenericItanium` C++ ABI, `_BitInt`, TLS, atomics, `__rbc__`, `__rbc64__`, `__RUNNER_SUBOS__=1`, `_GNU_SOURCE` in C++).
- `clang/include/clang/Basic/Attr.td`, `clang/lib/CodeGen/TargetInfo.{h,cpp}`, `CodeGenModule.cpp`:
  - Enabled `__attribute__((import_module("..."), import_name("..."), export_name("...")))` for `rbc64` (`rbc-import-module`, `rbc-import-name`, `rbc-export-name`).

### 2. Driver & Auto-Sysroot (`clang` / `clang++`)
- `clang/lib/Driver/ToolChains/Runner.{h,cpp}`, `Clang.cpp`, `Driver.cpp`:
  - Emits optimized LLVM Bitcode (`-emit-llvm-bc`) into `.o` files with SIMD vectorization disabled by default.
  - Auto-discovers Runner SubOS sysroot headers (`musl` + `libc++` + `libc++abi`) and links `crt1.o` (+ `libc++.a` / `libc++abi.a` in C++ mode) via `rbc-ld`.

### 3. Direct LLVM IR → RBC64 Linker & Emitter (`llvm/tools/rbc-ld/`)
- `llvm/tools/rbc-ld/rbc-ld.cpp` + `CMakeLists.txt`:
  - Links bitcode `.o`/`.bc`/`.ll` and `.a` archives (`llvm::Linker`, `@response_files`, `-L`/`-l`).
  - Runs `ScalarizerPass` to scalarize any remaining vector IR.
  - Lowers SSA LLVM IR directly into 4-byte RBC64 instructions:
    - Direct register allocation up to 234 SSA slots, automatic linear-stack spilling for larger functions.
    - Variadic ABI (`va_start`, `va_arg`, `va_copy`, `va_end`, variadic calls across `.ran` ↔ `.ldl`).
    - PIC `.ldl` shared linear memory (`__memory_base`, `.data` pointer relocations, PIC stack init, `@llvm.global_ctors`, `GlobalAlias` export trampolines).
    - Per-thread `thread_local` (`.tdata` template in `__rbc.abi` v3 + `llvm.threadlocal.address`).
    - Sub-word (1B/2B) and 32/64-bit linear-memory atomics (`AtomicCmpXchg`, `AtomicRMW`).
    - Native structured C++ exceptions (`invoke`, `landingpad`, `resume`, `eh.typeid.for`, `__rbc_ex_throw` → RBC `ExPushHandler`/`ExPopHandler`/`ExThrow`/`ExCatch`).
  - Serializes `.ran` / `.ldl` binaries directly with `wyhash64` `contentHash` and `__rbc.abi` v2/v3.

### 4. Native C++23 Runtime (`libc++` + `libc++abi`)
- `libcxxabi/src/rbc_unwind.cpp`: native `_Unwind_RaiseException`, `_Unwind_Resume`, `_Unwind_DeleteException`, and `__rbc_eh_match` over RBC exception opcodes (replaces `Unwind-wasm.c` and DWARF `cxa_personality.cpp`).
- `libcxx/include/__config`, `libcxx/src/random.cpp`: enables `getentropy` for `std::random_device` on `__RUNNER_SUBOS__`.

## Build Steps (Windows / Ninja + clang-cl)

Run from the `RunnerECO` workspace root inside a Visual Studio x64 environment (`vcvars64.bat`):

```powershell
cmake -G Ninja `
  -S RunnerECO\third_party\llvm\llvm-project\llvm `
  -B build\llvm `
  -DCMAKE_MAKE_PROGRAM=C:/source/repos/RunnerECO/ninja.exe `
  -DCMAKE_BUILD_TYPE=Release `
  -DCMAKE_C_COMPILER="C:/Program Files/LLVM/bin/clang-cl.exe" `
  -DCMAKE_CXX_COMPILER="C:/Program Files/LLVM/bin/clang-cl.exe" `
  -DCMAKE_LINKER="C:/Program Files/LLVM/bin/lld-link.exe" `
  -DLLVM_ENABLE_PROJECTS=clang `
  -DLLVM_TARGETS_TO_BUILD="" `
  -DLLVM_ENABLE_DIA_SDK=OFF `
  -DCLANG_ENABLE_CIR=OFF `
  -DLLVM_INCLUDE_TESTS=OFF -DLLVM_INCLUDE_BENCHMARKS=OFF `
  -DLLVM_INCLUDE_EXAMPLES=OFF -DLLVM_INCLUDE_DOCS=OFF `
  -DLLVM_BUILD_UTILS=OFF -DCLANG_ENABLE_STATIC_ANALYZER=OFF `
  -DCLANG_INCLUDE_TESTS=OFF -DLLVM_ENABLE_PDB=OFF

.\ninja.exe -C build\llvm clang rbc-ld llvm-ar
Copy-Item -Force build\llvm\bin\clang.exe build\llvm\bin\clang++.exe
```

## Build `libc.ldl` and `libc++.ldl`

```powershell
python RunnerECO\tools\build_libc.py
python RunnerECO\tools\build_libcxx.py
```

## Compile C / C++23 Directly to Runner SubOS

```powershell
# C99/C11
.\build\llvm\bin\clang.exe --target=rbc64-runner -O2 app.c -o app.ran

# C++23 (auto-links crt1.o, libc++.a, libc++abi.a; imports libc.ldl)
.\build\llvm\bin\clang++.exe --target=rbc64-runner -O2 -std=c++23 app.cpp -o app.ran

# Execute
.\build\bin\runner.exe app.ran
```
