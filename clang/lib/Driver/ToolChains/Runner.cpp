//===--- Runner.cpp - Runner SubOS RBC64 ToolChain --------------*- C++ -*-===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//

#include "Runner.h"
#include "clang/Driver/CommonArgs.h"
#include "clang/Driver/Compilation.h"
#include "clang/Driver/Driver.h"
#include "clang/Driver/InputInfo.h"
#include "clang/Options/Options.h"
#include "llvm/Option/ArgList.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/Path.h"

using namespace clang::driver;
using namespace clang::driver::tools;
using namespace clang::driver::toolchains;
using namespace llvm::opt;

namespace {

static std::string findBuildRoot(const Driver &D) {
  // Supports both <root>/build/llvm/bin/clang.exe and <root>/build/bin/clang.ran
  llvm::SmallString<256> P(D.Dir);
  llvm::sys::path::remove_filename(P); // <root>/build (for build/bin) or <root>/build/llvm
  llvm::SmallString<256> Probe(P);
  llvm::sys::path::append(Probe, "musl", "crt1.o");
  if (llvm::sys::fs::exists(Probe))
    return std::string(P);
  llvm::sys::path::remove_filename(P); // <root>/build
  return std::string(P);
}

static std::string findRepoRoot(const Driver &D) {
  llvm::SmallString<256> P(findBuildRoot(D));
  llvm::sys::path::remove_filename(P); // <root>
  return std::string(P);
}

} // namespace

void rbc::Linker::ConstructJob(Compilation &C, const JobAction &JA,
                               const InputInfo &Output,
                               const InputInfoList &Inputs,
                               const ArgList &Args,
                               const char *LinkingOutput) const {
  const ToolChain &TC = getToolChain();
  const Driver &D = TC.getDriver();
  ArgStringList CmdArgs;

  const bool isShared = Args.hasArg(options::OPT_shared);
  if (isShared)
    CmdArgs.push_back("--ldl");

  Args.AddAllArgs(CmdArgs, options::OPT_L);
  AddLinkerInputs(TC, Inputs, Args, CmdArgs, JA);

  const bool noStdlib = Args.hasArg(options::OPT_nostdlib);
  const bool noStart = noStdlib || Args.hasArg(options::OPT_nostartfiles);
  const bool noDefLibs = noStdlib || Args.hasArg(options::OPT_nodefaultlibs);

  std::string SysRoot = D.SysRoot;
  std::string BuildRoot = findBuildRoot(D);

  auto addIfExists = [&](llvm::StringRef p) -> bool {
    if (llvm::sys::fs::exists(p)) {
      CmdArgs.push_back(Args.MakeArgString(p));
      return true;
    }
    return false;
  };

  if (!isShared && !noStart) {
    bool added = false;
    if (!SysRoot.empty()) {
      llvm::SmallString<256> P(SysRoot);
      llvm::sys::path::append(P, "lib", "crt1.o");
      added = addIfExists(P);
    }
    if (!added) {
      llvm::SmallString<256> P(BuildRoot);
      llvm::sys::path::append(P, "musl", "crt1.o");
      addIfExists(P);
    }
  }

  if (!isShared && !noDefLibs && D.CCCIsCXX()) {
    for (const char *LibName : {"libc++.a", "libc++abi.a"}) {
      bool added = false;
      if (!SysRoot.empty()) {
        llvm::SmallString<256> P(SysRoot);
        llvm::sys::path::append(P, "lib", LibName);
        added = addIfExists(P);
      }
      if (!added) {
        llvm::SmallString<256> P(BuildRoot);
        llvm::sys::path::append(P, "libcxx", LibName);
        addIfExists(P);
      }
    }
  }

  CmdArgs.push_back("-o");
  CmdArgs.push_back(Output.getFilename());

#ifdef __RUNNER_SUBOS__
  std::string LinkerExe = TC.GetProgramPath("rbc-ld.ran");
  if (!llvm::sys::fs::exists(LinkerExe))
    LinkerExe = TC.GetProgramPath("rbc-ld");
  const char *Exec = Args.MakeArgString(LinkerExe);
#else
  const char *Exec = Args.MakeArgString(TC.GetProgramPath("rbc-ld"));
#endif
  C.addCommand(std::make_unique<Command>(JA, *this,
                                         ResponseFileSupport::AtFileUTF8(),
                                         Exec, CmdArgs, Inputs, Output));
}

RunnerToolChain::RunnerToolChain(const Driver &D, const llvm::Triple &Triple,
                                 const ArgList &Args)
    : ToolChain(D, Triple, Args) {
  getProgramPaths().push_back(getDriver().Dir);
}

void RunnerToolChain::AddClangSystemIncludeArgs(
    const ArgList &DriverArgs, ArgStringList &CC1Args) const {
  if (DriverArgs.hasArg(options::OPT_nostdinc) ||
      DriverArgs.hasArg(options::OPT_nostdlibinc))
    return;

  const Driver &D = getDriver();
  auto addSys = [&](llvm::StringRef p) {
    if (llvm::sys::fs::exists(p))
      addSystemInclude(DriverArgs, CC1Args, p);
  };

  if (!D.SysRoot.empty()) {
    llvm::SmallString<256> P(D.SysRoot);
    llvm::sys::path::append(P, "include");
    addSys(P);
  }

  std::string BuildRoot = findBuildRoot(D);
  std::string RepoRoot = findRepoRoot(D);

  auto addRel = [&](llvm::StringRef base, std::initializer_list<llvm::StringRef> parts) {
    llvm::SmallString<256> P(base);
    for (auto s : parts) llvm::sys::path::append(P, s);
    addSys(P);
  };

  addRel(RepoRoot, {"RunnerECO", "third_party", "musl", "arch", "runner"});
  addRel(RepoRoot, {"RunnerECO", "third_party", "musl", "arch", "generic"});
  addRel(BuildRoot, {"musl", "include"});
  addRel(RepoRoot, {"RunnerECO", "third_party", "musl", "include"});

  if (!DriverArgs.hasArg(options::OPT_nobuiltininc)) {
    llvm::SmallString<256> P(D.ResourceDir);
    llvm::sys::path::append(P, "include");
    addSys(P);
  }
}

void RunnerToolChain::AddClangCXXStdlibIncludeArgs(
    const ArgList &DriverArgs, ArgStringList &CC1Args) const {
  if (DriverArgs.hasArg(options::OPT_nostdinc) ||
      DriverArgs.hasArg(options::OPT_nostdincxx) ||
      DriverArgs.hasArg(options::OPT_nostdlibinc))
    return;

  const Driver &D = getDriver();
  auto addSys = [&](llvm::StringRef p) {
    if (llvm::sys::fs::exists(p))
      addSystemInclude(DriverArgs, CC1Args, p);
  };

  if (!D.SysRoot.empty()) {
    llvm::SmallString<256> P(D.SysRoot);
    llvm::sys::path::append(P, "include", "c++", "v1");
    addSys(P);
  }

  std::string BuildRoot = findBuildRoot(D);
  std::string RepoRoot = findRepoRoot(D);

  auto addRel = [&](llvm::StringRef base, std::initializer_list<llvm::StringRef> parts) {
    llvm::SmallString<256> P(base);
    for (auto s : parts) llvm::sys::path::append(P, s);
    addSys(P);
  };

  addRel(BuildRoot, {"libcxx", "include"});
  addRel(RepoRoot, {"RunnerECO", "third_party", "llvm", "llvm-project", "libcxx", "include"});
  addRel(RepoRoot, {"RunnerECO", "third_party", "llvm", "llvm-project", "libcxxabi", "include"});
}

Tool *RunnerToolChain::buildLinker() const {
  return new tools::rbc::Linker(*this);
}
