set(LLVM_LINK_COMPONENTS
  Analysis
  BinaryFormat
  BitReader
  Core
  IPO
  IRReader
  Linker
  Object
  ScalarOpts
  Support
  TransformUtils
  )

add_llvm_tool(rbc-ld
  rbc-ld.cpp
  )
