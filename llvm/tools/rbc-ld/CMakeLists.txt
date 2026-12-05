set(LLVM_LINK_COMPONENTS
  BinaryFormat
  BitReader
  Core
  IRReader
  Linker
  Object
  Passes
  Support
  TransformUtils
  )

add_llvm_tool(rbc-ld
  rbc-ld.cpp
  )
