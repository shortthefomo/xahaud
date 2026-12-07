cmake_minimum_required(VERSION 3.11)

project(xahau_slhdsa LANGUAGES C)

# SHA2 parameter sets only. SHAKE is a separate instantiation and is not
# compiled, so its Keccak symbols never meet PQClean's SHAKE.
add_library(xahau_slhdsa STATIC
  sha2_256.c
  sha2_512.c
  slh_dsa.c
  slh_sha2.c
)
add_library(xahau::slhdsa ALIAS xahau_slhdsa)

target_include_directories(xahau_slhdsa PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}
)

set_target_properties(xahau_slhdsa PROPERTIES
  UNITY_BUILD OFF
  C_STANDARD 99
  C_EXTENSIONS OFF
)
target_compile_options(xahau_slhdsa PRIVATE -w)
