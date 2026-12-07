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

include(GNUInstallDirs)
target_include_directories(xahau_slhdsa PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

set_target_properties(xahau_slhdsa PROPERTIES
  UNITY_BUILD OFF
  C_STANDARD 99
  C_EXTENSIONS OFF
)
target_compile_options(xahau_slhdsa PRIVATE -w)

# crypto links this publicly, so the target has to be in an export set.
install(
  TARGETS xahau_slhdsa
  EXPORT xahau_slhdsa-exports
  ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
)
install(
  EXPORT xahau_slhdsa-exports
  DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/xahau_slhdsa"
  FILE xahau_slhdsa-targets.cmake
  NAMESPACE xahau::
)
