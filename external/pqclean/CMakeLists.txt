cmake_minimum_required(VERSION 3.11)

project(xahau_mldsa44 LANGUAGES C)

add_library(xahau_mldsa44 STATIC
  common/fips202.c
  common/randombytes.c
  ml-dsa-44/ntt.c
  ml-dsa-44/packing.c
  ml-dsa-44/poly.c
  ml-dsa-44/polyvec.c
  ml-dsa-44/reduce.c
  ml-dsa-44/rounding.c
  ml-dsa-44/sign.c
  ml-dsa-44/symmetric-shake.c
)
add_library(xahau::mldsa44 ALIAS xahau_mldsa44)

include(GNUInstallDirs)
target_include_directories(xahau_mldsa44 PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/ml-dsa-44>
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/common>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

if(NOT TARGET OpenSSL::Crypto)
  find_package(OpenSSL REQUIRED)
endif()
target_link_libraries(xahau_mldsa44 PUBLIC OpenSSL::Crypto)

set_target_properties(xahau_mldsa44 PROPERTIES
  UNITY_BUILD OFF
  C_STANDARD 11
  C_EXTENSIONS OFF
)
target_compile_options(xahau_mldsa44 PRIVATE -w)

# crypto links this publicly, so the target has to be in an export set.
install(
  TARGETS xahau_mldsa44
  EXPORT xahau_mldsa44-exports
  ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
)
install(
  EXPORT xahau_mldsa44-exports
  DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/xahau_mldsa44"
  FILE xahau_mldsa44-targets.cmake
  NAMESPACE xahau::
)
