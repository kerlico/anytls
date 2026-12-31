# kerlico/anytls — builds standalone (top level) or as a submodule of kerlico/kerlico.
cmake_minimum_required(VERSION 3.22)
project(kerlico-anytls LANGUAGES C CXX)

if(PROJECT_IS_TOP_LEVEL)
  include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/KerlicoSdk.cmake)
endif()
option(KERLICO_BUILD_TESTS "Build protocol tests" ON)

add_library(kerlico-anytls STATIC
  src/anytls.cpp
  src/landing.cpp
  src/relay_reactor.cpp
  src/wire.cpp
  src/shadowtls.cpp
  src/module.cpp)
target_include_directories(kerlico-anytls PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(kerlico-anytls PUBLIC kerlico-module  PRIVATE kerlico-ssl kerlico-crypto pthread)
kerlico_add_protocol(NAME anytls TARGET kerlico-anytls)

if(PROJECT_IS_TOP_LEVEL)
  # Single-protocol server: same config format as kerlico-server.
  kerlico_add_module_registry()
  kerlico_add_server_executable(kerlico-anytls-server)
endif()

if(KERLICO_BUILD_TESTS)
  target_compile_definitions(kerlico-anytls PRIVATE KERLICO_ANYTLS_TESTS)
  kerlico_test_certificate()
  kerlico_add_test(anytls SOURCES tests/anytls.cpp LIBS kerlico-anytls kerlico-ssl)
endif()
