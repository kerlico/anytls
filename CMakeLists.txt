add_library(kerlico-anytls STATIC
  anytls.cpp
)
target_link_libraries(kerlico-anytls
  PUBLIC kerlico-core kerlico-outbound
  PRIVATE kerlico-crypto kerlico-ssl pthread)
target_include_directories(kerlico-anytls
  PUBLIC ${CMAKE_SOURCE_DIR}/third_party/boringssl/include
  PUBLIC ${CMAKE_SOURCE_DIR}/src)

add_executable(anytls_tests tests/anytls.cpp)
target_link_libraries(anytls_tests PRIVATE kerlico-anytls kerlico-crypto kerlico-ssl)
target_compile_definitions(anytls_tests PRIVATE
  KERLICO_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
add_test(NAME anytls COMMAND anytls_tests)
