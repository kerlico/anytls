add_library(kerlico-anytls STATIC
  anytls.cpp
  wire.cpp
  shadowtls.cpp
)
target_link_libraries(kerlico-anytls
  PRIVATE kerlico-crypto kerlico-ssl pthread
  PUBLIC kerlico-outbound)
target_include_directories(kerlico-anytls
  PUBLIC ${CMAKE_SOURCE_DIR}/third_party/boringssl/include
  PUBLIC ${CMAKE_SOURCE_DIR}/src)

# The end-to-end test needs a self-signed identity; generate it into the
# build tree at configure time (openssl CLI is available on this host).
file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/testdata)
execute_process(
    COMMAND openssl req -x509 -newkey rsa:2048
            -keyout ${CMAKE_BINARY_DIR}/testdata/anytls-test.key
            -out ${CMAKE_BINARY_DIR}/testdata/anytls-test.crt
            -days 30 -nodes -subj /CN=localhost
    RESULT_VARIABLE cert_generated)
if(NOT cert_generated EQUAL 0)
    message(FATAL_ERROR "cannot generate the anytls test certificate")
endif()

add_executable(anytls_tests tests/anytls.cpp)
target_link_libraries(anytls_tests PRIVATE kerlico-anytls kerlico-crypto kerlico-ssl)
target_compile_definitions(anytls_tests PRIVATE
  KERLICO_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
  KERLICO_BINARY_DIR="${CMAKE_BINARY_DIR}")
add_test(NAME anytls COMMAND anytls_tests)
