# quack_oauth_test_host: the server-callback mode test host (test-only, never shipped).
#
# Builds DuckDB v2.0.1 (the repo's duckdb submodule) with quack_oauth statically linked and DuckDB's
# loadable-extension capability, plus the test pause points (QUACK_OAUTH_TEST_HOOKS). quack is NOT
# linked: like erpl-gateway (owner decision P27) the host LOADs DuckDB's signed v2.0.1 release file,
# pinned by SHA-256 in quack_release.lock (scripts/fetch_quack_release.py downloads it). quack's
# source at the pinned commit is used for its headers only (QuackSessionState).
#   cmake -G Ninja -S test/host -B build/test_host -DCMAKE_BUILD_TYPE=Release \
#         -DCMAKE_TOOLCHAIN_FILE=$VCPKG_TOOLCHAIN_PATH [-DQUACK_SOURCE_DIR=<duckdb-quack checkout>]
# `make test_host` at the repo root wraps this.
cmake_minimum_required(VERSION 3.21)
project(quack_oauth_test_host C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

get_filename_component(QUACK_OAUTH_ROOT ${CMAKE_CURRENT_SOURCE_DIR}/../.. ABSOLUTE)
set(DUCKDB_SOURCE_DIR ${QUACK_OAUTH_ROOT}/duckdb)

# The quack commit DuckDB v2.0.1 ships, and the one erpl-gateway pins.
set(QUACK_PINNED_COMMIT 3bc63c01f80a13d57ca02a721dd13908c1d934c1)
set(QUACK_SOURCE_DIR "" CACHE PATH "duckdb-quack checkout at ${QUACK_PINNED_COMMIT} (empty: fetch it)")
if(NOT QUACK_SOURCE_DIR)
  include(FetchContent)
  FetchContent_Declare(duckdb_quack
    GIT_REPOSITORY https://github.com/duckdb/duckdb-quack.git
    GIT_TAG ${QUACK_PINNED_COMMIT}
    GIT_SUBMODULES ""
    SOURCE_SUBDIR do-not-add)
  FetchContent_MakeAvailable(duckdb_quack)
  set(QUACK_SOURCE_DIR ${duckdb_quack_SOURCE_DIR} CACHE PATH "" FORCE)
endif()
execute_process(COMMAND git rev-parse HEAD WORKING_DIRECTORY ${QUACK_SOURCE_DIR}
                OUTPUT_VARIABLE QUACK_ACTUAL_COMMIT OUTPUT_STRIP_TRAILING_WHITESPACE)
if(NOT QUACK_ACTUAL_COMMIT STREQUAL QUACK_PINNED_COMMIT)
  message(FATAL_ERROR "quack at ${QUACK_ACTUAL_COMMIT}, expected ${QUACK_PINNED_COMMIT}: a quack bump must "
                      "re-review IDENTITY-CONTRACT I4/I6 first (see the bump checklist)")
endif()

set(QUACK_OAUTH_HOST_QUACK_DIR ${QUACK_SOURCE_DIR} CACHE PATH "" FORCE)

# The release file's SHA-256 per platform, compiled in: the test host refuses any other file.
set(QUACK_RELEASE_LOCK ${CMAKE_CURRENT_SOURCE_DIR}/quack_release.lock)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${QUACK_RELEASE_LOCK})
file(STRINGS ${QUACK_RELEASE_LOCK} quack_lock_lines REGEX "^[a-z]")
set(QUACK_PIN_ROWS "")
foreach(line IN LISTS quack_lock_lines)
  string(REGEX REPLACE "[ \t]+" ";" cols "${line}")
  list(GET cols 0 plat)
  list(GET cols 2 sha)
  string(APPEND QUACK_PIN_ROWS "    {\"${plat}\", \"${sha}\"},\n")
endforeach()
file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/generated/quack_release_pins.hpp
  "#pragma once\n// Generated from test/host/quack_release.lock. Do not edit.\n"
  "struct QuackReleasePin { const char *platform; const char *sha256; };\n"
  "static const QuackReleasePin QUACK_RELEASE_PINS[] = {\n${QUACK_PIN_ROWS}};\n")
set(DUCKDB_EXPLICIT_VERSION "v2.0.1" CACHE STRING "" FORCE)
set(DUCKDB_EXTENSION_CONFIGS ${CMAKE_CURRENT_SOURCE_DIR}/extension_config.cmake CACHE STRING "" FORCE)
set(BUILD_SHELL OFF CACHE BOOL "" FORCE)
set(BUILD_UNITTESTS OFF CACHE BOOL "" FORCE)
set(ENABLE_EXTENSION_AUTOLOADING OFF CACHE BOOL "" FORCE)
set(ENABLE_EXTENSION_AUTOINSTALL OFF CACHE BOOL "" FORCE)

add_subdirectory(${DUCKDB_SOURCE_DIR} duckdb EXCLUDE_FROM_ALL)

# datazoo-http reads the DuckDB line from the source tree. Here DuckDB is a subdirectory, and a library built for 1.5
# compiles against 2.0 as well, but does not see max_execution_time.
get_target_property(QUACK_OAUTH_HOST_HTTP_DEFS datazoo_http_duckdb COMPILE_DEFINITIONS)
if(NOT "DATAZOO_HTTP_DUCKDB_2=1" IN_LIST QUACK_OAUTH_HOST_HTTP_DEFS)
  message(FATAL_ERROR "datazoo_http_duckdb is built with ${QUACK_OAUTH_HOST_HTTP_DEFS}, expected DATAZOO_HTTP_DUCKDB_2=1")
endif()

# What a host needs to LOAD a file: DuckDB's loadable-extension capability (and its local repository).
set(TEST_HOST_CAPABILITIES httplib loadable_extensions local_extension_repository)

add_executable(quack_oauth_test_host main.cpp)
target_include_directories(quack_oauth_test_host PRIVATE
  ${CMAKE_CURRENT_BINARY_DIR}/generated
  ${DUCKDB_SOURCE_DIR}/src/include
  ${QUACK_OAUTH_ROOT}/src/include
  ${QUACK_SOURCE_DIR}/src/include
  ${DUCKDB_SOURCE_DIR}/third_party/httplib
  ${DUCKDB_SOURCE_DIR}/third_party/mbedtls/include)
target_compile_definitions(quack_oauth_test_host PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT QUACK_OAUTH_TEST_HOOKS)
target_link_libraries(quack_oauth_test_host PRIVATE duckdb_static)
get_directory_property(TEST_HOST_EXTENSIONS DIRECTORY ${DUCKDB_SOURCE_DIR} DEFINITION DUCKDB_STATICALLY_LINKED_EXTENSIONS)
get_directory_property(DUCKDB_MODULE_BASE_DIR DIRECTORY ${DUCKDB_SOURCE_DIR} DEFINITION DUCKDB_MODULE_BASE_DIR)
duckdb_link_extensions(quack_oauth_test_host PRIVATE ${TEST_HOST_EXTENSIONS} ${TEST_HOST_CAPABILITIES})
if(WIN32)
  # DuckDB's static libraries and its release extension DLLs use the static CRT (/MT).
  set_property(TARGET quack_oauth_test_host PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded")
endif()

# I4 parser-slot conformance (Catch2, DuckDB linked): both I4 layers, one statement per parser slot.
add_executable(quack_oauth_guard_conformance guard_conformance.cpp)
target_include_directories(quack_oauth_guard_conformance PRIVATE
  ${CMAKE_CURRENT_BINARY_DIR}/generated
  ${DUCKDB_SOURCE_DIR}/src/include
  ${DUCKDB_SOURCE_DIR}/third_party/catch
  ${DUCKDB_SOURCE_DIR}/third_party/mbedtls/include
  ${QUACK_OAUTH_ROOT}/src/include)
target_link_libraries(quack_oauth_guard_conformance PRIVATE duckdb_static)
duckdb_link_extensions(quack_oauth_guard_conformance PRIVATE ${TEST_HOST_EXTENSIONS} ${TEST_HOST_CAPABILITIES})

# The quack wire messages the host sends to its own server (I6 termination, the instance sentinel):
# byte-exact encodings at quack 3bc63c0, replacing the static_asserts on quack's internals.
add_executable(quack_oauth_wire_test quack_wire_test.cpp)
target_include_directories(quack_oauth_wire_test PRIVATE
  ${DUCKDB_SOURCE_DIR}/src/include
  ${DUCKDB_SOURCE_DIR}/third_party/catch
  ${QUACK_OAUTH_ROOT}/src/include)
target_link_libraries(quack_oauth_wire_test PRIVATE duckdb_static)
duckdb_link_extensions(quack_oauth_wire_test PRIVATE ${TEST_HOST_EXTENSIONS})

# Host lifecycle and concurrency (concurrency/API crew): real hosts on a LOADed quack, no identity
# provider needed.
find_package(OpenSSL REQUIRED)
find_package(jwt-cpp CONFIG REQUIRED)
add_executable(quack_oauth_host_test host_test.cpp host_api_test.cpp mesh_peer_test.cpp requests_test.cpp static_jwks_test.cpp)
target_include_directories(quack_oauth_host_test PRIVATE
  ${CMAKE_CURRENT_BINARY_DIR}/generated
  ${DUCKDB_SOURCE_DIR}/src/include
  ${DUCKDB_SOURCE_DIR}/third_party/catch
  ${DUCKDB_SOURCE_DIR}/third_party/httplib
  ${DUCKDB_SOURCE_DIR}/third_party/mbedtls/include
  ${QUACK_OAUTH_ROOT}/src/include)
target_compile_definitions(quack_oauth_host_test PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT QUACK_OAUTH_TEST_HOOKS)
target_link_libraries(quack_oauth_host_test PRIVATE duckdb_static OpenSSL::SSL OpenSSL::Crypto jwt-cpp::jwt-cpp)
duckdb_link_extensions(quack_oauth_host_test PRIVATE ${TEST_HOST_EXTENSIONS} ${TEST_HOST_CAPABILITIES})
# Where DefaultQuackPath looks when QUACK_OAUTH_QUACK_EXTENSION is not set.
foreach(t quack_oauth_test_host quack_oauth_guard_conformance quack_oauth_host_test)
  target_compile_definitions(${t} PRIVATE QUACK_OAUTH_SOURCE_ROOT="${QUACK_OAUTH_ROOT}")
endforeach()
if(WIN32)
  set_property(TARGET quack_oauth_guard_conformance quack_oauth_wire_test quack_oauth_host_test
               PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded")
endif()
