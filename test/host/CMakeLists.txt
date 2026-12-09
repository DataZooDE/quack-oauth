# quack_oauth_test_host: the server-callback mode test host (test-only, never shipped).
#
# Builds DuckDB v2.0.1 (the repo's duckdb submodule) with quack 3bc63c0 and quack_oauth statically
# linked, exactly as erpl-gateway does, plus the test pause points (QUACK_OAUTH_TEST_HOOKS).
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
set(DUCKDB_EXPLICIT_VERSION "v2.0.1" CACHE STRING "" FORCE)
set(DUCKDB_EXTENSION_CONFIGS ${CMAKE_CURRENT_SOURCE_DIR}/extension_config.cmake CACHE STRING "" FORCE)
set(BUILD_SHELL OFF CACHE BOOL "" FORCE)
set(BUILD_UNITTESTS OFF CACHE BOOL "" FORCE)
set(ENABLE_EXTENSION_AUTOLOADING OFF CACHE BOOL "" FORCE)
set(ENABLE_EXTENSION_AUTOINSTALL OFF CACHE BOOL "" FORCE)

add_subdirectory(${DUCKDB_SOURCE_DIR} duckdb EXCLUDE_FROM_ALL)

add_executable(quack_oauth_test_host main.cpp)
target_include_directories(quack_oauth_test_host PRIVATE
  ${DUCKDB_SOURCE_DIR}/src/include
  ${QUACK_OAUTH_ROOT}/src/include
  ${QUACK_SOURCE_DIR}/src/include
  ${DUCKDB_SOURCE_DIR}/third_party/httplib
  ${DUCKDB_SOURCE_DIR}/third_party/mbedtls/include)
target_compile_definitions(quack_oauth_test_host PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT QUACK_OAUTH_TEST_HOOKS)
target_link_libraries(quack_oauth_test_host PRIVATE duckdb_static)
get_directory_property(TEST_HOST_EXTENSIONS DIRECTORY ${DUCKDB_SOURCE_DIR} DEFINITION DUCKDB_STATICALLY_LINKED_EXTENSIONS)
get_directory_property(DUCKDB_MODULE_BASE_DIR DIRECTORY ${DUCKDB_SOURCE_DIR} DEFINITION DUCKDB_MODULE_BASE_DIR)
duckdb_link_extensions(quack_oauth_test_host PRIVATE ${TEST_HOST_EXTENSIONS})

# I4 parser-slot conformance (Catch2, DuckDB linked): both I4 layers, one statement per parser slot.
add_executable(quack_oauth_guard_conformance guard_conformance.cpp)
target_include_directories(quack_oauth_guard_conformance PRIVATE
  ${DUCKDB_SOURCE_DIR}/src/include
  ${DUCKDB_SOURCE_DIR}/third_party/catch
  ${QUACK_OAUTH_ROOT}/src/include)
target_link_libraries(quack_oauth_guard_conformance PRIVATE duckdb_static)
duckdb_link_extensions(quack_oauth_guard_conformance PRIVATE ${TEST_HOST_EXTENSIONS})
