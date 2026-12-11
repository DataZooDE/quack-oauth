# Extensions statically linked into quack_oauth_test_host: the same pair erpl-gateway links.
set(CMAKE_CXX_STANDARD 17 CACHE STRING "" FORCE)
set(CMAKE_CXX_STANDARD_REQUIRED ON CACHE BOOL "" FORCE)
get_filename_component(_qo_root ${CMAKE_CURRENT_LIST_DIR}/../.. ABSOLUTE)
include(${_qo_root}/scripts/patch_bundled_fmt.cmake)

# Pause points for the deterministic race tests; only this build defines them.
add_compile_definitions(QUACK_OAUTH_TEST_HOOKS)

# quack's CMakeLists includes httplib/mbedtls from its own duckdb submodule; use this DuckDB's.
include_directories(${CMAKE_SOURCE_DIR}/third_party/httplib ${CMAKE_SOURCE_DIR}/third_party/mbedtls/include
                    ${CMAKE_SOURCE_DIR}/extension/autocomplete/include)
duckdb_extension_load(quack SOURCE_DIR ${QUACK_SOURCE_DIR})
duckdb_extension_load(quack_oauth SOURCE_DIR ${_qo_root})
duckdb_extension_load(core_functions)
duckdb_extension_statically_link(quack quack_oauth core_functions)
