# Extensions statically linked into quack_oauth_test_host. quack is not among them: the host LOADs
# DuckDB's signed release file at run time, as erpl-gateway does (P27).
set(CMAKE_CXX_STANDARD 17 CACHE STRING "" FORCE)
set(CMAKE_CXX_STANDARD_REQUIRED ON CACHE BOOL "" FORCE)
get_filename_component(_qo_root ${CMAKE_CURRENT_LIST_DIR}/../.. ABSOLUTE)
include(${_qo_root}/scripts/patch_bundled_fmt.cmake)

# Pause points for the deterministic race tests; only this build defines them.
add_compile_definitions(QUACK_OAUTH_TEST_HOOKS)

duckdb_extension_load(quack_oauth SOURCE_DIR ${_qo_root})
duckdb_extension_load(core_functions)
duckdb_extension_statically_link(quack_oauth core_functions)
