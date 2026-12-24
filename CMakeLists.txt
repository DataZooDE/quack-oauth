cmake_minimum_required(VERSION 3.5)

set(TARGET_NAME quack_oauth)

find_package(OpenSSL REQUIRED)
find_package(jwt-cpp CONFIG REQUIRED)

set(EXTENSION_NAME ${TARGET_NAME}_extension)
set(LOADABLE_EXTENSION_NAME ${TARGET_NAME}_loadable_extension)

project(${TARGET_NAME})

set(CMAKE_CXX_STANDARD "17" CACHE STRING "C++ standard to enforce")
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# This list file belongs to the extension; CMAKE_SOURCE_DIR belongs to DuckDB
# in extension-ci-tools builds. BEFORE keeps our public headers ahead of any
# same-named system extension headers while DuckDB's pinned headers are added
# by the parent build.
include_directories(BEFORE "${CMAKE_CURRENT_LIST_DIR}/src/include")
include_directories("${CMAKE_CURRENT_LIST_DIR}/duckdb-compat/include")
# DuckDB's source dir: CMAKE_SOURCE_DIR in extension-ci-tools builds, DuckDB_SOURCE_DIR when a host
# project (test/host, erpl-gateway) adds DuckDB as a subdirectory.
if(DuckDB_SOURCE_DIR)
  set(QUACK_OAUTH_DUCKDB_DIR "${DuckDB_SOURCE_DIR}")
else()
  set(QUACK_OAUTH_DUCKDB_DIR "${CMAKE_SOURCE_DIR}")
endif()
if(EXISTS "${QUACK_OAUTH_DUCKDB_DIR}/src/include/duckdb/parser/query_node/update_query_node.hpp")
    add_definitions(-DDUCKDB_COMPAT_DML_QUERY_NODES=1)
endif()

# Native host integration regressions. No SQL seeding backdoor is shipped in
# either extension artifact. The Python harness supplies a loopback IdP.
if(BUILD_UNITTESTS AND NOT EMSCRIPTEN)
  add_executable(quack_oauth_security_tests EXCLUDE_FROM_ALL test/security/session_isolation.cpp)
  target_include_directories(quack_oauth_security_tests PRIVATE src/include)
  target_compile_features(quack_oauth_security_tests PRIVATE cxx_std_17)
  target_link_libraries(quack_oauth_security_tests PRIVATE quack_oauth_extension duckdb)
  set_target_properties(quack_oauth_security_tests PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/test")
  if(MSVC)
    set_target_properties(quack_oauth_security_tests PROPERTIES
      MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
  endif()
endif()

# DuckDB ships cpp-httplib (namespace `duckdb_httplib_openssl`) under its
# third_party tree. Use it directly rather than adding a separate vcpkg dep,
# matching `../erpl-web/CMakeLists.txt` precedent. Pure-logic targets
# (Catch2 unit tests) intentionally do NOT get this include path -- only
# the DUCKDB_SOURCES module `http_client_duckdb.cpp` uses it.
# This dependency is in the pinned DuckDB source tree, not the extension.
include_directories("${CMAKE_SOURCE_DIR}/third_party/httplib")

# Anonymous usage telemetry (shared library with ../erpl and ../erpl-web).
# Native only -- the lib uses `duckdb_httplib_openssl::SSLClient` which is
# not portable to wasm. The matching `PostHogTelemetry::Instance().*` calls
# in src/ are guarded with `#ifndef __EMSCRIPTEN__`. Opt-out is documented in
# README.md ("Telemetry") and exposed as the `quack_oauth_telemetry_enabled`
# setting + the `DATAZOO_DISABLE_TELEMETRY` env var.
# The submodule's own CMakeLists.txt finds + links OpenSSL itself.
if(NOT EMSCRIPTEN)
    include_directories(posthog-telemetry/include)
    # Guarded: when several extensions are linked into one binary (erpl-gateway), the first
    # one to add this shared subproject wins; adding it twice would be a CMake error.
    if(NOT TARGET posthog_telemetry)
        add_subdirectory(posthog-telemetry)
    endif()
    # Count a printed banner as a banner_shown event. Only where telemetry is
    # actually linked -- on wasm the banner still compiles and is simply inert,
    # since a browser has no terminal to print to.
    set(DATAZOO_BANNER_TELEMETRY ON CACHE BOOL "" FORCE)
endif()

# Feedback banner (header-only, no dependencies, builds everywhere).
# Guarded: when several extensions are linked into one binary (erpl-gateway), the first
# one to add this shared subproject wins; adding it twice would be a CMake error.
if(NOT TARGET datazoo_banner)
    add_subdirectory(datazoo-banner)
endif()

# datazoo-http: the HTTP client and the OAuth2 grants our extensions share (docs/design/datazoo-http-move.md),
# pinned by commit. Linked, not used by request code yet. Native only, like the sources that send requests.
# Guards: a host that links several of our extensions has each extension's own copy; the first one defines the
# target. duckdb-compat goes first, the library takes its include path (never a link: DuckDB exports our targets).
if(NOT EMSCRIPTEN)
  if(NOT TARGET duckdb_compat)
    add_subdirectory(duckdb-compat)
  endif()
  set(DATAZOO_HTTP_TRANSPORT ON CACHE BOOL "" FORCE)
  # The client of before datazoo::http: nothing here uses it.
  set(DATAZOO_OAUTH2_OLD_CLIENT OFF CACHE BOOL "" FORCE)
  if(NOT TARGET datazoo_oauth2)
    add_subdirectory(datazoo-http)
  endif()
  # The library looks for DuckDB at CMAKE_SOURCE_DIR only. A host that adds DuckDB as a subdirectory (test/host,
  # erpl-gateway) has another top directory, and the library would be built for 1.5 against 2.0.
  if(EXISTS "${QUACK_OAUTH_DUCKDB_DIR}/src/include/duckdb/common/serializer/async_task_queue.hpp")
    get_target_property(QUACK_OAUTH_HTTP_DEFS datazoo_http_duckdb COMPILE_DEFINITIONS)
    list(TRANSFORM QUACK_OAUTH_HTTP_DEFS REPLACE "^DATAZOO_HTTP_DUCKDB_2=0$" "DATAZOO_HTTP_DUCKDB_2=1")
    set_property(TARGET datazoo_http_duckdb PROPERTY COMPILE_DEFINITIONS ${QUACK_OAUTH_HTTP_DEFS})
  endif()
endif()

# Pure-logic sources (no DuckDB includes) -- compiled into BOTH the extension
# and the Catch2 unit-test binary. See docs/IMPLEMENTATION.md section 2.3.
set(PURE_SOURCES
    src/acquire_flow.cpp
    src/audit.cpp
    src/gw_errors.cpp
    src/session_registry.cpp
    src/test_hooks.cpp
    src/authz.cpp
    src/decision_cache.cpp
    src/device_code.cpp
    src/env_overrides.cpp
    src/github_check.cpp
    src/idp_probe.cpp
    src/introspect.cpp
    src/jwks_cache.cpp
    src/jwks_parse.cpp
    src/jwt_parse.cpp
    src/jwt_verify.cpp
    src/picojson_helpers.cpp
    src/plaintext_guard.cpp
    src/platform_time.cpp
    src/policy.cpp
    src/principal_expiry.cpp
    src/providers.cpp
    src/retry_http_client.cpp
    src/secure_scrub.cpp
    src/token_endpoint.cpp
    src/tokeninfo.cpp
    src/tracing_redact.cpp
    src/validator.cpp
)

# DuckDB-coupled sources that DO NOT touch the network -- safe on every
# target including wasm32. See architecture.md R-Q-3: wasm builds must
# still register settings, SECRET types, diagnose(), and the authz scalar.
set(DUCKDB_WASM_SAFE_SOURCES
    src/audit_sink.cpp
    src/check_authorization_function.cpp
    src/diagnose.cpp
    src/inspect_sql_function.cpp
    src/policy_table.cpp
    src/quack_oauth_extension.cpp
    src/quack_oauth_state.cpp
    src/secret_accessor.cpp
    src/secrets.cpp
    src/settings.cpp
    src/sql_inspect.cpp
    src/tracing_log.cpp
)

# DuckDB-coupled sources that DO touch the network (duckdb_httplib_openssl
# or rely on it via the validator). Compiled into native builds only; the
# matching Register* calls in quack_oauth_extension.cpp are guarded with
# `#ifndef __EMSCRIPTEN__` so the wasm build links cleanly without them.
set(DUCKDB_NATIVE_ONLY_SOURCES
    src/acquire_function.cpp
    src/authorize_sql_function.cpp
    src/check_token_function.cpp
    src/device_login_function.cpp
    src/http_client_duckdb.cpp
    src/login_function.cpp
    src/logout_function.cpp
    src/refresh_function.cpp
)

# Server-callback mode (erpl-gateway IDENTITY-CONTRACT v3) targets quack 3bc63c0, which ships with
# DuckDB 2.0.x. It is built on the 2.x line only (the 1.5 line keeps the legacy surface); the
# update_query_node.hpp probe is the same 2.0 marker DUCKDB_COMPAT_DML_QUERY_NODES uses above.
set(QUACK_OAUTH_SERVER_CALLBACK OFF)
if(NOT EMSCRIPTEN AND EXISTS "${QUACK_OAUTH_DUCKDB_DIR}/src/include/duckdb/parser/query_node/update_query_node.hpp")
  set(QUACK_OAUTH_SERVER_CALLBACK ON)
  list(APPEND DUCKDB_NATIVE_ONLY_SOURCES src/server_callback.cpp src/server_sql_guard.cpp)
  add_definitions(-DQUACK_OAUTH_SERVER_CALLBACK=1)
endif()

if(EMSCRIPTEN)
  set(DUCKDB_SOURCES ${DUCKDB_WASM_SAFE_SOURCES})
else()
  set(DUCKDB_SOURCES ${DUCKDB_WASM_SAFE_SOURCES} ${DUCKDB_NATIVE_ONLY_SOURCES})
endif()

set(EXTENSION_SOURCES ${PURE_SOURCES} ${DUCKDB_SOURCES})

build_static_extension(${TARGET_NAME} ${EXTENSION_SOURCES})
build_loadable_extension(${TARGET_NAME} " " ${EXTENSION_SOURCES})

# DuckDB's extension build macros default to C++11 on extension targets;
# bump to C++17 to match the project standard. Sibling-extension pattern
# (see ../erpl-web/CMakeLists.txt:168-171).
target_compile_features(${EXTENSION_NAME} PRIVATE cxx_std_17)
target_compile_features(${LOADABLE_EXTENSION_NAME} PRIVATE cxx_std_17)

# The C++ host side of server-callback mode (src/host/): start quack (quack_serve on the host's own
# connection), the sweeper, the termination messages to quack's own /quack and the execution-time
# guard. quack is a LOADed extension (P27, IDENTITY-CONTRACT §8): the host uses quack's headers for
# QuackSessionState only and links no quack symbol. Compiled only into hosts that say where quack's
# source is: the gateway and test/host. Never into the loadable extension.
set(QUACK_OAUTH_HOST_QUACK_DIR "" CACHE PATH "duckdb-quack source dir (headers); enables the C++ host library")
if(QUACK_OAUTH_HOST_QUACK_DIR AND QUACK_OAUTH_SERVER_CALLBACK)
  execute_process(COMMAND git rev-parse --short=7 HEAD WORKING_DIRECTORY ${QUACK_OAUTH_HOST_QUACK_DIR}
                  OUTPUT_VARIABLE QUACK_OAUTH_HOST_QUACK_COMMIT OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
  target_sources(${EXTENSION_NAME} PRIVATE src/host/quack_oauth_host.cpp src/host/quack_oauth_wire.cpp)
  target_include_directories(${EXTENSION_NAME} PRIVATE
    ${QUACK_OAUTH_HOST_QUACK_DIR}/src/include
    ${QUACK_OAUTH_DUCKDB_DIR}/third_party/httplib
    ${QUACK_OAUTH_DUCKDB_DIR}/third_party/mbedtls/include)
  target_compile_definitions(${EXTENSION_NAME} PRIVATE
    CPPHTTPLIB_OPENSSL_SUPPORT QUACK_OAUTH_HOST_QUACK_COMMIT="${QUACK_OAUTH_HOST_QUACK_COMMIT}")
endif()

if(APPLE)
  foreach(t ${EXTENSION_NAME} ${LOADABLE_EXTENSION_NAME})
    target_link_libraries(${t} "-framework CoreFoundation" "-framework Security")
  endforeach()
endif()

if(NOT EMSCRIPTEN)
  target_link_libraries(${EXTENSION_NAME} OpenSSL::SSL OpenSSL::Crypto jwt-cpp::jwt-cpp posthog_telemetry datazoo_banner datazoo_http_duckdb datazoo_http_transport datazoo_oauth2)
  target_link_libraries(${LOADABLE_EXTENSION_NAME} OpenSSL::SSL OpenSSL::Crypto jwt-cpp::jwt-cpp posthog_telemetry datazoo_banner datazoo_http_duckdb datazoo_http_transport datazoo_oauth2)
else()
  target_link_libraries(${EXTENSION_NAME} OpenSSL::SSL OpenSSL::Crypto jwt-cpp::jwt-cpp datazoo_banner)
  target_link_libraries(${LOADABLE_EXTENSION_NAME} OpenSSL::SSL OpenSSL::Crypto jwt-cpp::jwt-cpp datazoo_banner)
endif()

install(
  TARGETS ${EXTENSION_NAME}
  EXPORT "${DUCKDB_EXPORT_SET}"
  LIBRARY DESTINATION "${INSTALL_LIB_DIR}"
  ARCHIVE DESTINATION "${INSTALL_LIB_DIR}")

# ---------------------------------------------------------------------------
# Catch2 unit-test binary -- pure-logic tests, no DuckDB linkage.
# Built only when Catch2 is available (i.e. when vcpkg provided it).
#
# Skipped entirely under EMSCRIPTEN: the test binary isn't runnable in
# wasm anyway, and on the wasm_threads variant linking the test binary
# fails because the vcpkg OpenSSL port wasn't compiled with the atomics
# / bulk-memory features that --shared-memory requires. The extension
# itself links fine because it's a shared library not an executable.
# ---------------------------------------------------------------------------
find_package(Catch2 3 CONFIG QUIET)
if(Catch2_FOUND AND NOT EMSCRIPTEN)
  file(GLOB QUACK_OAUTH_UNIT_TEST_SOURCES CONFIGURE_DEPENDS test/cpp/test_*.cpp)
  if(QUACK_OAUTH_UNIT_TEST_SOURCES)
    add_executable(quack_oauth_unit_tests
      ${PURE_SOURCES}
      ${QUACK_OAUTH_UNIT_TEST_SOURCES}
    )
    target_include_directories(quack_oauth_unit_tests PRIVATE src/include)
    target_compile_features(quack_oauth_unit_tests PRIVATE cxx_std_17)
    target_link_libraries(quack_oauth_unit_tests PRIVATE
      Catch2::Catch2WithMain
      OpenSSL::SSL
      OpenSSL::Crypto
      jwt-cpp::jwt-cpp
      datazoo_http_transport
      datazoo_oauth2
    )
    set_target_properties(quack_oauth_unit_tests PROPERTIES
      RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/test"
    )
    # Match the static CRT (/MT) of the vcpkg deps (Catch2/OpenSSL ship from a
    # *-static-* triplet). DuckDB's stable build sets the MSVC runtime library
    # globally and this naked add_executable inherits it, but a build that
    # does not would default the target to /MD and fail to link Catch2 with
    # `LNK2038: RuntimeLibrary mismatch (MT_StaticRelease vs
    # MD_DynamicRelease)` (seen on the former 1.4 line). Set it explicitly
    # (MSVC-only; ignored elsewhere) so it never depends on DuckDB's global --
    # same naked-target gotcha as the cxx_std_17 feature above.
    if(MSVC)
      set_target_properties(quack_oauth_unit_tests PROPERTIES
        MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>"
      )
    endif()
  endif()
endif()
