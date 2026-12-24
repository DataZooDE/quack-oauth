# quack-oauth — development guide

DuckDB extension that adds OAuth 2.1 / OIDC authentication and a
claims-driven authorization model to the `duckdb-quack` client/server
protocol. See `requirements.md` and `architecture.md` (arc42) for the
*what* and *why*. See `docs/IMPLEMENTATION.md` for the *how we build
and test it* (TDD discipline, test layering, real-world IdP plan,
static-linkage policy, slice-by-slice plan). This file is the local
dev / workflow guide — start here when you need to know *how* to
build, test, or extend.

Target name: **`quack_oauth`** (snake_case, used as `INSTALL quack_oauth`
/ `LOAD quack_oauth` and as `TARGET_NAME` in `CMakeLists.txt`).

## Knowledge updates

This file is a living document. When a session of work uncovers
something that future sessions would want to know — a persistent
error and its fix, a non-obvious DuckDB C++ API behavior, a vcpkg or
CMake quirk, a CI surprise, a working pattern for a tricky extension
feature — capture it here. A one-paragraph note under the relevant
section (`Common pitfalls` for gotchas, the appropriate topical
section for new patterns) is enough. The bar is *"would past-me have
saved an hour if this had been written down?"* If yes, write it.

## Repository layout

```
.
├── CMakeLists.txt              # explicit source list, find_package() per dep
├── Makefile                    # one-liner: include extension-ci-tools/.../duckdb_extension.Makefile
├── extension_config.cmake      # duckdb_extension_load(quack_oauth ...)
├── vcpkg.json                  # native deps (openssl today; more land per module)
├── src/
│   ├── quack_oauth_extension.cpp   # entry point: DUCKDB_CPP_EXTENSION_ENTRY → LoadInternal
│   └── include/
│       └── quack_oauth_extension.hpp
├── test/sql/                   # SQLLogicTest *.test files
├── duckdb/                     # submodule, pinned to v2.0.1
├── extension-ci-tools/         # submodule, v2.0-cyanoptera tooling
├── requirements.md             # functional spec
├── architecture.md             # arc42 design doc
└── docs/UPDATING.md            # how to bump the DuckDB target version
```

## Build

Always use ninja — every sibling extension does, and `make` without it
takes 2–3× longer:

```bash
export VCPKG_ROOT=/home/jr/.local/share/vcpkg          # or wherever your vcpkg lives
export VCPKG_TOOLCHAIN_PATH=$VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake
GEN=ninja make                # release build, usual dev loop
GEN=ninja make debug          # debug build (needed for ASAN, lldb, etc.)
```

Artifacts:

- `build/release/duckdb` — duckdb shell with the extension statically linked
- `build/release/test/unittest` — DuckDB unit test runner (also has the
  extension linked in; the way to run SQL tests)
- `build/release/extension/quack_oauth/quack_oauth.duckdb_extension` —
  the loadable binary that ships in distribution

First build is slow: DuckDB + the vcpkg openssl fetch. Incremental
builds are seconds with ninja. `make clean` is rarely needed — only
after editing `vcpkg.json` or pulling a new DuckDB submodule SHA.

## Tests

Two layers — see `docs/IMPLEMENTATION.md` section 2 for the policy.
**SQL tests are the source of truth**; Catch2 unit tests are
restricted to pure logic with no DuckDB linkage. Mocks are allowed
in Catch2 only, never in SQL tests.

```bash
make test                                                       # all SQL tests
./build/release/test/unittest test/sql/<feature>.test           # one SQL test
./build/release/test/unittest --test-dir . "[sql]"              # all sql group
make unit_test                                                  # Catch2 unit tests
./build/release/test/quack_oauth_unit_tests "[tracing][redact]" # one Catch2 tag
```

Static-linkage smoke (asserts only platform libs are dynamic deps):

```bash
make smoke_static
```

Test file header convention (copied from anofox-context):

```
# name: test/sql/<feature>.test
# description: <one line>
# group: [sql]

statement error
SELECT some_fn();
----
Catalog Error: Scalar Function with name some_fn does not exist!

require quack_oauth

query I
SELECT some_fn('x');
----
expected output
```

Always start the live-extension part of a test with `require quack_oauth`.
Use `statement error` *before* the require to assert the extension is
genuinely not loaded by default.

## vcpkg

We use vcpkg in manifest mode (`vcpkg.json`) with the overlay-ports
and overlay-triplets shipped inside `extension-ci-tools`. Today's only
declared dep is `openssl`.

To add a dependency (jwt-cpp, cpp-httplib, spdlog, … per
architecture.md §8):

1. Add the package name to `vcpkg.json` dependencies.
2. In `CMakeLists.txt`, add a `find_package(<name> CONFIG REQUIRED)`
   and link the import target in both `target_link_libraries()` calls
   (static **and** loadable).
3. `make clean && GEN=ninja make` — vcpkg will fetch and build the
   dep into `vcpkg_installed/`.

Header-only libs (jwt-cpp, spdlog when used as header-only) only need
an `include_directories(...)` or the corresponding interface target.

## datazoo-http

The submodule `datazoo-http` is pinned by commit and needs zlib (`vcpkg.json`). It is added for native builds only,
behind `if(NOT TARGET ...)` guards, after `duckdb-compat`. `test/host/CMakeLists.txt` fails the
configure if the library is built for another DuckDB line than the host: a 1.5 build of it compiles against 2.0, so
nothing else would notice.

## Source layout conventions

Follow the anofox-tabular / anofox-context pattern:

- One paired `.cpp` + `.hpp` per module. Header in `src/include/`,
  implementation in `src/`. No subdirectories under `src/` until a
  module grows past ~5 files.
- The entry point (`src/quack_oauth_extension.cpp`) only declares
  `LoadInternal(ExtensionLoader &loader)` and the C ABI hook
  (`DUCKDB_CPP_EXTENSION_ENTRY`). Per-module registration goes into
  module-scoped `Register<Foo>(loader)` functions called from
  `LoadInternal`.
- **Explicit source list** in `CMakeLists.txt`, never globs (sibling
  convention — globs invalidate ninja caching on file add/delete).

## C++ conventions

**Mimic upstream DuckDB style.** When in doubt about formatting,
naming, file structure, includes, or idiomatic use of DuckDB's C++
API, copy the style of one of these reference codebases — in order
of preference:

1. **DuckDB itself** — the `duckdb/` submodule. Its `src/`, `src/include/`,
   and especially `src/main/extension/` show what idiomatic
   extension-facing code looks like. The repo-root `.clang-format` and
   `.clang-tidy` are already symlinked from `duckdb/` (so the formatter
   already enforces this).
2. `https://github.com/duckdb/duckdb-quack` — small, focused
   protocol extension; pattern reference for callback-replacement
   APIs, scalar-function registration, and the SECRET type integration
   we plug into.
3. `https://github.com/duckdb/ducklake` — larger, modern extension
   with a richer surface (table functions, storage, transactions);
   pattern reference for module layout once `quack-oauth` grows past
   the single-file scaffold.

Don't invent local style. If something looks unfamiliar in a sibling
DataZoo extension (`../erpl`, `../erpl-web`, `../anofox-*`), check
DuckDB / duckdb-quack / ducklake before assuming it's the convention.

Explicit baselines (consistent with the references above):

- C++17. The flag is set in `CMakeLists.txt`; don't touch.
- File names: `snake_case.cpp` / `snake_case.hpp`.
- Types and functions: `CamelCase`.
- Prefer `duckdb::unique_ptr<T>` / `duckdb::make_uniq<T>(...)`. Avoid
  raw `new` / `delete`.
- Keep functions short (target ~30 lines; 80-line ceiling).
- Run `clang-format -i` before committing; the symlinked
  `.clang-format` is DuckDB's exact config, so output will match.
- **Linker gotcha** (from anofox-tabular): if you get a duplicate
  symbol on `duckdb::LogicalType::VARCHAR` or similar at link time,
  switch the offending call site to `LogicalTypeId::VARCHAR`. The
  `LogicalType::` constants are non-inline definitions; in the
  loadable + static dual-build they can multi-define.
- **C++ standard gotcha**: DuckDB's `build_static_extension` /
  `build_loadable_extension` macros force `-std=c++11` on extension
  targets, ignoring the project-level `CMAKE_CXX_STANDARD` setting
  (because DuckDB's parent CMake already cached the value).
  `std::string_view`, `std::optional`, and the rest of C++17 simply
  fail to compile until you add
  `target_compile_features(${EXTENSION_NAME} PRIVATE cxx_std_17)` and
  the same for `${LOADABLE_EXTENSION_NAME}`. This is also required
  on any naked `add_executable(...)` target (e.g. the Catch2 unit
  test binary), which otherwise inherits DuckDB's `-std=c++14`. See
  `../erpl-web/CMakeLists.txt:168-171` for the proven sibling
  pattern and our own `CMakeLists.txt` for the live wiring.
  **Same naked-target trap on MSVC for the C runtime:** the Catch2 unit
  test `add_executable` must also set
  `MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>"`. The vcpkg
  deps (Catch2/OpenSSL) come from a `*-static-*` triplet (`/MT`). DuckDB's
  stable build sets the runtime library globally and the naked target
  inherits it, but a build that does not (the former 1.4 LTS line) defaults
  the target to `/MD` and the link dies with `LNK2038: mismatch detected for
  'RuntimeLibrary': value 'MT_StaticRelease' doesn't match 'MD_DynamicRelease'`.
  Set the property explicitly (live in our `CMakeLists.txt`).
- **The cached `CMAKE_CXX_STANDARD=11` breaks the v1.5.3 build in two
  places; force C++17 for the WHOLE build in `extension_config.cmake`.**
  DuckDB's root CMake does `set(CMAKE_CXX_STANDARD "11" CACHE STRING ...)`,
  and a plain `set(... CACHE ...)` in our `CMakeLists.txt` is a no-op
  against an already-populated cache (see the gotcha above), so by default
  every DuckDB TU compiles below C++17. Symptoms:
    1. **Linux/GCC**: linking quack_oauth statically into DuckDB drags
       `posthog-telemetry`'s **PUBLIC** `cxx_std_17` into DuckDB's own
       `tools/plan_serializer`, so that one tool compiles as C++17 while
       `libduckdb_static` stays C++11. `BufferedFileWriter::DEFAULT_OPEN_FLAGS`
       (a `static constexpr` member *with* a deprecated out-of-line
       definition) is then COMDAT-weak on one side and a strong symbol on
       the other → `multiple definition` link error.
    2. **Windows/MSVC** (VS2026 runners): DuckDB's bundled `fmt` uses inline
       variables, rejected without `/std:c++17` (`error C7525`); at
       `CMAKE_CXX_STANDARD=11` CMake emits no `/std` flag on MSVC at all.
  **Fix:**
  `set(CMAKE_CXX_STANDARD 17 CACHE STRING "" FORCE)` at the top of
  `extension_config.cmake`. That file is `include()`d from
  extension-ci-tools' `extension_build_tools.cmake` (via
  `DUCKDB_EXTENSION_CONFIGS`) **before** DuckDB's `add_subdirectory(src/tools)`
  and `add_third_party(fmt)`, so the FORCE lands in time and the whole build
  agrees on C++17 (no weak/strong split; MSVC gets `/std:c++17`). Our
  `CMakeLists.txt:13` set is too late (it runs at the extension subdir, after
  src/tools are configured) — the FORCE must be in `extension_config.cmake`.
  The FORCE is **unconditional** — every line builds through an
  extension-ci-tools reusable workflow that pins the Windows compiler to
  MSVC `cl`. On MSVC, C++17 is exactly what we want.
- **The C++17 FORCE fixes the Windows *inline-variable* error (C7525) but
  uncovers a second MSVC failure on the newest runners.** `windows-latest`
  now ships MSVC 19.51 (VS18/"2026"), whose STL **removed**
  `stdext::checked_array_iterator`. DuckDB v1.5.x bundles fmt
  6.1.2, whose `#ifdef _SECURE_SCL` branch
  (`duckdb/third_party/fmt/include/fmt/format.h`) uses that symbol →
  `C2653: 'stdext' is not a class or namespace name`. `_SECURE_SCL` is
  *always* defined on MSVC, so the broken branch is always taken, and
  `_SILENCE_ALL_MS_EXT_DEPRECATION_WARNINGS` can't revive a *removed*
  symbol. The runner is hardcoded in the extension-ci-tools submodule
  (`config/distribution_matrix.json`) with no override input, so you can't
  pin an older image. **Fix:** `extension_config.cmake` `include()`s
  `scripts/patch_bundled_fmt.cmake`, which flips that guard to `#if 0` at
  configure time (before `add_third_party(fmt)`), forcing fmt's portable
  `#else` (plain-pointer) branch — what every non-MSVC build already uses.
  The patch is idempotent and runs on all platforms (no-op behavior change
  off MSVC). It edits a file inside the `duckdb/` submodule working tree, so
  expect `git status` to show the submodule dirty after a configure; that's
  cosmetic. Transform is covered by `make ci_config_test`
  (`scripts/test_fmt_patch.sh`); the real MSVC compile is CI-only.
- **Google's `tokeninfo` returns numeric claims as JSON strings**, not
  numbers: `"exp": "1735689600"` rather than `"exp": 1735689600`. Any
  parser that demands `picojson::value::is<std::int64_t>()` will see
  zeros for `exp` and `expires_in`. Pattern: a `AsIntFlexible` helper
  that tries int → double → string-with-stoll. Same quirk applies to
  `expires_in`. Service-account tokens also omit `sub` entirely
  (unlike user tokens). Also note: Google's tokeninfo is
  **unauthenticated** -- adding HTTP Basic auth causes 401, unlike
  RFC 7662 introspection. See `src/tokeninfo.cpp::QueryTokeninfo`.
- **Entra access tokens for Microsoft Graph carry a `nonce` in the
  JWT header and are NOT verifiable by third parties.** When you
  request `scope=https://graph.microsoft.com/.default`, the returned
  token has `header.nonce` set to a server-side random value, and the
  signature is computed over a transformed input (not plain
  `header.payload`). Even `openssl dgst -verify` with the correct
  JWKS key reports `bad signature`. This is by design — Microsoft
  protects against cross-app replay by making Graph tokens
  Graph-only. For third-party validation (i.e. our use case), the
  app MUST expose a custom API (App registration → Expose an API →
  Application ID URI) AND define an Application app role (App roles
  → Allowed member types = Applications). The token is then
  requested with `scope=api://<client_id>/.default` and signs as a
  standard JWS. The Azure permissions cache takes 1–5 min to sync
  after creating app roles -- `Grant admin consent` fails with
  `Claim is invalid: <role> does not exist in client application's
  RequiredResourceAccess` until propagation completes. Pattern
  documented in `scripts/capture_entra_transcript.sh` and the
  fixtures under `test/integration/transcripts/entra/`.
- **`SecretManager::GetSecretByName` returns a `unique_ptr`** that owns
  the `SecretEntry`. Helpers that extract the `KeyValueSecret*` MUST
  keep the unique_ptr alive in the same scope where the `*kv` is used,
  not return-by-raw-pointer from a helper that lets the owner drop.
  The wrong shape (returning a raw `KeyValueSecret*` from a helper)
  yields a dangling pointer that DuckDB's allocator surfaces as
  `Out of Memory Error: Allocation failure`, not a segfault -- the
  pointed-to memory is reused by the next allocation. Pattern in
  `src/login_function.cpp::DoLogin`.
- **`require <ext>` vs explicit `LOAD <ext>` in SQL tests**: the
  unittest binary sets `load_extensions=false` and uses its own local
  extension repo (`build/release/repository/<version>/<platform>/`),
  not `~/.duckdb/extensions/`. So `require quack` silently *skips*
  the test if quack isn't in the build repo, even when the operator
  has it installed via `INSTALL quack;` at the shell level. `LOAD <ext>`
  on the other hand honours `allow_unsigned_extensions` (which the
  runner enables) and finds the extension at the user's default
  install path -- so it works locally but *hard-fails* in CI because
  the CI runner has no `~/.duckdb/extensions/`. **The default choice
  for tests that need quack is `require quack` -- gracefully skipping
  in CI is much better than a red build.** The canonical end-to-end
  coverage of the quack swap is `make e2e` (Python+uv harness; boots
  a real quack server in-process), which already exercises the real
  wire. Pattern in `test/sql/oauth_quack_swap.test`.
- **DuckDB's core `HTTPUtil` is HTTP-only without `httpfs`.** The default
  `HTTPLibClient` (in `duckdb/src/main/http/http_util.cpp`) wraps
  `duckdb_httplib::Client` (not `SSLClient`) and throws
  `NotImplementedException` on POST/PUT/HEAD/DELETE. HTTPS + POST support
  is provided by `httpfs` registering its own `HTTPUtil` implementation.
  So sending with `HTTPUtil::Get(*context.db).Request(...)`
  would create a runtime dependency on `LOAD httpfs`. Since OAuth/OIDC
  endpoints are virtually always HTTPS + POST (token endpoint,
  introspection, tokeninfo), all requests go through `datazoo-http`
  (`src/http_send.cpp`; token requests: `src/oauth_tokens.cpp`) rather
  than introducing the httpfs precondition. Pattern reference for the
  HTTPUtil API (when we eventually do migrate, e.g. after R-N-X "make
  httpfs a hard dep") is `duckdb/src/main/extension/extension_install.cpp`
  lines 433-449.
- **A function that writes a secret after a request must read it again.** The transaction of the statement sees the
  secret as it was before; writing it back is a conflict or loses the change of somebody else, and DuckDB 2.0.1 writes the
  file of a persistent secret before it notices the conflict. Use `OpenTokenSecret` / `UpdateTokenSecret`.
- **Tests start every DuckDB with an empty `HOME`** (`Statements` does it): DuckDB loads the persistent secrets of whoever
  runs them from `~/.duckdb/stored_secrets`, and a persistent test secret would land there.
- **Pulling another DuckDB extension via `duckdb_extension_load(GIT_URL ...)`
  needs the target's submodules**: e.g. duckdb-quack's CMakeLists references
  `duckdb/third_party/httplib` as a relative path inside its own tree.
  When `register_external_extension` fetches via FetchContent it does
  NOT recurse into the target's submodules by default, so the include
  path is missing and compilation fails. `duckdb_extension_load` has a
  `SUBMODULES` option that *might* help, but the simpler path for
  development-only dependencies (test-only quack) is to leave it
  out-of-build and `LOAD` from the user's installed extension dir.
- **jwt-cpp's `base64url` alphabet is URL-percent-encoded**, not the
  unpadded form JWS/JWK use. `jwt::alphabet::base64url::fill()` returns
  `"%3d"` (the URL-encoded form of `=`), so jwt-cpp's encoder produces
  `...%3d` for padded base64url and its decoder *rejects* inputs that
  end with literal `=`. **For JWK n/e fields** (and any other JWS-format
  base64url) you must roll your own decoder/encoder or strip `%3d`
  before calling jwt-cpp's helpers. Live in `src/jwt_verify.cpp`'s
  `Base64UrlDecode` and `test/cpp/test_jwt_verify.cpp`'s
  `B64UrlNoPad`. Discovered when integrating with a real Keycloak.
- **Generated SQL test files must live under `test/`** to be discovered
  by DuckDB's unittest binary -- it recursively scans the `test/`
  directory at startup and registers each `.test` file as a Catch2
  test case. Passing a path outside `test/` makes the binary treat it
  as a filter pattern that matches nothing. But that means a stale
  generated `.test` file under `test/` will silently break `make test`
  on subsequent runs. Convention: integration runners delete their
  generated files in the cleanup trap; the path goes in `.gitignore`.
  See `scripts/run_integration_keycloak.sh`.
- **jwt-cpp time errors all map to `token_expired`** in 0.7.x:
  exp-in-past, nbf-in-future, and iat-in-future all surface as the
  same `token_verification_error::token_expired` code. To distinguish
  `Expired` from `NotYetValid` we re-examine the token's claims
  against the injected clock after the verifier returns. See
  `VerifyWithVerifier` in `src/jwt_verify.cpp`.
- **jwt-cpp uses two distinct `std::error_category` objects**:
  `signature_verification_error_category()` for raw RSA/ECDSA
  failures and `token_verification_error_category()` for claim
  checks. `ec.value()` is an `int` in both, and the numeric ranges
  overlap (e.g. `verifyfinal_failed` can numerically equal
  `token_expired`). **You MUST dispatch on `ec.category()` first.**
  Pattern in `src/jwt_verify.cpp`.
- **Flipping the last base64url char of an RSA signature doesn't
  invalidate it**: unpadded base64url's last char encodes only
  2 useful bits of the trailing signature byte plus 4 padding bits.
  For RSA-2048 (256-byte sig → 342-char base64url), changing the
  final character may modify only padding bits and leave the
  signature bytes unchanged. Tests that exercise "tampered
  signature" must mangle a *middle* character of the signature
  segment, not the last one.
- **jwt-cpp + picojson wiring**: vcpkg's `jwt-cpp` port sets
  `-DJWT_DISABLE_PICOJSON` in the public interface and does **not**
  ship `picojson.h`. Including `<jwt-cpp/jwt.h>` alone gives you a
  jwt-cpp without a JSON backend — the templates won't instantiate.
  Fix: add `picojson` as its own vcpkg dep (its port installs to
  `include/picojson/picojson.h`, which matches the path
  `jwt-cpp/traits/kazuho-picojson/traits.h` hard-codes) and
  `#include <jwt-cpp/traits/kazuho-picojson/defaults.h>` instead of
  the base `jwt.h`. The defaults header brings in picojson and
  defaults `jwt::decode<>` to the kazuho-picojson traits. See
  `src/jwt_parse.cpp` for the live wiring.
- **`DESCRIBE FROM <table_function()>` gotcha**: in DuckDB 1.5.x this
  returns a *single* `Describe` column with pre-formatted text
  ("`component varchar`"), not the separate `column_name` /
  `data_type` / `ordinal_position` columns that some clients expect.
  Don't write SQL tests that depend on the multi-column shape. To
  assert column types, query the function and wrap each column in
  `typeof(...)` instead — that's the pattern in
  `test/sql/oauth_diagnose.test`.
- **Running SQL from inside a scalar function callback**: construct
  `duckdb::Connection conn(*context.db);` then `conn.Query(sql)`. The
  call is fine to issue inside `BinaryExecutor::Execute<...>`'s outer
  scope (per chunk), but doing it per row would multiply the cost by
  the chunk size. Pattern in `src/policy_table.cpp` (load policy
  rules once per chunk) + the inspiration in
  `../erpl-web/src/delta_share_scan.cpp:232`. Identifiers MUST be
  quoted before substitution — see `QuoteQualifiedIdentifier` in
  `src/policy_table.cpp`; never concatenate user-influenced names
  (incl. SECRET fields) directly into SQL.
- **No new network I/O from atexit/static-teardown paths** (posthog-
  telemetry SIGSEGV, July 2026). `atexit` handlers and function-local
  static destructors share one LIFO registration list: any static
  initialized *after* your handler was registered is destroyed *before*
  the handler runs. posthog-telemetry's shutdown handler drained its
  event queue at exit, constructing new httplib `Client`s whose ctor
  uses a function-local static regex — first initialized by the
  worker's first POST, i.e. after the handler registration — so the
  drain hit a destroyed regex: deterministic SIGSEGV in
  `duckdb_re2::RE2::Match` after "All tests passed" on the v1.5.3
  linux_amd64 CI job (exit 139; v1.4.4 LTS unaffected). Ordering
  against OpenSSL cleanup alone is not enough. Rules: a shutdown
  handler may join/stop threads but must not start new work; if exit-
  time code must touch a lazily-initialized static, force-initialize
  it *before* registering the handler (the `OPENSSL_init_ssl`-then-
  `atexit` trick). Fixed in DataZooDE/posthog-telemetry#4. When a
  teardown crash strikes only after tests pass, run
  `./build/release/test/unittest "test/*"` under gdb — the suite
  passing means the repro is free.

## Submodules

The default local build targets stable DuckDB **v2.0.1**:

```
duckdb              → tag      v2.0.1
extension-ci-tools  → branch   v2.0-cyanoptera (pinned commit)
```

The gitlinks pin exact commits; `.gitmodules` names the matching upstream
maintenance branches. CI builds, smoke-tests and publishes v2.0.1 as the
stable line and retains v1.5.6 compatibility jobs. DuckDB 1.4.x is no longer
supported.

Bumping the DuckDB stable target is a coordinated change — both
submodules move together, plus the `duckdb_version` /
`ci_tools_version` inputs in
`.github/workflows/MainDistributionPipeline.yml`. The procedure is in `docs/UPDATING.md`.

When CI breaks after a bump, check DuckDB's release notes and the
[core extension patches](https://github.com/duckdb/duckdb/commits/main/.github/patches/extensions)
for C++ API changes.

## Commit & PR style

- Short, imperative commit subjects (≤72 chars). Optional body
  explains the *why*.
- Do **not** add "Generated with Claude" / `Co-Authored-By: Claude…`
  trailers — sibling extensions explicitly forbid them.
- One logical change per commit. Don't bundle a refactor with a
  feature.

## Common pitfalls

- **DuckDB 2.0 local release builds:** the release tag alone no longer sets
  the artifact version. Our Makefile passes the exact checked-out tag through
  `OVERRIDE_GIT_DESCRIBE`; otherwise even a v2.0.x release checkout produces a dev-stamped
  artifact. Native test hosts must explicitly call `LoadStaticExtension`, and
  query helpers must consume results via `Fetch` (2.0 removed
  `MaterializedQueryResult`). Official 2.0 CLI assets use
  `duckdb-cli-*.tar.gz`; the 1.5 compatibility line still uses ZIP assets.

- **DuckDB 2.0 header/vector compatibility:** include `client_context.hpp`
  and `database.hpp` explicitly when accessing their members; transitive
  includes from older releases are not reliable. The one-argument
  `Vector(Value)` constructor is also gone in 2.0. For a single-row input,
  construct a typed vector and populate row zero with `SetValue`, which
  works across the supported release lines.

- **Session security tests use the native host API.** Do not restore SQL-based
  principal seeding to make old integration tests pass. The three-argument SQL
  callback intentionally fails closed; `make security_test` authenticates through
  `AuthenticateQuackOauthSession` and keeps SQL mutation attempts separate. See
  `docs/SESSION_ISOLATION.md` for the host contract and legacy quack limitation.
  In native test queries, wrap string parameters in `Value(...)`: passing bare
  `std::string` through the templated `Connection::Query` binds BLOB parameters
  on the current DuckDB build and can cause misleading binder failures.

- **`make` without `GEN=ninja`** uses the default generator (Make on
  Linux/macOS, MSBuild on Windows) and is much slower. Always export
  `GEN=ninja` locally — **except for the wasm targets.**
- **`GEN=ninja` breaks `make wasm_mvp` / `wasm_eh` / `wasm_threads`.**
  `extension-ci-tools/makefiles/duckdb_extension.Makefile:225` configures
  with `emcmake cmake` but *builds* with `emmake make -C build/<arch>`, so a
  Ninja-generated tree dies with `make[1]: *** No targets specified and no
  makefile found.` right after a successful 60-second configure. Worse, it's
  sticky: the stale `CMAKE_GENERATOR:INTERNAL=Ninja` in
  `build/<arch>/CMakeCache.txt` survives a re-run, so dropping `GEN` alone
  doesn't fix it — you must `rm -rf build/<arch>` first. Preserve
  `build/<arch>/vcpkg_installed/` across that wipe or you'll rebuild wasm
  OpenSSL from source (~20 min). Invoke wasm builds with an explicit
  `VCPKG_TARGET_TRIPLET=wasm32-emscripten VCPKG_HOST_TRIPLET=x64-linux`
  and no `GEN`.
- **`vcpkg.json` points `overlay-triplets` at a directory that no longer
  exists.** `./extension-ci-tools/toolchains` was deleted upstream (commit
  `cd7a046`, "Link MSVC runtime library statically"); the pinned submodule
  tree has no `toolchains/`. vcpkg tolerates the missing overlay silently,
  so native builds are unaffected and `wasm32-emscripten` resolves to
  vcpkg's own community triplet. Harmless today, but it means the overlay is
  dead config — don't trust it to pin anything.
- **Editing `vcpkg.json` without `make clean`** can leave stale
  dependency state in `vcpkg_installed/`. Clean and rebuild.
- **`unittest` vs `duckdb` CLI**: the unittest runner is the reliable
  way to execute extension SQL tests (the CLI loads the extension
  but sqllogictest verbs aren't available there).
- **Wasm path**: wasm is currently **excluded from CI** (issue #3 —
  `wasm_mvp;wasm_eh;wasm_threads` in every `exclude_archs` of
  `MainDistributionPipeline.yml`). **The reason originally recorded here
  — unresolved jwt-cpp OpenSSL symbols in the `-sSIDE_MODULE=2` link —
  was measured and does NOT hold; see `docs/WASM_SPIKE.md` (2026-09-16).**
  All three targets build valid, correctly-stamped modules exporting
  `quack_oauth_duckdb_cpp_init`, with **zero** OpenSSL imports, with or
  without `LINKED_LIBS`: the linker drops the OpenSSL-dependent code as
  unreachable, because every registration that drives JWT verification is
  behind `#ifndef __EMSCRIPTEN__`. Don't spend time wiring `LINKED_LIBS`
  — it fixes nothing. What remains unproven is whether the module
  actually `LOAD`s (the node harnesses were inconclusive), and the real
  open question is semantic: a wasm build would expose the authorization
  surface but **cannot verify a JWT**, so it would authorize without
  authenticating. OAuth's interactive/redirect flows aren't viable in
  wasm anyway. The source-side split below is **kept**, but no wasm
  artifact ships today.
  The `CMakeLists.txt` source list is split into `DUCKDB_WASM_SAFE_SOURCES`
  and `DUCKDB_NATIVE_ONLY_SOURCES`; the native-only set is conditionally
  excluded under `if(EMSCRIPTEN)`, and the matching `Register*` calls in
  `quack_oauth_extension.cpp` are wrapped in `#ifndef __EMSCRIPTEN__`. **When
  adding a new network-touching scalar / table function: put its `.cpp` in
  `DUCKDB_NATIVE_ONLY_SOURCES`, and wrap both its `#include` and its
  `Register*(loader)` call in the entry point's `#ifndef __EMSCRIPTEN__`
  block.** Don't add `#include <openssl/…>` in any of the
  `DUCKDB_WASM_SAFE_SOURCES` files. PURE_SOURCES are always
  wasm-safe (they're already free of DuckDB / httplib deps). **To
  re-enable wasm:** first prove a real browser `LOAD` against duckdb-wasm
  v1.5.5 (`@duckdb/duckdb-wasm@1.33.1-dev64.0`; older tags ship v1.5.4
  and mismatch), then settle the authorize-without-authenticate question
  in ADR-5, then drop the wasm archs from `exclude_archs` and invert
  `scripts/test_ci_wasm_excluded.sh`, which today asserts the opposite.
  CI's build-green is not proof — that is the whole trap.

### Server-callback mode (erpl-gateway host, `test/host`, `test/server_callback`)

- **Test binaries find quack by platform.** `quack_oauth_guard_conformance`,
  `quack_oauth_host_test` and the test host LOAD the pinned release file from
  `$QUACK_OAUTH_QUACK_EXTENSION`, else `build/quack_release/<platform>/`
  (`make quack_release`). CI once ran the conformance step without either and
  failed with "cannot read the quack release file".
- **A failed `QuackOauthHost::Start` leaves `lock_configuration` set.** A new
  attempt needs a new `DatabaseInstance`.
- **Restart window.** Tokens issued before `Start + clock_skew_s` are refused
  (revocations live in memory). Inside the window the client gets GW-A016
  "try again in N seconds"; afterwards an old token gets GW-A003. The E2E
  conftest passes `--clock-skew-s 0` unless a test asks otherwise
  (`--clock-skew-s -1` = the library default, 5 s).
- **Undeliverable termination is alerted, not escalated.** When quack's worker
  pool is saturated the host cannot send CANCEL/DISCONNECT. By owner decision
  (2026-12-11) it keeps serving: the session stays TERMINATING (authz and the
  bound-plan guard refuse it), every tick retries, and each failure is audited
  as `termination_undelivered` (warning, then critical after
  `termination_alert_after` attempts; counters in `QuackOauthHost::Metrics`).
  **Residual risk:** quack 3bc63c0 authorizes PREPARE only, not FETCH, so a
  client that already holds a result can keep fetching it until the CANCEL
  gets through (bounded by `quack_result_ttl`). Closing this needs a FETCH
  authorization hook upstream in quack.
- **quack's listener sets SO_REUSEPORT.** A second quack server (same user) can
  bind the port of a running one; "port in use" only shows against a listener
  without SO_REUSEPORT.

## Pointers

### DuckDB upstream canonical extensions

Read these when you need an authoritative example of *how* to build an
extension feature — they're maintained by the DuckDB core team and
track current best practices.

- `https://github.com/duckdb/duckdb-quack` — the protocol extension
  this one plugs into; the closest API-surface reference, and the
  source of the callbacks (`quack_check_token`,
  `quack_nop_authorization`) we replace.
- `https://github.com/duckdb/ducklake` — modern out-of-tree extension
  with rich storage/transaction surface area; good for table-function
  patterns, custom storage, and DuckDB v1.5 idioms.
- `https://github.com/duckdb/duckdb-postgres` — the postgres scanner.
  Best reference for: external HTTP/network resources, SECRET-typed
  authentication, replacement scans, ATTACH-style integration.

### DataZoo build & deployment standards

Read these for *how we do it here* — Makefile structure, vcpkg
manifest patterns, GitHub Actions distribution pipeline, custom
extension repository deployment, telemetry, internal CI conventions.

- `../erpl` — flagship SAP/enterprise data-source extension. Mature
  build + custom-repo deployment (`get.erpl.io`), multi-module
  layout, custom CI.
- `../erpl-web` — HTTP/OData/secrets stack; closest analogue to
  `quack-oauth` in surface area. Reference for OpenSSL + SECRET
  registration + cpp-httplib usage and the `make dev` fast-path.
- `../anofox-tabular` — explicit-source CMake, multi-DuckDB-version
  CI matrix, `LogicalTypeId::VARCHAR` linker-gotcha workaround,
  header-only spdlog usage.
- `../anofox-context` — minimal Makefile, paired
  `src/*.cpp` ⇄ `src/include/*.hpp` module layout, bundled httplib.

### Other

- DuckDB SQLLogicTest docs: in-tree at
  `duckdb/test/sqllogictest/README.md`.
- DuckDB extension template upstream:
  `https://github.com/duckdb/extension-template` (we bootstrapped from
  this; `docs/UPDATING.md` is its retained guidance).
- DuckDB C++ API change tracking:
  `https://github.com/duckdb/duckdb/commits/main/.github/patches/extensions`.
