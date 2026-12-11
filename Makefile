PROJ_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))

# Configuration of extension
EXT_NAME=quack_oauth
EXT_CONFIG=${PROJ_DIR}extension_config.cmake

# DuckDB 2.0 requires an explicit version for release-stamped local artifacts.
# Use the checked-out release tag; CI can still override this value.
OVERRIDE_GIT_DESCRIBE ?= $(shell git -C $(PROJ_DIR)duckdb describe --tags --exact-match 2>/dev/null)

# Include the Makefile from extension-ci-tools
include extension-ci-tools/makefiles/duckdb_extension.Makefile

# ---------------------------------------------------------------------------
# Catch2 unit tests (pure-logic, no DuckDB linkage). The binary is built as
# part of the main release build; this target just runs it.
# ---------------------------------------------------------------------------
.PHONY: unit_test
unit_test: release
	@if [ ! -x build/release/test/quack_oauth_unit_tests ]; then \
		echo "build/release/test/quack_oauth_unit_tests not found -- check Catch2 in vcpkg.json"; \
		exit 1; \
	fi
	./build/release/test/quack_oauth_unit_tests --reporter console::out=-

# Native session-isolation regressions (stdlib Python loopback IdP).
.PHONY: security_test
security_test: release
	cmake --build build/release --target quack_oauth_security_tests -j 4
	python3 -m unittest discover -s test/security -v

# ---------------------------------------------------------------------------
# Static-linkage smoke test. Assert the loadable extension only links against
# the platform's standard libraries. See docs/IMPLEMENTATION.md section 6.
# ---------------------------------------------------------------------------
.PHONY: smoke_static
smoke_static: release
	@./scripts/check_static_linkage.sh \
		build/release/extension/quack_oauth/quack_oauth.duckdb_extension

# ---------------------------------------------------------------------------
# README verifier: extract every ```sql block from README.md, run each
# through DuckDB with quack_oauth loaded, fail on parse errors or
# unknown functions / settings / SECRET fields. Catches "the docs got
# out of sync with the code" before it ships.
# ---------------------------------------------------------------------------
.PHONY: verify_readme
verify_readme: release
	@python3 scripts/verify_readme.py

# ---------------------------------------------------------------------------
# Keycloak integration test (S-7b.3). Brings up a docker-compose Keycloak,
# acquires a real ROPC token, materialises a SQL test from a template, runs
# it through the DuckDB unittest binary, and tears the container down.
# Requires `docker compose` and port 8080 on localhost.
# ---------------------------------------------------------------------------
.PHONY: integration_keycloak
integration_keycloak: release
	@./scripts/run_integration_keycloak.sh

# ---------------------------------------------------------------------------
# Google tokeninfo integration test (S-11b/Google + tokeninfo dispatch).
# Mints a fresh service-account access token from .env.google and validates
# it via Google's tokeninfo endpoint. Requires network access; no container.
# ---------------------------------------------------------------------------
.PHONY: integration_google
integration_google: release
	@./scripts/run_integration_google.sh

# ---------------------------------------------------------------------------
# Quickstart demo. Brings up the same Keycloak compose used by the
# integration tests, configures a server SECRET + a SQL policy table,
# walks through token validation + an allowed query + a denied query
# + the audit log + diagnose(), then tears the container down.
# Intended for human readers: prints commentary as it goes.
# ---------------------------------------------------------------------------
.PHONY: demo
demo: release
	@./scripts/demo.sh

# ---------------------------------------------------------------------------
# End-to-end harness: a real `quack` server with our extension's callbacks
# swapped in, driven by a Python DuckDB client via the quack wire protocol.
# Requires `uv` (https://github.com/astral-sh/uv) + `INSTALL quack` having
# been run once via the duckdb CLI. The harness lives at e2e/ so DuckDB's
# unittest scanner (which globs `test/`) does not stumble over the venv.
# ---------------------------------------------------------------------------
.PHONY: e2e
e2e: release
	@cd e2e && uv sync --frozen && uv run pytest

# ---------------------------------------------------------------------------
# CI-config tests (no build needed). Assert the distribution pipeline
# excludes the wasm archs (issue #3) and that the bundled-fmt _SECURE_SCL
# patch transforms the header (the MSVC 19.51 / fmt 6.1.2 fix). Pure-logic
# checks of the build/CI plumbing; the real MSVC compile is validated in CI.
# ---------------------------------------------------------------------------
.PHONY: ci_config_test
ci_config_test:
	@./scripts/test_ci_wasm_excluded.sh
	@./scripts/test_fmt_patch.sh
	@./scripts/test_wasm_guards.sh

# ---------------------------------------------------------------------------
# Server-callback mode (erpl-gateway, IDENTITY-CONTRACT §5, §8): a test host that
# links DuckDB v2.0.1 + quack_oauth statically and LOADs quack from DuckDB's
# signed v2.0.1 release file (pinned by SHA-256 in test/host/quack_release.lock,
# never linked, as erpl-gateway runs it, P27), then the E2E suite against a real
# Keycloak with stock DuckDB 2.0.1 clients. QUACK_SOURCE_DIR may point at a local
# duckdb-quack checkout at the pinned commit (headers only); empty means fetch it.
# ---------------------------------------------------------------------------
QUACK_SOURCE_DIR ?=
TEST_HOST_JOBS ?= 6

# DuckDB's platform name for this machine: only its release file is fetched.
QUACK_PLATFORM ?= $(shell uname -sm | awk '{os=tolower($$1); m=$$2; if (os ~ /mingw|msys|cygwin/) os="windows"; else if (os=="darwin") os="osx"; if (m=="x86_64") m="amd64"; else if (m=="aarch64") m="arm64"; print os "_" m}')

.PHONY: quack_release
quack_release:
	uv run --no-project python scripts/fetch_quack_release.py --platform $(QUACK_PLATFORM)

.PHONY: test_host
test_host: quack_release
	cmake -G Ninja -S test/host -B build/test_host -DCMAKE_BUILD_TYPE=$(or $(TEST_HOST_BUILD_TYPE),Release) \
		-DCMAKE_TOOLCHAIN_FILE=$(VCPKG_TOOLCHAIN_PATH) -DVCPKG_MANIFEST_DIR=$(PROJ_DIR) \
		$(if $(QUACK_SOURCE_DIR),-DQUACK_SOURCE_DIR=$(QUACK_SOURCE_DIR),) $(TEST_HOST_CMAKE_FLAGS)
	cmake --build build/test_host --target quack_oauth_test_host quack_oauth_guard_conformance quack_oauth_wire_test quack_oauth_host_test -j $(TEST_HOST_JOBS)

.PHONY: server_callback_test
server_callback_test: test_host
	./build/test_host/quack_oauth_wire_test
	QUACK_OAUTH_QUACK_EXTENSION=$(or $(QUACK_OAUTH_QUACK_EXTENSION),$(PROJ_DIR)build/quack_release/$(QUACK_PLATFORM)/quack.duckdb_extension) \
		./build/test_host/quack_oauth_guard_conformance
	QUACK_OAUTH_QUACK_EXTENSION=$(or $(QUACK_OAUTH_QUACK_EXTENSION),$(PROJ_DIR)build/quack_release/$(QUACK_PLATFORM)/quack.duckdb_extension) \
		./build/test_host/quack_oauth_host_test
	cd test/server_callback && uv run --frozen pytest $(PYTEST_ARGS)
