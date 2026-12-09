#pragma once

// IDENTITY-CONTRACT I4 primary barrier. In server-callback mode (erpl-gateway), quack-oauth's session
// and principal functions run only on a ClientContext the host marked as its own; a client session,
// or an internal connection DuckDB opens for SQL built from strings, gets GW-A011. Outside
// server-callback mode, and on builds without it (DuckDB 1.5), this is a no-op.
#if defined(QUACK_OAUTH_SERVER_CALLBACK) && !defined(__EMSCRIPTEN__)
#include "server_callback_internal.hpp"
#define QUACK_OAUTH_REQUIRE_GATEWAY_CONTEXT(context) ::duckdb::RequireGatewayHostContextIfServing(context)
#else
#define QUACK_OAUTH_REQUIRE_GATEWAY_CONTEXT(context) ((void)0)
#endif
