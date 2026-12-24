#pragma once

#include "duckdb/main/client_context.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

#include "oauth_tokens.hpp"

namespace duckdb {

// The function without its SQL side, also for `quack_oauth_acquire`. Stores the tokens in the secret and returns them.
NewTokens DoLogin(ClientContext &context, const string &secret_name);

// Registers `quack_oauth_login(secret_name VARCHAR) -> VARCHAR` per R-C-7.
//
// Reads the named TYPE=quack_oauth client SECRET, decides which grant_type
// to run (S-12: client_credentials only -- device_code and refresh_token
// are deferred to a future slice), POSTs to the token endpoint, then
// persists the resulting access_token and expires_at back onto the SECRET
// via DuckDB's SecretManager.
//
// Returns the ISO-8601 `expires_at` string. Configuration errors raise
// InvalidInputException; IdP failures raise IOException.
void RegisterQuackOauthLogin(ExtensionLoader &loader);

} // namespace duckdb
