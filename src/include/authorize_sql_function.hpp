#pragma once

#include "duckdb/main/extension/extension_loader.hpp"

namespace duckdb {

// Registers `quack_oauth_authorize_sql(token VARCHAR, query_string VARCHAR)
// -> STRUCT(allowed BOOLEAN, reason VARCHAR, subject VARCHAR, action VARCHAR)`.
//
// Stateless one-shot AuthN + SQL AST AuthZ using the exact same validator,
// plaintext guard, policy loader, policy evaluator, and audit sink as
// `quack_oauth_check_token` and `quack_oauth_check_authorization` -- without
// writing any entry into `session_principals`.
void RegisterQuackOauthAuthorizeSql(ExtensionLoader &loader);

} // namespace duckdb
