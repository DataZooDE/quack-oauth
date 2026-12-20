#pragma once

#include <optional>

#include "duckdb/main/extension/extension_loader.hpp"

#include "policy.hpp"

namespace duckdb {

// Shared helper that loads `policy_table` (if configured on the active
// `quack_oauth_server` SECRET) and applies `quack_oauth_policy_default`.
// Sets `out_load_failed = true` if `policy_table` is set but fails to load.
void LoadActivePolicy(ClientContext &context, std::optional<quack_oauth::PolicyDocument> &out_policy,
                      bool &out_load_failed);

// Registers `quack_oauth_check_authorization(session_id VARCHAR,
// query_string VARCHAR) -> BOOLEAN` matching quack's expected signature
// (see `quack/src/quack_extension.cpp` line ~132).
//
// Reads only the principal bound to this ClientContext by the native host API.
// A supplied session_id must match that connection's bound identity. Applies
// the configured policy and returns BOOLEAN; unrelated contexts default-deny.
//
// Action detection from `query_string` (R-S-7's allow/deny by quack
// operation: attach / scan / copy_to / copy_from / serve_admin) is a
// future slice -- for now everything maps to Scan, which is the operation
// quack actually authorizes on every fetch.
void RegisterQuackOauthCheckAuthorization(ExtensionLoader &loader);

} // namespace duckdb
