#pragma once

// How the client functions keep the tokens of a login in its secret (docs/design/datazoo-http-move.md, 5). Native
// builds only.

#include <string>

#include "secret_accessor.hpp"

namespace duckdb {

struct NewTokens {
	string access_token;
	string expires_at;    // ISO 8601
	string refresh_token; // empty: the secret keeps the one it has
};

// Which fields of the secret say whose tokens these are, besides the client.
enum class TokenOwner {
	CLIENT, // the client itself
	USER    // who logged in: the refresh token has to be the one it was
};

// Changes only the token fields of the secret as it is now. Throws, and writes nothing, if it has another client,
// endpoint, scope or user than `opened`.
void StoreTokens(ClientContext &context, const TokenSecret &opened, const char *function, const NewTokens &tokens,
                 TokenOwner owner);

} // namespace duckdb
