#include "oauth_tokens.hpp"

#include "duckdb/common/exception.hpp"

#include "duckdb_compat.hpp"

namespace duckdb {

static string FieldOf(const KeyValueSecret &secret, const char *field) {
	const auto it = secret.secret_map.find(field);
	return it != secret.secret_map.end() ? it->second.ToString() : string();
}

void StoreTokens(ClientContext &context, const TokenSecret &opened, const char *function, const NewTokens &tokens,
                 TokenOwner owner) {
	UpdateTokenSecret(context, opened, function, [&](KeyValueSecret &now) {
		string other;
		for (const auto *field : {"token_endpoint", "client_id", "scope"}) {
			if (other.empty() && FieldOf(now, field) != opened.Get(field)) {
				other = field;
			}
		}
		if (other.empty() && owner == TokenOwner::USER &&
		    FieldOf(now, "refresh_token") != opened.Get("refresh_token")) {
			other = "login";
		}
		if (!other.empty()) {
			throw InvalidInputException(
			    "%s: SECRET '%s' was changed during the request and now has another %s: the new "
			    "tokens were not stored",
			    function, duckdb_compat::Str(now.GetName()), other);
		}
		now.secret_map["access_token"] = Value(tokens.access_token);
		now.secret_map["expires_at"] = Value(tokens.expires_at);
		if (!tokens.refresh_token.empty()) {
			now.secret_map["refresh_token"] = Value(tokens.refresh_token);
		}
	});
}

} // namespace duckdb
