#pragma once

// A token endpoint and its client in the words of datazoo::oauth2, so that sites get the bytes they always got. No
// DuckDB. Native builds only.

#include <string>

#include "datazoo/oauth2/provider.hpp"

namespace quack_oauth {

struct TokenSite {
	datazoo::oauth2::Provider provider;
	datazoo::oauth2::Client client;
};

// For client credentials: HTTP Basic with id and secret as they are, not percent-encoded.
TokenSite MakeTokenSite(const std::string &token_endpoint, const std::string &client_id,
                        const std::string &client_secret, const std::string &scope);

// For a refresh and for the polls of a device login: `client_id` is in the body, too, also beside HTTP Basic, as some
// sites want it there. Without a client id the request has none.
TokenSite WithClientInBody(TokenSite site);

} // namespace quack_oauth
