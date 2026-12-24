#pragma once

// How the client functions get tokens and keep them in the secret (docs/design/datazoo-http-move.md, 5). Native builds
// only.

#include <functional>
#include <string>

#include "datazoo/http/redactor.hpp"
#include "datazoo/oauth2/grants.hpp"

#include "http_send.hpp"
#include "secret_accessor.hpp"
#include "token_site.hpp"

namespace duckdb {

struct NewTokens {
	string access_token;
	string expires_at;    // ISO 8601
	string refresh_token; // may be empty
};
NewTokens MakeNewTokens(const datazoo::oauth2::TokenAnswer &answer);

// The token endpoint of a secret with its client and scope.
quack_oauth::TokenSite TokenSiteOf(const SecretAccessor &secret);

// Token requests of a query: how they go out, and what came back last.
class TokenRequest {
public:
	// `max_retries`: after an answer or a failure that a repeat may change.
	TokenRequest(ClientContext &context, quack_oauth::TokenSite site, int max_retries = 1);

	// Throws a LoginError, whose text is fit for the user, a PermissionException if requests are not allowed, or an
	// InvalidInputException for an address that cannot be used.
	using Ask = std::function<datazoo::oauth2::TokenAnswer(const datazoo::oauth2::TokenAccess &access,
	                                                       const quack_oauth::TokenSite &site,
	                                                       const datazoo::http::Canceller &canceller)>;
	datazoo::oauth2::TokenAnswer Run(const Ask &ask);

	const datazoo::http::Attempt &Last() const {
		return last;
	}

private:
	datazoo::oauth2::TokenAccess Access();

	QueryCaller caller;
	const quack_oauth::TokenSite site;
	SendOptions options;
	datazoo::http::Redactor redactor;
	datazoo::http::SharedGovernor governor; // of this request only, for its Retry-After: others are not held up
	Way way;
	datazoo::http::Attempt last;
};

// The error of a function whose token request failed: an InterruptException if the query was stopped.
[[noreturn]] void ThrowLoginError(ClientContext &context, const char *function, const SecretAccessor &secret,
                                  const datazoo::oauth2::LoginError &error);

// Which fields of the secret say whose tokens these are, besides the client.
enum class TokenOwner {
	CLIENT, // the client itself; a refresh token in the secret stays
	USER    // who logged in: the refresh token has to be the one it was, or one that it was exchanged for
};

// Changes only the token fields of the secret as it is now. Throws, and writes nothing, if it has another client,
// endpoint, scope or user than `opened`.
void StoreTokens(ClientContext &context, const TokenSecret &opened, const char *function, const NewTokens &tokens,
                 TokenOwner owner);

// quack_oauth_renew_skew_s: a token that ends sooner is not used any more.
int64_t RenewSkewSeconds(ClientContext &context);

enum class Renewal {
	BY_USER, // a refresh token that was refused, or whose answer was lost, gets another chance: the user asked for it
	BY_NEED  // it is not sent again
};

// Exchanges the refresh token of the secret for new tokens and stores them. One request at a time for each refresh
// token in this process; the others who need it get the same tokens. A refresh token that was replaced is not sent
// again: whoever still has it gets what it was exchanged for. Throws a LoginError if there are no tokens.
NewTokens RenewTokens(ClientContext &context, const TokenSecret &opened, const char *function, Renewal renewal);

// Removes the tokens from the secret, and this process forgets the login.
void RemoveTokens(ClientContext &context, const TokenSecret &opened, const char *function);

} // namespace duckdb
