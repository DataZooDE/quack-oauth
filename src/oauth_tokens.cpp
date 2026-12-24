#include "oauth_tokens.hpp"

#include <chrono>
#include <stdexcept>

#include "duckdb/common/exception.hpp"

#include "duckdb_compat.hpp"
#include "platform_time.hpp"

namespace duckdb {

namespace http = datazoo::http;
namespace oauth2 = datazoo::oauth2;

static int64_t NowUnixSeconds() {
	return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

NewTokens MakeNewTokens(const oauth2::TokenAnswer &answer) {
	return {answer.access_token, quack_oauth::FormatUtcIso8601(NowUnixSeconds() + answer.expires_in),
	        answer.refresh_token};
}

quack_oauth::TokenSite TokenSiteOf(const SecretAccessor &secret) {
	return quack_oauth::MakeTokenSite(secret.Get("token_endpoint"), secret.Get("client_id"),
	                                  secret.Get("client_secret"), secret.Get("scope"));
}

// ----------------------------------------------------------------------

static bool AsksToWait(const http::Attempt &answered, int64_t &seconds) {
	const auto status = answered.response.status;
	const auto now = http::Clock::System().UnixSeconds();
	const auto asked = http::ParseRetryAfter(answered.response.Header("retry-after"), now);
	seconds = std::chrono::duration_cast<std::chrono::seconds>(asked).count();
	return answered.Answered() && (status == 429 || status == 503) && asked.count() >= 0;
}

TokenRequest::TokenRequest(ClientContext &context, quack_oauth::TokenSite site_p, int max_retries)
    : caller(context), site(std::move(site_p)) {
	options.max_retries = max_retries;
}

oauth2::TokenAccess TokenRequest::Access() {
	try {
		way = OpenWay(caller, ParseAddress(site.provider.token_url).origin, options, redactor);
	} catch (const std::invalid_argument &error) { // the trusted certificates
		throw oauth2::LoginError(oauth2::LoginProblem::UNAVAILABLE, error.what());
	}
	way.governor = &governor;
	oauth2::TokenAccess access {way.Parts()};
	access.redactor = &redactor;
	access.timeout = REQUEST_TIME_LIMIT;
	access.policy = way.policy;
	access.policy.at_once = false; // so that a refresh obeys Retry-After, too
	access.policy.judge = [usual = way.policy.judge](const http::Attempt &answered) {
		auto judged = usual(answered);
		int64_t seconds;
		judged.throttled = judged.verdict == http::Verdict::REFUSED && AsksToWait(answered, seconds);
		return judged;
	};
	access.policy.observe = [this](const http::Request &request, const http::Attempt &attempt) {
		last = attempt;
		way.policy.observe(request, attempt);
	};
	return access;
}

oauth2::TokenAnswer TokenRequest::Run(const Ask &ask) {
	try {
		const auto access = Access();
		return ask(access, site, way.canceller);
	} catch (const oauth2::LoginError &error) {
		string text = error.what();
		int64_t seconds;
		if (AsksToWait(last, seconds)) {
			text += " (it asked to wait " + to_string(seconds) + " s)";
		}
		throw oauth2::LoginError(error.problem, redactor.Redact(text), error.error, error.status);
	} catch (const std::invalid_argument &error) {
		throw InvalidInputException("quack_oauth: a configured address cannot be used: %s",
		                            redactor.Redact(error.what()));
	}
}

void ThrowLoginError(ClientContext &context, const char *function, const SecretAccessor &secret,
                     const oauth2::LoginError &error) {
	if (error.problem == oauth2::LoginProblem::CANCELLED) {
		QueryCaller(context).ThrowIfStopped();
	}
	throw IOException("%s: token endpoint '%s' did not return a valid response: %s", function,
	                  quack_oauth::AddressForText(secret.Get("token_endpoint")), string(error.what()));
}

// ----------------------------------------------------------------------

static string FieldOf(const KeyValueSecret &secret, const char *field) {
	const auto it = secret.secret_map.find(field);
	return it != secret.secret_map.end() ? it->second.ToString() : string();
}

void StoreTokens(ClientContext &context, const TokenSecret &opened, const char *function, const NewTokens &tokens,
                 TokenOwner owner) {
	const auto problem = UpdateTokenSecret(context, opened, [&](KeyValueSecret &now) -> string {
		const string another = "was changed during the request and now has another ";
		for (const auto *field : {"token_endpoint", "client_id", "scope"}) {
			if (FieldOf(now, field) != opened.Get(field)) {
				return another + field;
			}
		}
		if (owner == TokenOwner::USER && FieldOf(now, "refresh_token") != opened.Get("refresh_token")) {
			return another + "login";
		}
		now.secret_map["access_token"] = Value(tokens.access_token);
		now.secret_map["expires_at"] = Value(tokens.expires_at);
		if (!tokens.refresh_token.empty()) {
			now.secret_map["refresh_token"] = Value(tokens.refresh_token);
		}
		return string();
	});
	if (!problem.empty()) {
		throw InvalidInputException("%s: SECRET '%s' %s: the new tokens were not stored", function,
		                            duckdb_compat::Str(opened.kv->GetName()), problem);
	}
}

} // namespace duckdb
