#include "oauth_tokens.hpp"

#include <chrono>
#include <deque>
#include <map>
#include <mutex>
#include <stdexcept>

#include "duckdb/common/exception.hpp"

#include "datazoo/oauth2/token_store.hpp"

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

// What the refresh tokens that this process sent were exchanged for. The secret has it, too, but not if it could not be
// stored, if the transaction was rolled back, or if somebody created the secret again with the old refresh token.
class Exchanges {
public:
	struct Exchange {
		NewTokens tokens; // with the refresh token to use from now on, also if it is the old one
		int64_t ends = 0; // of the access token, seconds since 1970
		string next;      // the key of that refresh token
	};

	// Never destroyed: threads may still use it when static destructors run.
	static Exchanges &Get() {
		static auto *exchanges = new Exchanges();
		return *exchanges;
	}

	bool Find(const string &key, Exchange &found) {
		std::lock_guard<std::mutex> guard(lock);
		const auto it = exchanges.find(key);
		if (it == exchanges.end()) {
			return false;
		}
		found = it->second;
		return true;
	}

	// The key of the refresh token that this one was replaced by, and that one, and so on; `key` itself if it was not.
	// `last`, if not null, gets the last exchange that replaced one.
	string Newest(const string &key, Exchange *last = nullptr) {
		std::lock_guard<std::mutex> guard(lock);
		return Follow(key, last);
	}

	void Put(const string &key, Exchange exchange) {
		std::lock_guard<std::mutex> guard(lock);
		if (!exchanges.count(key)) {
			order.push_back(key);
		}
		exchanges[key] = std::move(exchange);
		if (order.size() > MAX_EXCHANGES) {
			exchanges.erase(order.front());
			order.pop_front();
		}
	}

	// Everything that led to the newest refresh token of this one. Returns the keys.
	std::deque<string> Forget(const string &key) {
		std::lock_guard<std::mutex> guard(lock);
		const auto newest = Follow(key, nullptr);
		std::deque<string> forgotten {newest}, others;
		for (const auto &one : order) {
			(Follow(one, nullptr) == newest ? forgotten : others).push_back(one);
		}
		for (const auto &one : forgotten) {
			exchanges.erase(one);
		}
		order = std::move(others);
		return forgotten;
	}

private:
	string Follow(string key, Exchange *last) const {
		for (size_t step = 0; step < MAX_EXCHANGES; step++) { // a site could give out an old one again
			const auto it = exchanges.find(key);
			if (it == exchanges.end() || it->second.next == key) {
				break;
			}
			key = it->second.next;
			if (last) {
				*last = it->second;
			}
		}
		return key;
	}

	static constexpr size_t MAX_EXCHANGES = 256;
	std::mutex lock;
	std::map<string, Exchange> exchanges;
	std::deque<string> order; // the oldest first
};

// Who does what now, and which refresh tokens were used up. Never destroyed, as above.
static oauth2::TokenStore &Store() {
	static auto *store = new oauth2::TokenStore();
	return *store;
}

static oauth2::LoginParts ClientOf(const SecretAccessor &secret) {
	oauth2::LoginParts parts;
	parts.provider = "client";
	parts.site = secret.Get("token_endpoint");
	parts.client_id = secret.Get("client_id");
	parts.scope = secret.Get("scope");
	return parts;
}

// The key of a refresh token of this client.
static string KeyOf(const SecretAccessor &secret, const string &refresh_token) {
	auto parts = ClientOf(secret);
	parts.provider = "refresh token";
	parts.login = refresh_token;
	return LoginIdentity(parts);
}

// ----------------------------------------------------------------------

static string FieldOf(const KeyValueSecret &secret, const char *field) {
	const auto it = secret.secret_map.find(field);
	return it != secret.secret_map.end() ? it->second.ToString() : string();
}

static string PutTokens(KeyValueSecret &now, const TokenSecret &opened, const NewTokens &tokens, TokenOwner owner) {
	const string another = "was changed during the request and now has another ";
	for (const auto *field : {"token_endpoint", "client_id", "scope"}) {
		if (FieldOf(now, field) != opened.Get(field)) {
			return another + field;
		}
	}
	auto &exchanges = Exchanges::Get();
	if (owner == TokenOwner::USER && exchanges.Newest(KeyOf(opened, FieldOf(now, "refresh_token"))) !=
	                                     exchanges.Newest(KeyOf(opened, opened.Get("refresh_token")))) {
		return another + "login";
	}
	now.secret_map["access_token"] = Value(tokens.access_token);
	now.secret_map["expires_at"] = Value(tokens.expires_at);
	if (!tokens.refresh_token.empty()) {
		now.secret_map["refresh_token"] = Value(tokens.refresh_token);
	} else if (owner == TokenOwner::USER) {
		now.secret_map.erase("refresh_token"); // of the login before
	}
	return string();
}

// What a failure to write the tokens means.
enum class Loss {
	NONE,       // another session has them, too, and writes them
	NEW_TOKENS, // the login is as good as before
	LOGIN       // the site does not accept the old refresh token any more
};

static void WriteTokens(ClientContext &context, const TokenSecret &opened, const char *function,
                        const NewTokens &tokens, TokenOwner owner, Loss loss) {
	const auto name = duckdb_compat::Str(opened.kv->GetName());
	string problem;
	try {
		problem = UpdateTokenSecret(context, opened,
		                            [&](KeyValueSecret &now) { return PutTokens(now, opened, tokens, owner); });
	} catch (const std::exception &e) {
		const ErrorData error(e);
		if (loss == Loss::NONE && error.Type() == ExceptionType::TRANSACTION) {
			return;
		}
		if (loss == Loss::LOGIN) {
			throw IOException("%s: the site replaced the refresh token, but SECRET '%s' could not be updated (%s). Run "
			                  "the function again when the cause is gone, before DuckDB is closed; otherwise the login "
			                  "must be repeated",
			                  function, name, error.RawMessage());
		}
		throw IOException("%s: SECRET '%s' could not be updated with the new tokens (%s)", function, name,
		                  error.RawMessage());
	}
	if (!problem.empty()) {
		throw InvalidInputException("%s: SECRET '%s' %s: the new tokens were not stored", function, name, problem);
	}
}

void StoreTokens(ClientContext &context, const TokenSecret &opened, const char *function, const NewTokens &tokens,
                 TokenOwner owner) {
	WriteTokens(context, opened, function, tokens, owner, Loss::NEW_TOKENS);
}

// ----------------------------------------------------------------------

int64_t RenewSkewSeconds(ClientContext &context) {
	Value v;
	if (!context.TryGetCurrentSetting("quack_oauth_renew_skew_s", v) || v.IsNull()) {
		return 60; // R-C-2 default
	}
	return v.GetValue<int32_t>();
}

// Sends the refresh token, unless another session was faster.
class RenewGrant : public oauth2::Grant {
public:
	RenewGrant(ClientContext &context_p, const TokenSecret &opened_p, string refresh_token_p, Renewal renewal_p)
	    : context(context_p), opened(opened_p), refresh_token(std::move(refresh_token_p)),
	      key(KeyOf(opened, refresh_token)), renewal(renewal_p) {
	}

	Result Fetch(const std::string &, const http::Canceller &) override {
		Exchanges::Exchange done;
		if (!Exchanges::Get().Find(key, done) || (done.next == key && !sent)) {
			done = Send();
		}
		Result result;
		result.tokens.access_token = done.tokens.access_token;
		result.tokens.expires_in = 2; // only for those who wait now: whoever comes later wants a new one
		return result;
	}

	bool Sent() const {
		return sent;
	}

private:
	Exchanges::Exchange Send() {
		auto parts = ClientOf(opened);
		const auto used_up = LoginIdentity(parts);
		parts.provider = "replaced";
		const auto replaced = LoginIdentity(parts);
		if (renewal == Renewal::BY_USER && !Store().Spent(replaced, refresh_token)) {
			Store().Unspend(used_up, refresh_token);
		}
		auto site = WithClientInBody(TokenSiteOf(opened));
		site.provider.scope_in_every_request = true;
		site.provider.errors_keep_refresh_token = true;
		TokenRequest request(context, std::move(site));
		oauth2::TokenAnswer answer;
		try {
			answer = request.Run([&](const oauth2::TokenAccess &access, const quack_oauth::TokenSite &to,
			                         const http::Canceller &canceller) {
				oauth2::RefreshGrant grant(
				    access, to.provider, to.client, Store(), used_up, [&] { return refresh_token; }, nullptr);
				return grant.Fetch("", canceller).tokens;
			});
		} catch (const oauth2::LoginError &error) {
			if (error.problem != oauth2::LoginProblem::UNAVAILABLE || (error.status != 502 && error.status != 504)) {
				throw;
			}
			// from a gateway: the site behind it may have used the refresh token
			Store().Spend(used_up, refresh_token);
			throw oauth2::LoginError(oauth2::LoginProblem::LOST,
			                         "the answer of the site to the refresh was lost (HTTP " + to_string(error.status) +
			                             "), so the refresh token may be used up: a new login is needed",
			                         error.error, error.status);
		}
		sent = true;
		if (answer.refresh_token != refresh_token) {
			Store().Spend(replaced, refresh_token);
		}
		Exchanges::Exchange done {MakeNewTokens(answer), NowUnixSeconds() + answer.expires_in,
		                          KeyOf(opened, answer.refresh_token)};
		Exchanges::Get().Put(key, done);
		return done;
	}

	ClientContext &context;
	const TokenSecret &opened;
	const string refresh_token;
	const string key;
	const Renewal renewal;
	bool sent = false;
};

NewTokens RenewTokens(ClientContext &context, const TokenSecret &opened, const char *function, Renewal renewal) {
	RequireRequest(QueryCaller(context), opened.Get("token_endpoint"));
	auto refresh_token = opened.Get("refresh_token");
	auto key = KeyOf(opened, refresh_token);
	Exchanges::Exchange last;
	const auto newest = Exchanges::Get().Newest(key, &last);
	const bool replaced = newest != key;
	auto loss = replaced ? Loss::LOGIN : Loss::NONE;
	if (replaced) {
		key = newest;
		refresh_token = last.tokens.refresh_token;
	}
	if (!replaced || last.ends <= NowUnixSeconds() + RenewSkewSeconds(context)) {
		RenewGrant grant(context, opened, refresh_token, renewal);
		// longer than one request: it may have to wait for that of another session first
		const auto canceller = QueryCaller(context, 3 * REQUEST_TIME_LIMIT).Stops();
		Store().AccessToken(key, opened.Get("access_token"), canceller, grant);
		if (!Exchanges::Get().Find(key, last)) {
			throw oauth2::LoginError(oauth2::LoginProblem::NEEDS_LOGIN, "the login was ended during the request");
		}
		if (grant.Sent()) {
			loss = last.next != key ? Loss::LOGIN : Loss::NEW_TOKENS;
		}
	}
	WriteTokens(context, opened, function, last.tokens, TokenOwner::USER, loss);
	return last.tokens;
}

void RemoveTokens(ClientContext &context, const TokenSecret &opened, const char *function) {
	string refresh_token = opened.Get("refresh_token");
	const auto problem = UpdateTokenSecret(context, opened, [&](KeyValueSecret &now) {
		refresh_token = FieldOf(now, "refresh_token");
		// erased, not emptied: an empty field would still show in the secret
		for (const auto *field : {"access_token", "refresh_token", "expires_at"}) {
			now.secret_map.erase(field);
		}
		return string();
	});
	if (!problem.empty()) {
		throw InvalidInputException("%s: SECRET '%s' %s", function, duckdb_compat::Str(opened.kv->GetName()), problem);
	}
	for (const auto &key : Exchanges::Get().Forget(KeyOf(opened, refresh_token))) {
		Store().Forget(key);
	}
}

} // namespace duckdb
