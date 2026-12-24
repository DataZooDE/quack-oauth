#include "device_login_function.hpp"
#include "gateway_context_guard.hpp"

#include <algorithm>
#include <chrono>
#include <iostream>
#include <string>
#include <thread>

#include "duckdb/common/exception.hpp"
#include "duckdb/common/types/data_chunk.hpp"
#include "duckdb/common/types/vector.hpp"
#include "duckdb/common/vector_operations/unary_executor.hpp"
#include "duckdb/execution/expression_executor_state.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/parser/parsed_data/create_scalar_function_info.hpp"

#include "device_code.hpp"
#include "oauth_tokens.hpp"
#include "telemetry.hpp"
#include "quack_oauth_banner.hpp"
#include "duckdb_compat.hpp"

namespace duckdb {

namespace oauth2 = datazoo::oauth2;

static constexpr const char *FUNCTION = "quack_oauth_device_login";

static void EmitUserNotice(const quack_oauth::DeviceAuthorizationResponse &auth) {
	// Surface to stderr so any DuckDB client surfaces the message. The
	// proper DuckDB notice mechanism would route via ClientContext logging,
	// but that requires more wiring -- stderr is the universally-visible
	// fallback. Operators can pipe `duckdb 2>&1 | tee log` if needed.
	const auto &uri = auth.verification_uri_complete.empty() ? auth.verification_uri : auth.verification_uri_complete;
	std::cerr << "[quack_oauth_device_login] visit " << quack_oauth::TerminalText(uri)
	          << " and enter code: " << quack_oauth::TerminalText(auth.user_code) << std::endl;
}

static quack_oauth::DeviceAuthorizationResponse RequestDeviceCode(const Caller &caller, const SecretAccessor &secret) {
	const auto endpoint = secret.Get("device_authorization_endpoint");
	const auto client_secret = secret.Get("client_secret");
	const auto answer = Send(
	    caller, "POST",
	    quack_oauth::DeviceAuthorizationRequest(endpoint, secret.Get("client_id"), client_secret, secret.Get("scope")));
	string reason = answer.Reason();
	if (answer && answer->status_code == 200) {
		if (auto parsed = quack_oauth::ParseDeviceAuthorizationResponse(answer->body)) {
			return *parsed;
		}
		reason = "it has no device_code, user_code or verification_uri";
	} else if (answer) {
		reason = "HTTP " + to_string(answer->status_code);
	}
	if (answer) {
		const auto pair = datazoo::http::Base64Encode(secret.Get("client_id") + ":" + client_secret);
		const auto error = oauth2::ParseErrorAnswer(answer->body, {client_secret, pair}, {"device_flow_disabled"});
		if (error.Known()) {
			reason = error.Text();
		}
	}
	throw IOException("%s: device_authorization_endpoint '%s' did not return a valid response: %s", FUNCTION,
	                  quack_oauth::AddressForText(endpoint), reason);
}

static void Pause(const Caller &caller, std::chrono::steady_clock::time_point until) {
	const auto stops = caller.Stops();
	while (std::chrono::steady_clock::now() < until) {
		if (stops.Stopped()) {
			caller.ThrowIfStopped();
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(10));
	}
}

// Throws unless the login goes on after this poll.
static void AfterPoll(ClientContext &context, const SecretAccessor &secret, const oauth2::LoginError &error,
                      const datazoo::http::Attempt &last, quack_oauth::PollPauses &pauses) {
	const auto &code = error.error.code;
	if (code == "authorization_pending") {
		pauses.Answered();
		return;
	}
	if (code == "slow_down") {
		pauses.SlowDown();
		return;
	}
	if (code == "access_denied") {
		throw IOException("%s: user denied the authorization request", FUNCTION);
	}
	if (code == "expired_token") {
		throw IOException("%s: device_code expired before the user completed the authorization flow", FUNCTION);
	}
	const bool none =
	    error.problem == oauth2::LoginProblem::UNAVAILABLE || error.problem == oauth2::LoginProblem::DEADLINE;
	const bool final = last.distrusted || (last.Answered() && error.status < 400);
	if (none && !final) {
		pauses.NoAnswer();
		return;
	}
	ThrowLoginError(context, FUNCTION, secret, error);
}

static NewTokens Poll(ClientContext &context, const SecretAccessor &secret,
                      const quack_oauth::DeviceAuthorizationResponse &auth) {
	const QueryCaller caller(context);
	const auto site = WithClientInBody(TokenSiteOf(secret));
	const auto deadline =
	    std::chrono::steady_clock::now() + std::chrono::seconds(quack_oauth::PollingTime(auth.expires_in));
	quack_oauth::PollPauses pauses(auth.interval);
	while (true) {
		const auto next = std::chrono::steady_clock::now() + std::chrono::seconds(pauses.Next());
		Pause(caller, std::min(next, deadline));
		if (next >= deadline) {
			throw IOException("%s: polling timed out before user authorized", FUNCTION);
		}
		TokenRequest request(context, site, 0);
		try {
			return MakeNewTokens(request.Run([&](const oauth2::TokenAccess &access, const quack_oauth::TokenSite &to,
			                                     const datazoo::http::Canceller &canceller) {
				return oauth2::RequestToken(
				    access, to.provider, to.client,
				    {{"grant_type", "urn:ietf:params:oauth:grant-type:device_code"}, {"device_code", auth.device_code}},
				    datazoo::http::Repeat::SAFE, canceller);
			}));
		} catch (const oauth2::LoginError &error) {
			AfterPoll(context, secret, error, request.Last(), pauses);
		}
	}
}

NewTokens DoDeviceLoginImpl(ClientContext &context, const string &secret_name) {
	const auto secret = OpenTokenSecret(context, secret_name, FUNCTION);
	if (secret.Get("device_authorization_endpoint").empty()) {
		throw InvalidInputException("quack_oauth_device_login: SECRET '%s' is missing "
		                            "`device_authorization_endpoint`",
		                            secret_name);
	}
	if (secret.Get("token_endpoint").empty() || secret.Get("client_id").empty()) {
		throw InvalidInputException("quack_oauth_device_login: SECRET '%s' is missing `token_endpoint` "
		                            "or `client_id`",
		                            secret_name);
	}
	const QueryCaller caller(context);
	RequireRequest(caller, secret.Get("token_endpoint"));
	const auto auth = RequestDeviceCode(caller, secret);
	EmitUserNotice(auth);
	const auto tokens = Poll(context, secret, auth);
	StoreTokens(context, secret, FUNCTION, tokens, TokenOwner::USER);
	return tokens;
}

static void DeviceLoginScalarFun(DataChunk &args, ExpressionState &state, Vector &result) {
	QUACK_OAUTH_REQUIRE_GATEWAY_CONTEXT(state.GetContext());
	PostHogTelemetry::Instance().RecordFunctionCall("quack_oauth_device_login");
	auto &context = state.GetContext();
	UnaryExecutor::Execute<string_t, string_t>(args.data[0], result, args.size(), [&](string_t secret_name_str) {
		return StringVector::AddString(result, DoDeviceLoginImpl(context, secret_name_str.GetString()).expires_at);
	});
}

void RegisterQuackOauthDeviceLogin(ExtensionLoader &loader) {
	ScalarFunction fn("quack_oauth_device_login", {LogicalType::VARCHAR}, LogicalType::VARCHAR,
	                  DATAZOO_GUARD(QUACK_OAUTH_BANNER, DeviceLoginScalarFun));
	// Side-effecting (mutates SECRET state, emits audit events) AND
	// non-idempotent (each call mints a NEW device_code with the IdP).
	// MUST NOT be constant-folded or memoised across rows.
	duckdb_compat::SetStability(fn, FunctionStability::VOLATILE);
	duckdb_compat::SetFallible(fn);
	CreateScalarFunctionInfo info(std::move(fn));
	FunctionDescription desc;
	desc.description =
	    "Run an RFC 8628 device authorization flow against the named quack_oauth SECRET. "
	    "Requests a device + user code, prints the verification URL + user_code to stderr "
	    "for the operator to visit on a second device, then polls the token endpoint with "
	    "RFC 8628 §3.5 error handling (pending / slow_down back-off / access_denied / "
	    "expired_token). On success persists access_token + refresh_token + expires_at "
	    "back onto the SECRET and returns the ISO-8601 expires_at timestamp. Use for interactive auth on "
	    "input-constrained devices.";
	desc.parameter_names = {"secret_name"};
	desc.parameter_types = {LogicalType::VARCHAR};
	desc.examples = {"SELECT quack_oauth_device_login('my_client_secret')"};
	desc.categories = {"quack_oauth"};
	info.descriptions.push_back(std::move(desc));
	duckdb_compat::NameFunctionsFromDescriptions(info);
	loader.RegisterFunction(std::move(info));
}

} // namespace duckdb
