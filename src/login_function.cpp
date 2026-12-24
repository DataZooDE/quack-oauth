#include "login_function.hpp"
#include "gateway_context_guard.hpp"

#include <string>

#include "duckdb/common/exception.hpp"
#include "duckdb/common/types/data_chunk.hpp"
#include "duckdb/common/types/vector.hpp"
#include "duckdb/common/vector_operations/unary_executor.hpp"
#include "duckdb/execution/expression_executor_state.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/parser/parsed_data/create_scalar_function_info.hpp"

#include "telemetry.hpp"
#include "quack_oauth_banner.hpp"
#include "duckdb_compat.hpp"

namespace duckdb {

NewTokens DoLogin(ClientContext &context, const string &secret_name) {
	const char *function = "quack_oauth_login";
	const auto secret = OpenTokenSecret(context, secret_name, function);
	if (secret.Get("token_endpoint").empty()) {
		throw InvalidInputException("quack_oauth_login: SECRET '%s' is missing `token_endpoint`", secret_name);
	}
	if (secret.Get("client_id").empty() || secret.Get("client_secret").empty()) {
		throw InvalidInputException("quack_oauth_login: SECRET '%s' is missing client_id or "
		                            "client_secret (S-12 supports client_credentials only)",
		                            secret_name);
	}
	NewTokens tokens;
	try {
		TokenRequest request(context, TokenSiteOf(secret));
		tokens =
		    MakeNewTokens(request.Run([](const datazoo::oauth2::TokenAccess &access, const quack_oauth::TokenSite &site,
			                             const datazoo::http::Canceller &canceller) {
			    return datazoo::oauth2::ClientCredentialsGrant(access, site.provider, site.client)
				    .Fetch("", canceller)
				    .tokens;
		    }));
	} catch (const datazoo::oauth2::LoginError &error) {
		ThrowLoginError(context, function, secret, error);
	}
	StoreTokens(context, secret, function, tokens, TokenOwner::CLIENT);
	return tokens;
}

static void LoginScalarFun(DataChunk &args, ExpressionState &state, Vector &result) {
	QUACK_OAUTH_REQUIRE_GATEWAY_CONTEXT(state.GetContext());
	PostHogTelemetry::Instance().RecordFunctionCall("quack_oauth_login");
	auto &context = state.GetContext();
	UnaryExecutor::Execute<string_t, string_t>(args.data[0], result, args.size(), [&](string_t secret_name_str) {
		return StringVector::AddString(result, DoLogin(context, secret_name_str.GetString()).expires_at);
	});
}

void RegisterQuackOauthLogin(ExtensionLoader &loader) {
	ScalarFunction fn("quack_oauth_login", {LogicalType::VARCHAR}, LogicalType::VARCHAR,
	                  DATAZOO_GUARD(QUACK_OAUTH_BANNER, LoginScalarFun));
	// Side-effecting (writes access_token + expires_at back onto the SECRET)
	// and HTTP-bound: never fold or memoise across calls.
	duckdb_compat::SetStability(fn, FunctionStability::VOLATILE);
	duckdb_compat::SetFallible(fn);
	CreateScalarFunctionInfo info(std::move(fn));
	FunctionDescription desc;
	desc.description = "Run an RFC 6749 §4.4 client_credentials flow against the token endpoint of the "
	                   "named quack_oauth SECRET. POSTs the SECRET's token_endpoint with "
	                   "grant_type=client_credentials, persists the resulting access_token, "
	                   "refresh_token (if any), and expires_at back onto the SECRET, and returns the "
	                   "ISO-8601 expires_at timestamp. Use for machine-to-machine (service account) flows.";
	desc.parameter_names = {"secret_name"};
	desc.parameter_types = {LogicalType::VARCHAR};
	desc.examples = {"SELECT quack_oauth_login('my_client_secret')"};
	desc.categories = {"quack_oauth"};
	info.descriptions.push_back(std::move(desc));
	duckdb_compat::NameFunctionsFromDescriptions(info);
	loader.RegisterFunction(std::move(info));
}

} // namespace duckdb
