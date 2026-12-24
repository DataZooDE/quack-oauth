#include "refresh_function.hpp"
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

#include "oauth_tokens.hpp"
#include "telemetry.hpp"
#include "quack_oauth_banner.hpp"
#include "duckdb_compat.hpp"

namespace duckdb {

NewTokens DoRefresh(ClientContext &context, const string &secret_name) {
	const char *function = "quack_oauth_refresh";
	const auto secret = OpenTokenSecret(context, secret_name, function);
	if (secret.Get("token_endpoint").empty()) {
		throw InvalidInputException("quack_oauth_refresh: SECRET '%s' is missing `token_endpoint`", secret_name);
	}
	if (secret.Get("refresh_token").empty()) {
		throw InvalidInputException("quack_oauth_refresh: SECRET '%s' has no `refresh_token` -- run "
		                            "quack_oauth_login first or set one explicitly",
		                            secret_name);
	}
	try {
		return RenewTokens(context, secret, function, Renewal::BY_USER);
	} catch (const datazoo::oauth2::LoginError &error) {
		ThrowLoginError(context, function, secret, error);
	}
}

static void RefreshScalarFun(DataChunk &args, ExpressionState &state, Vector &result) {
	QUACK_OAUTH_REQUIRE_GATEWAY_CONTEXT(state.GetContext());
	PostHogTelemetry::Instance().RecordFunctionCall("quack_oauth_refresh");
	auto &context = state.GetContext();
	UnaryExecutor::Execute<string_t, string_t>(args.data[0], result, args.size(), [&](string_t secret_name_str) {
		return StringVector::AddString(result, DoRefresh(context, secret_name_str.GetString()).expires_at);
	});
}

void RegisterQuackOauthRefresh(ExtensionLoader &loader) {
	ScalarFunction fn("quack_oauth_refresh", {LogicalType::VARCHAR}, LogicalType::VARCHAR,
	                  DATAZOO_GUARD(QUACK_OAUTH_BANNER, RefreshScalarFun));
	// Side-effecting (rotates tokens on the SECRET) and HTTP-bound.
	duckdb_compat::SetStability(fn, FunctionStability::VOLATILE);
	duckdb_compat::SetFallible(fn);
	CreateScalarFunctionInfo info(std::move(fn));
	FunctionDescription desc;
	desc.description =
	    "Run an RFC 6749 §6 refresh_token grant against the token endpoint of the named "
	    "quack_oauth SECRET. Reads token_endpoint + client_id [+ client_secret] + "
	    "refresh_token from the SECRET, POSTs grant_type=refresh_token, and persists the "
	    "rotated access_token + refresh_token (if returned) + expires_at back onto the "
	    "SECRET, and returns the ISO-8601 expires_at timestamp. Supports both public and confidential clients.";
	desc.parameter_names = {"secret_name"};
	desc.parameter_types = {LogicalType::VARCHAR};
	desc.examples = {"SELECT quack_oauth_refresh('my_client_secret')"};
	desc.categories = {"quack_oauth"};
	info.descriptions.push_back(std::move(desc));
	duckdb_compat::NameFunctionsFromDescriptions(info);
	loader.RegisterFunction(std::move(info));
}

} // namespace duckdb
