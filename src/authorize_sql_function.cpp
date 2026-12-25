#include "authorize_sql_function.hpp"
#include "gateway_context_guard.hpp"

#include <chrono>
#include <optional>
#include <string>

#include "duckdb/common/types/data_chunk.hpp"
#include "duckdb/common/types/value.hpp"
#include "duckdb/common/types/vector.hpp"
#if __has_include("duckdb/common/vector/struct_vector.hpp")
#include "duckdb/common/vector/struct_vector.hpp"
#endif
#include "duckdb/execution/expression_executor_state.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/parser/parsed_data/create_scalar_function_info.hpp"

#include "audit.hpp"
#include "audit_sink.hpp"
#include "authz.hpp"
#include "check_authorization_function.hpp"
#include "check_token_function.hpp"
#include "duckdb_compat.hpp"
#include "policy.hpp"
#include "quack_oauth_banner.hpp"
#include "sql_inspect.hpp"
#include "telemetry.hpp"

namespace duckdb {

static LogicalType MakeAuthorizeSqlReturnType() {
	child_list_t<LogicalType> children;
	children.emplace_back("allowed", LogicalType::BOOLEAN);
	children.emplace_back("reason", LogicalType::VARCHAR);
	children.emplace_back("subject", LogicalType::VARCHAR);
	children.emplace_back("action", LogicalType::VARCHAR);
	return LogicalType::STRUCT(std::move(children));
}

static Vector &ChildVector(Vector &v) {
	return v;
}

static Vector &ChildVector(unique_ptr<Vector> &v) {
	return *v;
}

static void AuthorizeSqlScalarFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	QUACK_OAUTH_REQUIRE_GATEWAY_CONTEXT(context);
	PostHogTelemetry::Instance().RecordFunctionCall("quack_oauth_authorize_sql");

	const idx_t count = args.size();
	result.SetVectorType(VectorType::FLAT_VECTOR);
	auto &children = StructVector::GetEntries(result);
	auto &out_allowed = ChildVector(children[0]);
	auto &out_reason = ChildVector(children[1]);
	auto &out_subject = ChildVector(children[2]);
	auto &out_action = ChildVector(children[3]);

	auto set_row = [&](idx_t i, bool allowed, const string &reason, const string &subject, const string &action) {
		out_allowed.SetValue(i, Value::BOOLEAN(allowed));
		out_reason.SetValue(i, Value(reason));
		out_subject.SetValue(i, Value(subject));
		out_action.SetValue(i, Value(action));
	};

	UnifiedVectorFormat tok_format;
	UnifiedVectorFormat qry_format;
	duckdb_compat::ToUnifiedFormat(args.data[0], count, tok_format);
	duckdb_compat::ToUnifiedFormat(args.data[1], count, qry_format);

	const auto *tok_data = UnifiedVectorFormat::GetData<string_t>(tok_format);
	const auto *qry_data = UnifiedVectorFormat::GetData<string_t>(qry_format);

	// Lazily loaded once per chunk only if a row reaches SQL AuthZ.
	bool policy_loaded = false;
	std::optional<quack_oauth::PolicyDocument> policy;
	bool policy_load_failed = false;

	for (idx_t i = 0; i < count; ++i) {
		const auto tok_idx = tok_format.sel->get_index(i);
		const auto qry_idx = qry_format.sel->get_index(i);

		const string raw_token = tok_format.validity.RowIsValid(tok_idx) ? tok_data[tok_idx].GetString() : "";

		quack_oauth::Principal principal;
		string authn_reason;
		int64_t now_s = 0;
		const bool authn_ok = ValidateSingleQuackOauthToken(context, raw_token, principal, authn_reason, &now_s);
		if (!authn_ok) {
			set_row(i, false, "authn:" + authn_reason, "", "");
			continue;
		}

		// AuthN-only mode when query_string is NULL or empty.
		if (!qry_format.validity.RowIsValid(qry_idx)) {
			set_row(i, true, "ok", principal.subject, "");
			continue;
		}
		const string query = qry_data[qry_idx].GetString();
		if (query.empty()) {
			set_row(i, true, "ok", principal.subject, "");
			continue;
		}

		// SQL AuthZ mode.
		const auto request = quack_oauth::InspectSql(context, query);
		const string action_name = string(quack_oauth::ActionName(request.action));

		quack_oauth::AuditEvent e;
		e.timestamp_unix_s = now_s;
		e.action = action_name;
		e.subject = principal.subject;
		e.issuer = principal.issuer;

		if (!policy_loaded) {
			LoadActivePolicy(context, policy, policy_load_failed);
			policy_loaded = true;
		}

		if (policy_load_failed) {
			e.event_type = quack_oauth::AuditEventType::AuthzDeny;
			e.reason = "policy_table load failed";
			EmitAuditEvent(context, e);
			set_row(i, false, "authz:policy_load_failed", principal.subject, action_name);
			continue;
		}

		if (request.unsafe) {
			e.event_type = quack_oauth::AuditEventType::AuthzDeny;
			e.reason = "parse_error";
			EmitAuditEvent(context, e);
			set_row(i, false, "authz:parse_error", principal.subject, action_name);
			continue;
		}

		const auto outcome = policy.has_value() ? quack_oauth::EvaluatePolicy(*policy, principal, request)
		                                        : quack_oauth::EvaluateDefaultPolicy(principal, request.action);
		const bool allow = outcome.decision == quack_oauth::Decision::Allow;
		e.event_type = allow ? quack_oauth::AuditEventType::AuthzAllow : quack_oauth::AuditEventType::AuthzDeny;
		e.reason = outcome.reason;
		EmitAuditEvent(context, e);
		set_row(i, allow, outcome.reason, principal.subject, action_name);
	}

	duckdb_compat::SetVectorSize(out_allowed, count);
	duckdb_compat::SetVectorSize(out_reason, count);
	duckdb_compat::SetVectorSize(out_subject, count);
	duckdb_compat::SetVectorSize(out_action, count);
	duckdb_compat::SetVectorSize(result, count);
}

void RegisterQuackOauthAuthorizeSql(ExtensionLoader &loader) {
	ScalarFunction fn("quack_oauth_authorize_sql", {LogicalType::VARCHAR, LogicalType::VARCHAR},
	                  MakeAuthorizeSqlReturnType(), DATAZOO_GUARD(QUACK_OAUTH_BANNER, AuthorizeSqlScalarFun));
	duckdb_compat::SetStability(fn, FunctionStability::VOLATILE);
	duckdb_compat::SetFallible(fn);
	duckdb_compat::SetNullHandling(fn, FunctionNullHandling::SPECIAL_HANDLING);

	CreateScalarFunctionInfo info(std::move(fn));
	FunctionDescription desc;
	desc.description = "Stateless one-shot OAuth 2.1 / OIDC authentication and SQL AST authorization. "
	                   "Validates `token` using the same plaintext guard, active `quack_oauth_server` SECRET, "
	                   "validation mode (jwks / introspect / tokeninfo / github_check), decision cache, "
	                   "clock skew, audit sink, and token scrubbing as `quack_oauth_check_token`, without "
	                   "storing any entry in `session_principals`. When `query_string` is NULL or empty, "
	                   "runs AuthN-only and returns `{allowed: true, reason: 'ok', subject, action: ''}` on "
	                   "success. Otherwise inspects the SQL AST and evaluates the configured `policy_table` "
	                   "(honoring `quack_oauth_policy_default`) or the default scope policy, emitting the "
	                   "official `authz_allow` / `authz_deny` audit event and returning "
	                   "`STRUCT(allowed BOOLEAN, reason VARCHAR, subject VARCHAR, action VARCHAR)`. "
	                   "Fails closed with `reason: 'authn:...'` on token failure, `reason: 'authz:parse_error'` "
	                   "on unsafe SQL or parse errors, and `reason: 'authz:policy_load_failed'` when a "
	                   "configured `policy_table` cannot be loaded.";
	desc.parameter_names = {"token", "query_string"};
	desc.parameter_types = {LogicalType::VARCHAR, LogicalType::VARCHAR};
	desc.examples = {"SELECT quack_oauth_authorize_sql('eyJhbGciOi...', 'SELECT * FROM t')",
	                 "SELECT quack_oauth_authorize_sql('eyJhbGciOi...', NULL)"};
	desc.categories = {"quack_oauth"};
	info.descriptions.push_back(std::move(desc));
	duckdb_compat::NameFunctionsFromDescriptions(info);
	loader.RegisterFunction(std::move(info));
}

} // namespace duckdb
