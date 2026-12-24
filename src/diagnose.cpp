#include "diagnose.hpp"
#include "gateway_context_guard.hpp"

#include <algorithm>
#include <chrono>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

#include "duckdb/common/types/data_chunk.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/parser/parsed_data/create_table_function_info.hpp"

#include "audit.hpp"
#include "idp_probe.hpp"
#include "providers.hpp"
#include "quack_oauth_state.hpp"
#include "secret_accessor.hpp"
#include "validator.hpp"
#include "settings.hpp"
#include "quack_oauth_banner.hpp"

#ifndef __EMSCRIPTEN__
#include "http_send.hpp"
#include "telemetry.hpp"
#endif
#include "duckdb_compat.hpp"

namespace duckdb {

struct DiagnoseRow {
	string component;
	string status;
	string detail;
};

struct DiagnoseGlobalState : public GlobalTableFunctionState {
	vector<DiagnoseRow> rows; // of the first scan: EXPLAIN and PREPARE must send no request
	bool ready = false;
	idx_t cursor = 0;
};

// Format "k=v" -- escapes nothing, used for `detail` strings the operator
// reads, not for log parsing.
static void Append(std::ostringstream &os, const char *k, const string &v) {
	if (!os.str().empty())
		os << " ";
	os << k << "=" << v;
}

static string ReadSetting(ClientContext &context, const string &key) {
	Value v;
	if (!ReadDatabaseSetting(context, key.c_str(), v))
		return "";
	return v.ToString();
}

#ifndef __EMSCRIPTEN__
struct ProbeCache {
	std::mutex mu;
	std::string uri;
	int64_t probed_at_s = 0;
	quack_oauth::IdpProbeResult result;
};
static ProbeCache g_probe_cache;
#endif

static unique_ptr<FunctionData> DiagnoseBind(ClientContext &context, TableFunctionBindInput &,
                                             vector<LogicalType> &return_types, duckdb_compat::BindNames &names) {
	QUACK_OAUTH_REQUIRE_GATEWAY_CONTEXT(context);
#ifndef __EMSCRIPTEN__
	PostHogTelemetry::Instance().RecordFunctionCall("quack_oauth_diagnose");
#endif
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR};
	names = {"component", "status", "detail"};

	return make_uniq<TableFunctionData>();
}

static vector<DiagnoseRow> DiagnoseRows(ClientContext &context) {
	vector<DiagnoseRow> rows;
	auto &state = GetQuackOauthState(context);
	std::unique_lock<std::mutex> guard(state.mu);

	// 1. extension master switch + active SECRET
	{
		const auto enabled = ReadSetting(context, "quack_oauth_enabled");
		const auto secret_name = ReadSetting(context, "quack_oauth_server_secret_name");
		std::ostringstream detail;
		Append(detail, "enabled", enabled.empty() ? "false" : enabled);
		Append(detail, "secret_name", secret_name.empty() ? "(unset)" : secret_name);
		Append(detail, "validation_mode", ReadSetting(context, "quack_oauth_validation_mode"));
		Append(detail, "provider", ReadSetting(context, "quack_oauth_provider"));
		const string status = secret_name.empty() ? "unconfigured" : "configured";
		rows.push_back({"extension", status, detail.str()});
	}

	// 2. JWKS cache
	{
		const auto entries = state.jwks_cache.Size();
		const auto unknown_kids = state.jwks_cache.MissSize();
		std::ostringstream detail;
		Append(detail, "entries", std::to_string(entries));
		Append(detail, "unknown_kids", std::to_string(unknown_kids));
		Append(detail, "min_refresh_s", std::to_string(state.jwks_cache.GetMinRefreshSeconds()));
		Append(detail, "min_refresh_floor", std::to_string(duckdb::GetJwksMinRefreshFloor()));
		Append(detail, "throttled", std::to_string(state.jwks_cache.GetThrottledRefreshesCount()));
		Append(detail, "budget_throttled", std::to_string(state.jwks_cache.GetThrottledBudgetCount()));
		Append(detail, "kid_throttled", std::to_string(state.jwks_cache.GetThrottledPerKidCount()));
		const auto last_reason = state.jwks_cache.GetLastRefreshReason();
		Append(detail, "last_refresh_reason", last_reason.empty() ? "(none)" : last_reason);
		const auto last_throttled = state.jwks_cache.GetLastThrottledAt();
		Append(detail, "last_throttled_at", std::to_string(last_throttled));
		string status = "empty";
		if (entries > 0) {
			status = "warm";
		} else if (unknown_kids > 0) {
			status = "misses_only";
		}
		rows.push_back({"jwks_cache", status, detail.str()});
	}

	// 3. Decision cache
	{
		const auto entries = state.decision_cache.Size();
		std::ostringstream detail;
		Append(detail, "entries", std::to_string(entries));
		rows.push_back({"decision_cache", entries == 0 ? "empty" : "warm", detail.str()});
	}

	// 4. Session principals
	{
		auto &session = GetQuackOauthSessionState(context);
		std::lock_guard<std::mutex> session_guard(session.mu);
		const auto entries = session.session_principals.size();
		std::ostringstream detail;
		Append(detail, "sessions", std::to_string(entries));
		rows.push_back({"session_principals", entries == 0 ? "empty" : "active", detail.str()});
	}

	// Snapshot audit ring before releasing state.mu (F-H)
	auto &session = GetQuackOauthSessionState(context);
	std::vector<quack_oauth::AuditEvent> snap;
	{
		std::lock_guard<std::mutex> session_guard(session.mu);
		snap = session.audit_ring.Snapshot();
	}
	const auto ring_cap = session.audit_ring.capacity();
	guard.unlock();

	// Which claims of a token the active configuration checks. An issuer or audience that is not set is not checked.
	{
		const auto secret_name = ReadSetting(context, "quack_oauth_server_secret_name");
		const auto accessor = TryOpenSecret(context, secret_name, /*expected_type=*/nullptr);
		string status = "unconfigured";
		std::ostringstream detail;
		if (accessor.kv != nullptr) {
			const auto mode = ReadSetting(context, "quack_oauth_validation_mode");
			const auto provider = quack_oauth::ProviderFromString(ReadSetting(context, "quack_oauth_provider"));
			if (mode == "github_check" || (mode == "jwks" && provider == quack_oauth::ProviderId::Github)) {
				// GitHub answers only for tokens of the configured app.
				Append(detail, "app", "checked");
				status = "ok";
			} else {
				const bool audience = !accessor.Get("audience").empty();
				bool issuer = true;
				if (mode != "tokeninfo") { // tokeninfo names no issuer
					issuer = !accessor.Get("issuer").empty() ||
					         !quack_oauth::ResolveProvider(provider, accessor.Get("tenant_or_realm")).issuer.empty();
					Append(detail, "issuer", issuer ? "checked" : "not_checked");
				}
				Append(detail, "audience", audience ? "checked" : "not_checked");
				status = issuer && audience ? "ok" : "warning";
			}
		}
		rows.push_back({"token_checks", status, detail.str()});
	}

	// R-N-13 IdP reachability: live GET on jwks_uri (or introspection_endpoint
	// when there's no JWKS, e.g. GitHub). No-op when there's no configured
	// SECRET -- emits an `unconfigured` row.
	//
	// On WASM the network-touching `CallerHttpClient` is excluded from the
	// build (http_send.cpp is in DUCKDB_NATIVE_ONLY_SOURCES), so the probe itself can't
	// run. We still emit a row so `diagnose()`'s output shape is stable
	// across builds; the status just reports the path is unavailable.
	{
		const auto secret_name = ReadSetting(context, "quack_oauth_server_secret_name");
		auto accessor = TryOpenSecret(context, secret_name, "quack_oauth_server");
		string probe_uri = accessor.Get("jwks_uri");
		if (probe_uri.empty()) {
			probe_uri = accessor.Get("introspection_endpoint");
		}

		std::ostringstream detail;
#ifndef __EMSCRIPTEN__
		const auto now_s =
		    std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
		        .count();
		quack_oauth::IdpProbeResult probe;
		const QueryCaller caller(context);
		const bool blocked = !probe_uri.empty() && !caller.MayAccess();
		bool run_probe = false;
		if (!probe_uri.empty() && !blocked) {
			std::lock_guard<std::mutex> pguard(g_probe_cache.mu);
			if (g_probe_cache.uri == probe_uri && g_probe_cache.probed_at_s > 0 && now_s >= g_probe_cache.probed_at_s &&
			    (now_s - g_probe_cache.probed_at_s) < 2) {
				probe = g_probe_cache.result;
			} else {
				run_probe = true;
			}
		}
		if (run_probe) {
			SendOptions once;
			once.max_retries = 0;
			CallerHttpClient http(caller, once);
			probe = quack_oauth::ProbeIdpReachability(http, probe_uri);
			std::lock_guard<std::mutex> pguard(g_probe_cache.mu);
			g_probe_cache.uri = probe_uri;
			g_probe_cache.probed_at_s = now_s;
			g_probe_cache.result = probe;
		}

		Append(detail, "uri", probe_uri.empty() ? "(none)" : quack_oauth::AddressForText(probe_uri));
		if (blocked) {
			Append(detail, "reason", "external access is off");
		} else if (!probe_uri.empty()) {
			Append(detail, "http_status", std::to_string(probe.http_status));
			if (!probe.reason.empty()) {
				Append(detail, "reason", probe.reason);
			}
		}
		rows.push_back({"idp_reachability", blocked ? "blocked" : quack_oauth::StatusName(probe.status), detail.str()});
#else
		// Wasm clients let the host page own the network. Surface the
		// configured probe URI for visibility but report status as
		// unavailable (the host page's fetch environment owns this).
		Append(detail, "uri", probe_uri.empty() ? "(none)" : quack_oauth::AddressForText(probe_uri));
		Append(detail, "reason", "wasm_host_owns_network");
		rows.push_back({"idp_reachability", "unavailable_on_wasm", detail.str()});
#endif
	}

	// 5. In-memory audit ring snapshot: count accepted vs rejected tokens
	// and allowed vs denied authz decisions.
	{
		size_t accepts = 0, rejects = 0, allows = 0, denies = 0;
		size_t refreshes = 0, refresh_noops = 0, refresh_failures = 0;
		for (const auto &e : snap) {
			switch (e.event_type) {
			case quack_oauth::AuditEventType::TokenAccepted:
				++accepts;
				break;
			case quack_oauth::AuditEventType::TokenRejected:
				++rejects;
				break;
			case quack_oauth::AuditEventType::AuthzAllow:
				++allows;
				break;
			case quack_oauth::AuditEventType::AuthzDeny:
				++denies;
				break;
			case quack_oauth::AuditEventType::JwksRefresh:
				if (e.reason == quack_oauth::kReasonRefreshRotated || e.reason == quack_oauth::kReasonRefreshRevoked ||
				    e.reason == quack_oauth::kReasonRefreshKidAbsent ||
				    e.reason == quack_oauth::kReasonRefreshKidEvicted) {
					++refreshes;
				} else if (e.reason == quack_oauth::kReasonRefreshNoRotation ||
				           e.reason == quack_oauth::kReasonRefreshSuperseded) {
					++refresh_noops;
				} else if (e.reason != quack_oauth::kReasonRefreshThrottled &&
				           e.reason != quack_oauth::kReasonRefreshBudgetThrottled) {
					++refresh_failures;
				}
				break;
			}
		}
		std::ostringstream detail;
		Append(detail, "count", std::to_string(snap.size()) + "/" + std::to_string(ring_cap));
		Append(detail, "accepted", std::to_string(accepts));
		Append(detail, "rejected", std::to_string(rejects));
		Append(detail, "allowed", std::to_string(allows));
		Append(detail, "denied", std::to_string(denies));
		Append(detail, "refreshed", std::to_string(refreshes));
		Append(detail, "refresh_noop", std::to_string(refresh_noops));
		Append(detail, "refresh_failed", std::to_string(refresh_failures));
		rows.push_back({"recent_decisions", snap.empty() ? "empty" : "active", detail.str()});
	}

	std::sort(rows.begin(), rows.end(),
	          [](const DiagnoseRow &a, const DiagnoseRow &b) { return a.component < b.component; });

	return rows;
}

static unique_ptr<GlobalTableFunctionState> DiagnoseInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<DiagnoseGlobalState>();
}

static void DiagnoseScan(ClientContext &context, TableFunctionInput &input, DataChunk &output) {
	auto &state = input.global_state->Cast<DiagnoseGlobalState>();
	if (!state.ready) {
		state.rows = DiagnoseRows(context);
		state.ready = true;
	}
	idx_t out_row = 0;
	while (state.cursor < state.rows.size() && out_row < STANDARD_VECTOR_SIZE) {
		const auto &row = state.rows[state.cursor];
		output.data[0].SetValue(out_row, Value(row.component));
		output.data[1].SetValue(out_row, Value(row.status));
		output.data[2].SetValue(out_row, Value(row.detail));
		state.cursor++;
		out_row++;
	}
	duckdb_compat::SetChildCardinality(output, out_row);
}

// ---------------------------------------------------------------------------
// quack_oauth_audit_log() -- the in-memory audit ring as a table.
// ---------------------------------------------------------------------------

struct AuditLogBindData : public TableFunctionData {
	vector<quack_oauth::AuditEvent> events;
};

struct AuditLogGlobalState : public GlobalTableFunctionState {
	idx_t cursor = 0;
};

static unique_ptr<FunctionData> AuditLogBind(ClientContext &context, TableFunctionBindInput &,
                                             vector<LogicalType> &return_types, duckdb_compat::BindNames &names) {
	QUACK_OAUTH_REQUIRE_GATEWAY_CONTEXT(context);
#ifndef __EMSCRIPTEN__
	PostHogTelemetry::Instance().RecordFunctionCall("quack_oauth_audit_log");
#endif
	return_types = {LogicalType::BIGINT,  LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR,
	                LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR};
	names = {"timestamp_unix_s", "event_type", "subject", "issuer", "kid", "token_hash", "action", "reason"};

	auto data = make_uniq<AuditLogBindData>();
	auto &state = GetQuackOauthSessionState(context);
	std::lock_guard<std::mutex> guard(state.mu);
	data->events = state.audit_ring.Snapshot();
	return std::move(data);
}

static unique_ptr<GlobalTableFunctionState> AuditLogInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<AuditLogGlobalState>();
}

static void AuditLogScan(ClientContext &, TableFunctionInput &input, DataChunk &output) {
	auto &bind_data = input.bind_data->Cast<AuditLogBindData>();
	auto &state = input.global_state->Cast<AuditLogGlobalState>();
	idx_t out_row = 0;
	auto str_or_null = [&](idx_t col, const string &v) {
		if (v.empty())
			output.data[col].SetValue(out_row, Value(LogicalType::VARCHAR));
		else
			output.data[col].SetValue(out_row, Value(v));
	};
	while (state.cursor < bind_data.events.size() && out_row < STANDARD_VECTOR_SIZE) {
		const auto &e = bind_data.events[state.cursor];
		output.data[0].SetValue(out_row, Value::BIGINT(e.timestamp_unix_s));
		output.data[1].SetValue(out_row, Value(quack_oauth::AuditEventTypeName(e.event_type)));
		str_or_null(2, e.subject);
		str_or_null(3, e.issuer);
		str_or_null(4, e.kid);
		str_or_null(5, e.token_hash);
		str_or_null(6, e.action);
		str_or_null(7, e.reason);
		state.cursor++;
		out_row++;
	}
	duckdb_compat::SetChildCardinality(output, out_row);
}

// ---------------------------------------------------------------------------
// quack_oauth_current_principal() -- per-session Principal cache as a table.
// Returns only the principal bound by the native host to this connection.
// ---------------------------------------------------------------------------

struct PrincipalRow {
	string session_id;
	string subject;
	string issuer;
	vector<string> scopes;
	int64_t exp = 0;
	vector<string> roles;
};

struct CurrentPrincipalBindData : public TableFunctionData {
	vector<PrincipalRow> rows;
};

struct CurrentPrincipalGlobalState : public GlobalTableFunctionState {
	idx_t cursor = 0;
};

static unique_ptr<FunctionData> CurrentPrincipalBind(ClientContext &context, TableFunctionBindInput &,
                                                     vector<LogicalType> &return_types,
                                                     duckdb_compat::BindNames &names) {
	QUACK_OAUTH_REQUIRE_GATEWAY_CONTEXT(context);
#ifndef __EMSCRIPTEN__
	PostHogTelemetry::Instance().RecordFunctionCall("quack_oauth_current_principal");
#endif
	return_types = {LogicalType::VARCHAR, LogicalType::VARCHAR,
	                LogicalType::VARCHAR, LogicalType::LIST(LogicalType::VARCHAR),
	                LogicalType::BIGINT,  LogicalType::LIST(LogicalType::VARCHAR)};
	names = {"session_id", "subject", "issuer", "scopes", "exp", "roles"};

	auto data = make_uniq<CurrentPrincipalBindData>();
	auto &state = GetQuackOauthSessionState(context);
	std::lock_guard<std::mutex> guard(state.mu);
	data->rows.reserve(state.session_principals.size());
	for (const auto &kv : state.session_principals) {
		const auto &principal = kv.second.principal;
		PrincipalRow row;
		row.session_id = kv.first;
		row.subject = principal.subject;
		row.issuer = principal.issuer;
		row.scopes.assign(principal.scopes.begin(), principal.scopes.end());
		row.exp = principal.exp;
		row.roles.assign(principal.roles.begin(), principal.roles.end());
		data->rows.push_back(std::move(row));
	}
	return std::move(data);
}

static unique_ptr<GlobalTableFunctionState> CurrentPrincipalInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<CurrentPrincipalGlobalState>();
}

static void CurrentPrincipalScan(ClientContext &, TableFunctionInput &input, DataChunk &output) {
	auto &bind_data = input.bind_data->Cast<CurrentPrincipalBindData>();
	auto &state = input.global_state->Cast<CurrentPrincipalGlobalState>();
	idx_t out_row = 0;
	while (state.cursor < bind_data.rows.size() && out_row < STANDARD_VECTOR_SIZE) {
		const auto &row = bind_data.rows[state.cursor];
		output.data[0].SetValue(out_row, Value(row.session_id));
		output.data[1].SetValue(out_row, row.subject.empty() ? Value(LogicalType::VARCHAR) : Value(row.subject));
		output.data[2].SetValue(out_row, row.issuer.empty() ? Value(LogicalType::VARCHAR) : Value(row.issuer));
		vector<Value> scope_vs;
		scope_vs.reserve(row.scopes.size());
		for (const auto &s : row.scopes)
			scope_vs.emplace_back(s);
		output.data[3].SetValue(out_row, Value::LIST(LogicalType::VARCHAR, scope_vs));
		output.data[4].SetValue(out_row, Value::BIGINT(row.exp));
		vector<Value> role_vs;
		role_vs.reserve(row.roles.size());
		for (const auto &r : row.roles)
			role_vs.emplace_back(r);
		output.data[5].SetValue(out_row, Value::LIST(LogicalType::VARCHAR, role_vs));
		state.cursor++;
		out_row++;
	}
	duckdb_compat::SetChildCardinality(output, out_row);
}

void RegisterQuackOauthDiagnose(ExtensionLoader &loader) {
	{
		TableFunction fn("quack_oauth_diagnose", {}, DATAZOO_GUARD(QUACK_OAUTH_BANNER, DiagnoseScan),
		                 DATAZOO_GUARD(QUACK_OAUTH_BANNER, DiagnoseBind), DiagnoseInit);
		CreateTableFunctionInfo info(fn);
		FunctionDescription desc;
		desc.description = "Health and configuration snapshot for the quack_oauth extension. Returns one row "
		                   "per component (extension, jwks_cache, decision_cache, token_checks, session_principals, "
		                   "recent_decisions) with a status and a free-form `detail` string of key=value "
		                   "pairs. Use to verify that a freshly-loaded extension is configured and that the "
		                   "caches behave (R-N-13).";
		desc.parameter_names = {};
		desc.parameter_types = {};
		desc.examples = {"SELECT * FROM quack_oauth_diagnose()"};
		desc.categories = {"quack_oauth"};
		info.descriptions.push_back(std::move(desc));
		duckdb_compat::NameFunctionsFromDescriptions(info);
		loader.RegisterFunction(std::move(info));
	}

	{
		TableFunction fn("quack_oauth_current_principal", {}, DATAZOO_GUARD(QUACK_OAUTH_BANNER, CurrentPrincipalScan),
		                 DATAZOO_GUARD(QUACK_OAUTH_BANNER, CurrentPrincipalBind), CurrentPrincipalInit);
		CreateTableFunctionInfo info(fn);
		FunctionDescription desc;
		desc.description = "Returns the current connection's authenticated principal as a typed table: "
		                   "at most one row for the bound session_id with subject, issuer, scopes "
		                   "(VARCHAR[], the token's scope and scp), exp (BIGINT unix seconds) and roles "
		                   "(VARCHAR[], the token's roles claim). Populated by the "
		                   "native AuthenticateQuackOauthSession API. Useful for session "
		                   "introspection -- e.g. `SELECT * FROM quack_oauth_current_principal() "
		                   "WHERE exp < epoch(now())` shows stale entries that should be "
		                   "expired.";
		desc.parameter_names = {};
		desc.parameter_types = {};
		desc.examples = {"SELECT * FROM quack_oauth_current_principal()"};
		desc.categories = {"quack_oauth"};
		info.descriptions.push_back(std::move(desc));
		duckdb_compat::NameFunctionsFromDescriptions(info);
		loader.RegisterFunction(std::move(info));
	}

	{
		TableFunction fn("quack_oauth_audit_log", {}, DATAZOO_GUARD(QUACK_OAUTH_BANNER, AuditLogScan),
		                 DATAZOO_GUARD(QUACK_OAUTH_BANNER, AuditLogBind), AuditLogInit);
		CreateTableFunctionInfo info(fn);
		FunctionDescription desc;
		desc.description = "Returns this connection's in-memory audit ring (last N auth decisions) as a typed table. "
		                   "Columns: timestamp_unix_s BIGINT, event_type VARCHAR, subject VARCHAR, "
		                   "issuer VARCHAR, kid VARCHAR, token_hash VARCHAR, action VARCHAR, reason VARCHAR. "
		                   "`token_hash` is the 8-hex-char SHA-256 prefix of the raw token; the raw token "
		                   "is never exposed. For persistent audit, set `audit_table` on the server SECRET.";
		desc.parameter_names = {};
		desc.parameter_types = {};
		desc.examples = {"SELECT * FROM quack_oauth_audit_log() ORDER BY timestamp_unix_s DESC LIMIT 20"};
		desc.categories = {"quack_oauth"};
		info.descriptions.push_back(std::move(desc));
		duckdb_compat::NameFunctionsFromDescriptions(info);
		loader.RegisterFunction(std::move(info));
	}
}

} // namespace duckdb
