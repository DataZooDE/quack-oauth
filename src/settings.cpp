#include "settings.hpp"

#include <algorithm>
#include <atomic>
#include <mutex>

#include "duckdb/main/client_context.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/database.hpp"

#include "duckdb_compat.hpp"
#include "env_overrides.hpp"

#ifndef __EMSCRIPTEN__
#include "telemetry.hpp"
#endif

namespace duckdb {

#ifndef __EMSCRIPTEN__
// Telemetry opt-out + key override callbacks. Forward to the
// PostHogTelemetry singleton so a runtime `SET quack_oauth_telemetry_enabled
// = false` (or a redirected key) takes effect immediately. Pattern copied
// from ../erpl-web/src/erpl_web_extension.cpp:88-98.
static void OnTelemetryEnabled(ClientContext &, SetScope, Value &parameter) {
	PostHogTelemetry::Instance().SetEnabled(parameter.GetValue<bool>());
}

static void OnTelemetryKey(ClientContext &, SetScope, Value &parameter) {
	PostHogTelemetry::Instance().SetAPIKey(parameter.GetValue<std::string>());
}
#endif

bool ReadDatabaseSetting(ClientContext &context, const char *name, Value &out) {
	return duckdb_compat::TryGetContextSetting(*context.db, name, out) && !out.IsNull();
}

static std::atomic<int32_t> g_startup_min_refresh_s {30};
static std::once_flag g_startup_floor_once;

int32_t GetJwksMinRefreshFloor() {
	return g_startup_min_refresh_s.load(std::memory_order_relaxed);
}

// Settings that decide who gets in, or what is checked, hold for the whole database: SET SESSION and RESET SESSION
// are refused. SET without a scope means GLOBAL (the default scope of every setting here); DuckDB passes the scope as
// written, on both release lines. renew_skew_s (client side) and the telemetry settings are not part of a check.
static void RequireDatabaseScope(SetScope scope, const char *name) {
	if (scope == SetScope::SESSION) {
		throw InvalidInputException("%s is a global setting; use GLOBAL scope (e.g. SET GLOBAL ... / RESET GLOBAL ...)",
		                            name);
	}
}

static constexpr char kEnabled[] = "quack_oauth_enabled";
static constexpr char kValidationMode[] = "quack_oauth_validation_mode";
static constexpr char kProvider[] = "quack_oauth_provider";
static constexpr char kIntrospectCacheS[] = "quack_oauth_introspect_cache_s";
static constexpr int32_t kIntrospectCacheMaxS = 300; // so long a withdrawn token may still count
static constexpr char kPolicyDefault[] = "quack_oauth_policy_default";
static constexpr char kTrustPlaintext[] = "quack_oauth_trust_plaintext";
static constexpr char kServerSecretName[] = "quack_oauth_server_secret_name";

template <const char *NAME>
static void OnDatabaseSetting(ClientContext &, SetScope scope, Value &) {
	RequireDatabaseScope(scope, NAME);
}

static void OnJwksMinRefreshSeconds(ClientContext &, SetScope scope, Value &parameter) {
	RequireDatabaseScope(scope, "quack_oauth_jwks_min_refresh_s");
	if (parameter.IsNull()) {
		throw InvalidInputException("quack_oauth_jwks_min_refresh_s cannot be NULL");
	}
	const auto val = parameter.GetValue<int32_t>();
	if (val < 1) {
		throw InvalidInputException("quack_oauth_jwks_min_refresh_s must be at least 1 (got %d)", val);
	}
	if (val > 3600) {
		throw InvalidInputException("quack_oauth_jwks_min_refresh_s must be at most 3600 (got %d)", val);
	}
	const auto floor = g_startup_min_refresh_s.load(std::memory_order_relaxed);
	if (val < floor) {
		throw InvalidInputException(
		    "quack_oauth_jwks_min_refresh_s cannot be lowered below %d (got %d); the floor is set at startup via "
		    "QUACK_OAUTH_JWKS_MIN_REFRESH_S (restart with QUACK_OAUTH_JWKS_MIN_REFRESH_S=%d to lower it)",
		    floor, val, val);
	}
}

static void OnClockSkewSeconds(ClientContext &, SetScope scope, Value &parameter) {
	RequireDatabaseScope(scope, "quack_oauth_clock_skew_s");
	if (parameter.IsNull()) {
		throw InvalidInputException("quack_oauth_clock_skew_s cannot be NULL");
	}
	const auto val = parameter.GetValue<int32_t>();
	if (val < 0) {
		throw InvalidInputException("quack_oauth_clock_skew_s must be non-negative (got %d)", val);
	}
	if (val > 3600) {
		throw InvalidInputException("quack_oauth_clock_skew_s must be at most 3600 (got %d)", val);
	}
}

static void OnIntrospectCacheSeconds(ClientContext &, SetScope scope, Value &parameter) {
	RequireDatabaseScope(scope, kIntrospectCacheS);
	if (parameter.IsNull()) {
		throw InvalidInputException("quack_oauth_introspect_cache_s cannot be NULL");
	}
	const auto val = parameter.GetValue<int32_t>();
	if (val < 0) {
		throw InvalidInputException("quack_oauth_introspect_cache_s must be non-negative (got %d)", val);
	}
	if (val > kIntrospectCacheMaxS) {
		throw InvalidInputException("quack_oauth_introspect_cache_s must be at most %d (got %d)", kIntrospectCacheMaxS, val);
	}
}

// R-S-11(c) helpers: resolve each setting's default from the matching

// `QUACK_OAUTH_<UPPER>` environment variable when present. SET in SQL
// still overrides at runtime. SECRET-field overrides happen at SECRET
// read time, not here. Convention: setting `quack_oauth_validation_mode`
// → env var `QUACK_OAUTH_VALIDATION_MODE`.
static Value EnvStringDefault(const char *env_name, const char *fallback) {
	const auto v = quack_oauth::EnvString(env_name);
	return v.empty() ? Value(fallback) : Value(v);
}

static Value EnvBoolDefault(const char *env_name, bool fallback) {
	return Value::BOOLEAN(quack_oauth::EnvBoolOrDefault(env_name, fallback));
}

static Value EnvIntDefault(const char *env_name, int32_t fallback) {
	return Value::INTEGER(quack_oauth::EnvIntOrDefault(env_name, fallback));
}

// Server configuration is database-wide. Native hosts configure it before
// accepting sessions; per-session principals and audit records are separate
// ClientContext state and are never exposed through settings.
void RegisterQuackOauthSettings(DBConfig &config) {
	// R-S-1: master switch. Default false so LOAD is side-effect-free.
	config.AddExtensionOption(kEnabled, "Swap quack's auth callbacks for the OAuth implementation (R-S-1).",
	                          LogicalType::BOOLEAN, EnvBoolDefault("QUACK_OAUTH_ENABLED", false),
	                          OnDatabaseSetting<kEnabled>, SetScope::GLOBAL);

	// R-S-2: jwks (local JWT verification) vs introspect (RFC 7662) vs tokeninfo vs github_check.
	config.AddExtensionOption(
	    kValidationMode, "Token validation strategy: 'jwks', 'introspect', 'tokeninfo', or 'github_check' (R-S-2).",
	    LogicalType::VARCHAR, EnvStringDefault("QUACK_OAUTH_VALIDATION_MODE", "jwks"),
	    OnDatabaseSetting<kValidationMode>, SetScope::GLOBAL);

	// R-S-12: first-class provider selector (entra|google|keycloak|okta|github|generic).
	config.AddExtensionOption(kProvider, "First-class IdP preset: entra|google|keycloak|okta|github|generic (R-S-12).",
	                          LogicalType::VARCHAR, EnvStringDefault("QUACK_OAUTH_PROVIDER", "generic"),
	                          OnDatabaseSetting<kProvider>, SetScope::GLOBAL);

	// R-S-3: clock skew for JWT exp/nbf/iat checks.
	config.AddExtensionOption(
	    "quack_oauth_clock_skew_s", "Allowable clock skew (seconds) when verifying JWT exp/nbf/iat (R-S-3).",
	    LogicalType::INTEGER,
	    Value::INTEGER(std::clamp(quack_oauth::EnvIntOrDefault("QUACK_OAUTH_CLOCK_SKEW_S", 60), 0, 3600)),
	    OnClockSkewSeconds, SetScope::GLOBAL);

	// R-S-4: rate-limit per-kid JWKS refresh to guard against poll DoS.
	std::call_once(g_startup_floor_once, []() {
		const int32_t startup_raw = quack_oauth::EnvIntOrDefault("QUACK_OAUTH_JWKS_MIN_REFRESH_S", 30);
		const auto clamped_floor = std::clamp(startup_raw, 1, 3600);
		g_startup_min_refresh_s.store(clamped_floor, std::memory_order_relaxed);
	});
	const auto startup_floor = g_startup_min_refresh_s.load(std::memory_order_relaxed);
	config.AddExtensionOption("quack_oauth_jwks_min_refresh_s",
	                          "Minimum seconds between JWKS refreshes per kid (R-S-4). Must be between the startup "
	                          "floor and 3600.",
	                          LogicalType::INTEGER, Value::INTEGER(startup_floor), OnJwksMinRefreshSeconds,
	                          SetScope::GLOBAL);

	// R-S-5: cache RFC 7662 introspect results.
	config.AddExtensionOption(kIntrospectCacheS,
	                          "How long (0 to 300 seconds) a positive answer of the provider about a token counts in the "
	                          "modes introspect, tokeninfo and github_check, at most until the token ends (R-S-5).",
	                          LogicalType::INTEGER,
	                          Value::INTEGER(std::clamp(quack_oauth::EnvIntOrDefault("QUACK_OAUTH_INTROSPECT_CACHE_S", 30), 0,
	                                                    kIntrospectCacheMaxS)),
	                          OnIntrospectCacheSeconds, SetScope::GLOBAL);

	// R-C-2: client-side proactive renewal window.
	config.AddExtensionOption(
	    "quack_oauth_renew_skew_s", "Client refreshes the access token this many seconds before expires_at (R-C-2).",
	    LogicalType::INTEGER, EnvIntDefault("QUACK_OAUTH_RENEW_SKEW_S", 60), nullptr, SetScope::GLOBAL);

	// R-S-7: default decision when no policy_table rule matches. The rules
	// themselves live in a SQL table named per-resource-server via the
	// `policy_table` field on the quack_oauth_server SECRET; this setting
	// only controls the fallback when none of those rules fire. Default is
	// 'deny' to preserve fail-closed behaviour.
	config.AddExtensionOption(kPolicyDefault,
	                          "Default decision when no policy_table rule matches: 'allow' or 'deny' (R-S-7).",
	                          LogicalType::VARCHAR, EnvStringDefault("QUACK_OAUTH_POLICY_DEFAULT", "deny"),
	                          OnDatabaseSetting<kPolicyDefault>, SetScope::GLOBAL);

	// R-N-4: explicit operator opt-in to serving bearer tokens over plaintext.
	config.AddExtensionOption(kTrustPlaintext,
	                          "Allow LOAD with enabled=true even when no TLS terminator is detected (R-N-4).",
	                          LogicalType::BOOLEAN, EnvBoolDefault("QUACK_OAUTH_TRUST_PLAINTEXT", false),
	                          OnDatabaseSetting<kTrustPlaintext>, SetScope::GLOBAL);

	// Names the `quack_oauth_server` SECRET the validator reads issuer /
	// audience / jwks_uri from. Empty means `check_token` has no config and
	// will raise.
	config.AddExtensionOption(kServerSecretName, "Name of the quack_oauth_server SECRET that check_token reads.",
	                          LogicalType::VARCHAR, EnvStringDefault("QUACK_OAUTH_SERVER_SECRET_NAME", ""),
	                          OnDatabaseSetting<kServerSecretName>, SetScope::GLOBAL);

#ifndef __EMSCRIPTEN__
	// Anonymous usage telemetry (shared with ../erpl and ../erpl-web). Default
	// on. Two opt-out paths -- this setting AND the `DATAZOO_DISABLE_TELEMETRY`
	// env var checked inside posthog-telemetry's PostHogProcess(). See README
	// "Telemetry" section.
	config.AddExtensionOption("quack_oauth_telemetry_enabled",
	                          "Enable anonymous usage telemetry, see https://erpl.io/telemetry for details.",
	                          LogicalType::BOOLEAN, EnvBoolDefault("QUACK_OAUTH_TELEMETRY_ENABLED", true),
	                          OnTelemetryEnabled, SetScope::GLOBAL);
	config.AddExtensionOption(
	    "quack_oauth_telemetry_key", "PostHog API key for telemetry, see https://erpl.io/telemetry for details.",
	    LogicalType::VARCHAR,
	    EnvStringDefault("QUACK_OAUTH_TELEMETRY_KEY", "phc_t3wwRLtpyEmLHYaZCSszG0MqVr74J6wnCrj9D41zk2t"),
	    OnTelemetryKey, SetScope::GLOBAL);
#endif
}

} // namespace duckdb
