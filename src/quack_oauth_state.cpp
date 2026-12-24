#include "quack_oauth_state.hpp"

#include "duckdb/main/client_context.hpp"
#include "duckdb/main/database.hpp"
#include "env_overrides.hpp"
#include "settings.hpp"

namespace duckdb {

// R-S-4 default for JWKS rate-limit window.
static constexpr int64_t kDefaultMinRefreshSeconds = 30;
// Decision-cache caps (architecture section 5.2). The TTL is the one of
// quack_oauth_introspect_cache_s; per-token it is also capped at `exp - now` inside Store.
static constexpr std::size_t kDecisionCacheCapacity = 1000;
static constexpr int64_t kDecisionCacheDefaultTtlSeconds = 30;

QuackOauthState::QuackOauthState()
    : jwks_cache(quack_oauth::EnvIntOrDefault("QUACK_OAUTH_JWKS_MIN_REFRESH_S", kDefaultMinRefreshSeconds)),
      decision_cache(kDecisionCacheCapacity, kDecisionCacheDefaultTtlSeconds) {
}

QuackOauthState &GetQuackOauthState(ClientContext &context) {
	auto state = context.db->GetObjectCache().GetOrCreate<QuackOauthState>("quack_oauth_state");
	Value refresh, decision_ttl;
	const bool has_refresh = ReadDatabaseSetting(context, "quack_oauth_jwks_min_refresh_s", refresh);
	const bool has_ttl = ReadDatabaseSetting(context, "quack_oauth_introspect_cache_s", decision_ttl);
	std::lock_guard<std::mutex> guard(state->mu);
	if (has_refresh) {
		state->jwks_cache.SetMinRefreshSeconds(refresh.GetValue<int32_t>());
	}
	if (has_ttl) {
		state->decision_cache.SetTtlSeconds(decision_ttl.GetValue<int32_t>());
	}
	return *state;
}

QuackOauthSessionState &GetQuackOauthSessionState(ClientContext &context) {
	return *context.registered_state->GetOrCreate<QuackOauthSessionState>("quack_oauth_session");
}

} // namespace duckdb
