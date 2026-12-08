#include "server_callback.hpp"

#include <chrono>
#include <mutex>
#include <thread>
#include <unordered_map>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include "duckdb/common/exception.hpp"
#include "duckdb/common/types/data_chunk.hpp"
#include "duckdb/common/types/vector.hpp"
#include "duckdb/execution/expression_executor_state.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/client_context_state.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/parser/parsed_data/create_scalar_function_info.hpp"

#include "http_client_duckdb.hpp"
#include "jwks_cache.hpp"
#include "jwt_parse.hpp"
#include "jwt_verify.hpp"
#include "retry_http_client.hpp"
#include "secure_scrub.hpp"
#include "server_sql_guard.hpp"
#include "test_hooks.hpp"
#include "validator.hpp"

namespace duckdb {

using quack_oauth::GwError;
using quack_oauth::GwErrorText;

namespace {

constexpr const char *kHostContextKey = "gw_host_context";
constexpr const char *kQuackSessionKey = "quack_session"; // QuackSessionState::KEY in quack 3bc63c0
constexpr int64_t kJwksMinRefreshS = 30;

struct GatewayHostContext : public ClientContextState {};

struct IssuerRuntime {
	QuackOauthIssuer config;
	quack_oauth::JwksCache jwks {kJwksMinRefreshS};
	std::mutex mu;
};

[[noreturn]] void Deny(GwError error, const string &detail = string()) {
	throw InvalidInputException(GwErrorText(error, detail));
}

bool ConstantTimeEquals(const string &a, const string &b) {
	// Compare over the longer length so the time does not depend on where the inputs differ.
	auto n = std::max(a.size(), b.size());
	unsigned char diff = static_cast<unsigned char>(a.size() != b.size());
	for (size_t i = 0; i < n; i++) {
		unsigned char x = i < a.size() ? static_cast<unsigned char>(a[i]) : 0;
		unsigned char y = i < b.size() ? static_cast<unsigned char>(b[i]) : 0;
		diff |= static_cast<unsigned char>(x ^ y);
	}
	return diff == 0;
}

string HexEncode(const unsigned char *data, size_t len) {
	static const char *digits = "0123456789abcdef";
	string out;
	out.reserve(len * 2);
	for (size_t i = 0; i < len; i++) {
		out.push_back(digits[data[i] >> 4]);
		out.push_back(digits[data[i] & 0xF]);
	}
	return out;
}

std::mutex &StatesMutex() {
	static std::mutex mu;
	return mu;
}

std::unordered_map<const DatabaseInstance *, weak_ptr<QuackOauthServerState>> &States() {
	static std::unordered_map<const DatabaseInstance *, weak_ptr<QuackOauthServerState>> states;
	return states;
}

const std::vector<std::string> &AllowedAlgorithms() {
	// I2: RS256/384/512 and ES256/384. `none`, HS* and EdDSA are refused.
	static const std::vector<std::string> algs = {"RS256", "RS384", "RS512", "ES256", "ES384"};
	return algs;
}

} // namespace

class QuackOauthServerState {
public:
	QuackOauthServerState(QuackOauthServerConfig config_p, const string &token)
	    : config(std::move(config_p)), server_token(token),
	      registry(quack_oauth::RegistryLimits {config.max_sessions, config.max_sessions_per_principal}) {
	}
	~QuackOauthServerState() {
		quack_oauth::SecureScrub(server_token);
		quack_oauth::SecureScrub(config.audit_key);
	}

	QuackOauthServerConfig config;
	string server_token;
	quack_oauth::SessionRegistry registry;
	vector<unique_ptr<IssuerRuntime>> issuers;
	std::mutex wake_mu;
	std::function<void()> wakeup;
};

int64_t QuackOauthNowMs() {
	return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
	    .count();
}

int64_t QuackOauthNowS() {
	return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

shared_ptr<QuackOauthServerState> ConfigureQuackOauthServer(DatabaseInstance &db, QuackOauthServerConfig config,
                                                            const string &server_token) {
	if (server_token.size() < 32) {
		throw InvalidInputException("quack_oauth: the server token must be at least 32 characters");
	}
	if (config.issuers.empty()) {
		throw InvalidInputException("quack_oauth: server-callback mode needs at least one issuer");
	}
	for (auto &issuer : config.issuers) {
		if (issuer.issuer.empty() || issuer.audience.empty() || issuer.jwks_uri.empty()) {
			throw InvalidInputException("quack_oauth: every issuer needs issuer, audience and jwks_uri");
		}
	}
	if (config.max_sessions == 0 || config.max_sessions_per_principal == 0) {
		throw InvalidInputException("quack_oauth: max_sessions and max_sessions_per_principal must be positive");
	}
	config.clock_skew_s = std::max<int64_t>(0, std::min<int64_t>(60, config.clock_skew_s));
	if (config.sweep_interval_ms <= 0) {
		config.sweep_interval_ms = 1000;
	}
	if (config.audit_key.empty()) {
		unsigned char key[32];
		if (RAND_bytes(key, sizeof(key)) != 1) {
			throw InternalException("quack_oauth: no randomness for the audit key");
		}
		config.audit_key.assign(reinterpret_cast<const char *>(key), sizeof(key));
		OPENSSL_cleanse(key, sizeof(key));
	}
	quack_oauth::SetGwLoginCommand(config.login_command);
	auto state = make_shared_ptr<QuackOauthServerState>(std::move(config), server_token);
	for (auto &issuer : state->config.issuers) {
		auto runtime = make_uniq<IssuerRuntime>();
		runtime->config = issuer;
		state->issuers.push_back(std::move(runtime));
	}
	std::lock_guard<std::mutex> guard(StatesMutex());
	States()[&db] = state;
	return state;
}

shared_ptr<QuackOauthServerState> GetQuackOauthServer(DatabaseInstance &db) {
	std::lock_guard<std::mutex> guard(StatesMutex());
	auto it = States().find(&db);
	if (it == States().end()) {
		return nullptr;
	}
	auto state = it->second.lock();
	if (!state) {
		States().erase(it);
	}
	return state;
}

quack_oauth::SessionRegistry &QuackOauthRegistry(QuackOauthServerState &state) {
	return state.registry;
}

const QuackOauthServerConfig &QuackOauthConfig(QuackOauthServerState &state) {
	return state.config;
}

string QuackOauthSessionHmac(QuackOauthServerState &state, const string &connection_id) {
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int len = 0;
	HMAC(EVP_sha256(), state.config.audit_key.data(), static_cast<int>(state.config.audit_key.size()),
	     reinterpret_cast<const unsigned char *>(connection_id.data()), connection_id.size(), digest, &len);
	return HexEncode(digest, len);
}

void QuackOauthAudit(QuackOauthServerState &state, QuackOauthAuditRecord record, const string &connection_id) {
	if (!state.config.audit_sink) {
		return;
	}
	record.ts_s = QuackOauthNowS();
	record.key_id = state.config.audit_key_id;
	if (!connection_id.empty()) {
		record.session_hmac = QuackOauthSessionHmac(state, connection_id);
	}
	try {
		state.config.audit_sink(record);
	} catch (...) {
		// an audit sink failure must not change an authentication decision
	}
}

void QuackOauthSetWakeup(QuackOauthServerState &state, std::function<void()> wakeup) {
	std::lock_guard<std::mutex> guard(state.wake_mu);
	state.wakeup = std::move(wakeup);
}

void QuackOauthRequestSweep(QuackOauthServerState &state) {
	std::function<void()> wakeup;
	{
		std::lock_guard<std::mutex> guard(state.wake_mu);
		wakeup = state.wakeup;
	}
	if (wakeup) {
		wakeup();
	}
}

void MarkGatewayHostContext(ClientContext &context) {
	context.registered_state->GetOrCreate<GatewayHostContext>(kHostContextKey);
}

bool IsGatewayHostContext(ClientContext &context) {
	return context.registered_state->Get<ClientContextState>(kHostContextKey) != nullptr;
}

bool HasQuackSession(ClientContext &context) {
	return context.registered_state->Get<ClientContextState>(kQuackSessionKey) != nullptr;
}

namespace {

void AuditDenied(QuackOauthServerState &state, const char *event, GwError error, const string &principal,
                 const string &connection_id, const string &detail = string()) {
	QuackOauthAuditRecord record;
	record.event = event;
	record.error_id = quack_oauth::GwErrorId(error);
	record.code = quack_oauth::GwErrorCode(error);
	record.principal = principal;
	record.detail = detail;
	QuackOauthAudit(state, std::move(record), connection_id);
}

[[noreturn]] void DenyAuthn(QuackOauthServerState &state, GwError error, const string &principal,
                            const string &connection_id, const string &detail = string()) {
	AuditDenied(state, "authn_denied", error, principal, connection_id, detail);
	Deny(error);
}

IssuerRuntime *FindIssuer(QuackOauthServerState &state, const string &iss) {
	for (auto &issuer : state.issuers) {
		if (issuer->config.issuer == iss) {
			return issuer.get();
		}
	}
	return nullptr;
}

GwError MapVerifyResult(quack_oauth::VerifyResult r) {
	switch (r) {
	case quack_oauth::VerifyResult::Expired:
		return GwError::A003;
	case quack_oauth::VerifyResult::NotYetValid:
		return GwError::A014;
	case quack_oauth::VerifyResult::WrongAudience:
		return GwError::A004;
	case quack_oauth::VerifyResult::JwksFetchFailed:
	case quack_oauth::VerifyResult::JwksThrottled:
		return GwError::A015;
	default:
		return GwError::A002;
	}
}

quack_oauth::VerifyResult VerifyWithIssuer(QuackOauthServerState &state, IssuerRuntime &issuer, const string &token,
                                           int64_t now_s) {
	quack_oauth::VerifyOptions opts;
	opts.expected_issuer = issuer.config.issuer;
	opts.expected_audience = issuer.config.audience;
	opts.clock_skew_s = state.config.clock_skew_s;
	opts.now_s = now_s;
	opts.allowed_algorithms = AllowedAlgorithms();
	// The issuer lock is held across a JWKS fetch on purpose: concurrent first connects then wait for
	// the one fetch and use its keys, instead of hitting the cache's refresh throttle (GW-A015).
	DuckdbHttpClient base_http;
	std::lock_guard<std::mutex> guard(issuer.mu);
	quack_oauth::RetryingHttpClient http(base_http, 1, std::chrono::milliseconds(500));
	quack_oauth::ValidateContext vctx {http, issuer.jwks, issuer.config.jwks_uri};
	return quack_oauth::ValidateToken(token, opts, vctx);
}

// I2. Returns normally only after a successful bind; every other path throws a coded error.
void Authenticate(QuackOauthServerState &state, const string &connection_id, const string &auth,
                  const string &server_token) {
	if (!ConstantTimeEquals(server_token, state.server_token)) {
		AuditDenied(state, "security", GwError::A010, string(), connection_id, "server token mismatch at authn");
		Deny(GwError::A010);
	}
	string bearer(quack_oauth::StripBearerPrefix(auth));
	if (bearer.empty()) {
		DenyAuthn(state, GwError::A001, string(), connection_id);
	}
	auto parsed = quack_oauth::ParseJwt(bearer);
	if (!parsed || parsed->subject.empty() || parsed->issuer.empty()) {
		quack_oauth::SecureScrub(bearer);
		DenyAuthn(state, GwError::A002, string(), connection_id, "malformed token");
	}
	if (!quack_oauth::IsAlgorithmAllowed(parsed->alg, AllowedAlgorithms())) {
		quack_oauth::SecureScrub(bearer);
		DenyAuthn(state, GwError::A002, string(), connection_id, "algorithm not allowed");
	}
	auto issuer = FindIssuer(state, parsed->issuer);
	if (!issuer) {
		quack_oauth::SecureScrub(bearer);
		DenyAuthn(state, GwError::A002, string(), connection_id, "issuer not trusted");
	}
	if (parsed->exp == 0) {
		quack_oauth::SecureScrub(bearer);
		DenyAuthn(state, GwError::A002, string(), connection_id, "token has no exp");
	}
	const string principal = parsed->issuer + "#" + parsed->subject;

	QUACK_OAUTH_PAUSE("authn.before_reserve");
	auto reserved = state.registry.Reserve(connection_id, principal, QuackOauthNowMs());
	if (reserved != quack_oauth::ReserveStatus::Ok) {
		quack_oauth::SecureScrub(bearer);
		if (reserved == quack_oauth::ReserveStatus::Duplicate) {
			DenyAuthn(state, GwError::A012, principal, connection_id, "connection id already registered");
		}
		DenyAuthn(state, GwError::A009, principal, connection_id,
		          reserved == quack_oauth::ReserveStatus::GlobalCap ? "max_sessions" : "max_sessions_per_principal");
	}
	QUACK_OAUTH_PAUSE("authn.after_reserve");
	try {
		const auto now_s = QuackOauthNowS();
		auto outcome = VerifyWithIssuer(state, *issuer, bearer, now_s);
		quack_oauth::SecureScrub(bearer);
		if (outcome != quack_oauth::VerifyResult::Ok) {
			DenyAuthn(state, MapVerifyResult(outcome), principal, connection_id);
		}
		if (parsed->exp <= now_s) {
			// exp is enforced without skew, so a session never starts already expired
			DenyAuthn(state, GwError::A003, principal, connection_id);
		}
		auto revoked_at = state.registry.RevokedAt(principal);
		if (revoked_at != 0 && parsed->iat <= revoked_at) {
			DenyAuthn(state, GwError::A008, principal, connection_id, "token issued before a revocation");
		}
		quack_oauth::SessionEntry verified;
		verified.principal = principal;
		verified.issuer = parsed->issuer;
		verified.subject = parsed->subject;
		verified.exp_s = parsed->exp;
		verified.roles = parsed->roles;
		for (auto &scope : parsed->scp) {
			verified.roles.push_back(scope);
		}
		if (state.registry.Bind(connection_id, verified, QuackOauthNowMs()) != quack_oauth::BindStatus::Ok) {
			DenyAuthn(state, GwError::A012, principal, connection_id, "reservation was reaped before the bind");
		}
	} catch (...) {
		quack_oauth::SecureScrub(bearer);
		// only a reservation that never got bound is ours to drop
		state.registry.RemoveIfPending(connection_id);
		throw;
	}
	QUACK_OAUTH_PAUSE("authn.after_bind");
	QuackOauthAuditRecord ok;
	ok.event = "authn_ok";
	ok.principal = principal;
	QuackOauthAudit(state, std::move(ok), connection_id);
}

string Authorize(QuackOauthServerState &state, const string &connection_id, const string &sql) {
	quack_oauth::SessionEntry entry;
	auto status = state.registry.Touch(connection_id, QuackOauthNowS(), QuackOauthNowMs(), &entry);
	switch (status) {
	case quack_oauth::LookupStatus::Ok:
		break;
	case quack_oauth::LookupStatus::Expired:
		AuditDenied(state, "authz_denied", GwError::A003, string(), connection_id);
		QuackOauthRequestSweep(state);
		Deny(GwError::A003);
	default:
		AuditDenied(state, "authz_denied", GwError::A012, string(), connection_id);
		Deny(GwError::A012);
	}
	auto verdict = quack_oauth::CheckDenyByKind(sql);
	if (!verdict.allowed) {
		AuditDenied(state, "authz_denied", verdict.error, entry.principal, connection_id, verdict.detail);
		Deny(verdict.error, string());
	}
	QUACK_OAUTH_PAUSE("authz.before_return");
	return sql;
}

shared_ptr<QuackOauthServerState> RequireCallbackContext(ClientContext &context, const char *which) {
	// I2/I4: a context quack created for a client session never runs a callback. Checked before
	// anything else, so a client call never learns whether a token or id was valid.
	if (HasQuackSession(context)) {
		Deny(GwError::A011, string("the ") + which + " callback is called by quack only");
	}
	auto state = GetQuackOauthServer(*context.db);
	if (!state) {
		Deny(GwError::A020, "server-callback mode is not configured on this database");
	}
	return state;
}

void ServerAuthenticateFun(DataChunk &args, ExpressionState &expr_state, Vector &result) {
	auto &context = expr_state.GetContext();
	auto state = RequireCallbackContext(context, "authentication");
	for (idx_t row = 0; row < args.size(); row++) {
		auto id = args.GetValue(0, row);
		auto auth = args.GetValue(1, row);
		auto token = args.GetValue(2, row);
		if (id.IsNull() || token.IsNull()) {
			Deny(GwError::A010);
		}
		Authenticate(*state, id.GetValue<string>(), auth.IsNull() ? string() : auth.GetValue<string>(),
		             token.GetValue<string>());
		result.SetValue(row, Value::BOOLEAN(true));
	}
}

void ServerAuthorizeFun(DataChunk &args, ExpressionState &expr_state, Vector &result) {
	auto &context = expr_state.GetContext();
	auto state = RequireCallbackContext(context, "authorization");
	for (idx_t row = 0; row < args.size(); row++) {
		auto id = args.GetValue(0, row);
		auto sql = args.GetValue(1, row);
		if (id.IsNull() || sql.IsNull()) {
			Deny(GwError::A012);
		}
		result.SetValue(row, Value(Authorize(*state, id.GetValue<string>(), sql.GetValue<string>())));
	}
}

} // namespace

#ifdef QUACK_OAUTH_TEST_HOOKS
bool QuackOauthTestTokenAppearsIn(QuackOauthServerState &state, const string &text) {
	return !state.server_token.empty() && text.find(state.server_token) != string::npos;
}
#endif

void RegisterQuackOauthServerCallbacks(ExtensionLoader &loader) {
	ScalarFunction authn("quack_oauth_server_authenticate",
	                     {LogicalType::VARCHAR, LogicalType::VARCHAR, LogicalType::VARCHAR}, LogicalType::BOOLEAN,
	                     ServerAuthenticateFun);
	authn.SetVolatile();
	authn.SetNullHandling(FunctionNullHandling::SPECIAL_HANDLING);
	// Denials throw. DuckDB 2.0 invalidates the whole database when a non-fallible function throws.
	authn.SetFallible();
	loader.RegisterFunction(authn);

	ScalarFunction authz("quack_oauth_server_authorize", {LogicalType::VARCHAR, LogicalType::VARCHAR},
	                     LogicalType::VARCHAR, ServerAuthorizeFun);
	authz.SetVolatile();
	authz.SetNullHandling(FunctionNullHandling::SPECIAL_HANDLING);
	authz.SetFallible();
	loader.RegisterFunction(authz);
}

} // namespace duckdb
