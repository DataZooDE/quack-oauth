#include "server_callback_internal.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <algorithm>
#include <unordered_map>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include "duckdb/common/string_util.hpp"
#include "duckdb/common/error_data.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/types/data_chunk.hpp"
#include "duckdb/common/types/vector.hpp"
#include "duckdb/execution/expression_executor_state.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/main/client_config.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/client_context_state.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/extension_callback_manager.hpp"
#include "duckdb/parser/parsed_data/create_scalar_function_info.hpp"

#include "http_send.hpp"
#include "jwks_cache.hpp"
#include "jwks_parse.hpp"
#include "jwt_parse.hpp"
#include "jwt_verify.hpp"
#include "plaintext_guard.hpp"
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
	bool is_static = false;
	vector<quack_oauth::Jwk> static_keys;
	// Guarded by mu. mu is never held across a network call (see SingleFlightJwksClient).
	quack_oauth::JwksCache jwks {kJwksMinRefreshS};
	std::mutex mu;
	bool fetching = false;            // a JWKS fetch for this issuer is running (mu released)
	std::condition_variable fetch_cv; // a fetch ended, or the host stops
};

vector<quack_oauth::Jwk> LoadStaticSigningKeys(const QuackOauthIssuer &issuer) {
	auto parsed = quack_oauth::ParseJwksJson(issuer.static_jwks_json);
	vector<quack_oauth::Jwk> usable;
	for (auto &k : parsed) {
		if ((k.use.empty() || k.use == "sig") && quack_oauth::IsUsableSigningKey(k)) {
			usable.push_back(std::move(k));
		}
	}
	if (usable.empty()) {
		throw InvalidInputException(string("quack_oauth: issuer ") + issuer.issuer +
		                            " static_jwks_json is malformed or contains no usable signing keys");
	}
	return usable;
}

[[noreturn]] void Deny(GwError error, const string &detail = string(), const string &fix = string()) {
	throw InvalidInputException(GwErrorText(error, detail, fix));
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

// F7: the state is anchored to its database by the info of the host's I4 planner extension, set
// once when the host installs the mode and never changed: finding it takes no process-wide lock.
struct QuackOauthServerAnchor : public PlannerExtensionInfo {
	explicit QuackOauthServerAnchor(weak_ptr<QuackOauthServerState> state_p) : state(std::move(state_p)) {
	}
	const weak_ptr<QuackOauthServerState> state;
};

// Serializes installs only (one per host start); never taken on a request or plan.
std::mutex &InstallMutex() {
	static std::mutex mu;
	return mu;
}

const std::vector<std::string> &AllowedAlgorithms() {
	// I2: RS256/384/512 and ES256/384. `none`, HS* and EdDSA are refused.
	static const std::vector<std::string> algs = {"RS256", "RS384", "RS512", "ES256", "ES384"};
	return algs;
}

} // namespace

class QuackOauthServerState {
public:
	QuackOauthServerState(DatabaseInstance &db_p, QuackOauthServerConfig config_p, const string &token)
	    : db(db_p), config(std::move(config_p)), server_token(token),
	      registry(quack_oauth::RegistryLimits {config.max_sessions, config.max_sessions_per_principal,
		                                        config.max_token_lifetime_s, config.max_revocations,
		                                        config.clock_skew_s, config.min_iat_s}) {
	}
	~QuackOauthServerState() {
		quack_oauth::SecureScrub(server_token);
		quack_oauth::SecureScrub(sentinel_secret);
		quack_oauth::SecureScrub(config.audit_key);
	}

	// For the log and the settings of a key fetch, which a query of this database or its host is waiting for: both keep
	// the database open. QuackOauthStopFetches waits for the last one.
	DatabaseInstance &db;
	std::atomic<bool> stopping {false}; // no key fetch begins any more, and a running one ends
	QuackOauthServerConfig config;
	string server_token;
	quack_oauth::SessionRegistry registry;
	vector<unique_ptr<IssuerRuntime>> issuers;
	std::mutex wake_mu;
	std::function<void()> wakeup;
	// §8 instance sentinel: one-time secret (armed only during Start) and the id it was admitted with.
	std::mutex sentinel_mu;
	string sentinel_secret;
	string sentinel_id;
	// B7 host hooks, copy-on-write: Authorize takes a snapshot.
	std::mutex hooks_mu;
	shared_ptr<const vector<QuackOauthAuthorizationHook>> hooks =
	    make_shared_ptr<vector<QuackOauthAuthorizationHook>>();
	// Optional mesh peer-link hooks and separate peer_sessions_ set (leaf lock).
	// Peer sessions are never inserted into SessionRegistry and never treated as admin.
	struct PeerSessionEntry {
		int64_t created_ms = 0;
	};
	std::mutex peer_mu;
	QuackOauthPeerHooks peer_hooks;
	std::unordered_map<string, PeerSessionEntry> peer_sessions;
};

namespace {
thread_local int tl_callout_depth = 0;
thread_local bool tl_callout_reentered = false;
} // namespace

QuackOauthCalloutScope::QuackOauthCalloutScope() : outer_reentered(tl_callout_reentered) {
	tl_callout_depth++;
	tl_callout_reentered = false;
}

QuackOauthCalloutScope::~QuackOauthCalloutScope() {
	tl_callout_depth--;
	tl_callout_reentered = outer_reentered;
}

bool QuackOauthCalloutScope::Reentered() const {
	return tl_callout_reentered;
}

void QuackOauthRefuseFromHook(const char *method) {
	if (tl_callout_depth > 0) {
		tl_callout_reentered = true;
		throw QuackOauthHookReentry(method);
	}
}

void RegisterAuthorizationHook(QuackOauthServerState &state, QuackOauthAuthorizationHook hook) {
	QuackOauthRefuseFromHook("RegisterAuthorizationHook");
	if (!hook) {
		throw InvalidInputException("quack_oauth: an authorization hook must be callable");
	}
	std::lock_guard<std::mutex> guard(state.hooks_mu);
	auto next = make_shared_ptr<vector<QuackOauthAuthorizationHook>>(*state.hooks);
	next->push_back(std::move(hook));
	state.hooks = std::move(next);
}

idx_t QuackOauthAuthorizationHookCount(QuackOauthServerState &state) {
	std::lock_guard<std::mutex> guard(state.hooks_mu);
	return state.hooks->size();
}

int64_t QuackOauthNowMs() {
	return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch())
	    .count();
}

int64_t QuackOauthNowS() {
	return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
	    .count();
}

shared_ptr<QuackOauthServerState> InstallQuackOauthServer(DatabaseInstance &db, QuackOauthServerConfig config,
                                                          const string &server_token, post_bind_function_t plan_guard) {
	if (server_token.size() < 32) {
		throw InvalidInputException("quack_oauth: the server token must be at least 32 characters");
	}
	if (config.issuers.empty()) {
		throw InvalidInputException("quack_oauth: server-callback mode needs at least one issuer");
	}
	if (config.max_token_lifetime_s <= 0 || config.max_revocations == 0) {
		throw InvalidInputException("quack_oauth: max_token_lifetime_s and max_revocations must be positive");
	}
	if (config.min_iat_s < 0) {
		// revocations live in memory only: a token from before this process could be a revoked one
		config.min_iat_s = QuackOauthNowS();
	}
	vector<vector<quack_oauth::Jwk>> loaded_static_keys(config.issuers.size());
	for (size_t i = 0; i < config.issuers.size(); i++) {
		auto &issuer = config.issuers[i];
		if (issuer.issuer.empty() || issuer.audience.empty()) {
			throw InvalidInputException("quack_oauth: every issuer needs issuer and audience");
		}
		if (!issuer.static_jwks_json.empty()) {
			loaded_static_keys[i] = LoadStaticSigningKeys(issuer);
			continue;
		}
		if (issuer.jwks_uri.empty()) {
			throw InvalidInputException("quack_oauth: every issuer needs issuer, audience and jwks_uri");
		}
		string why;
		if (config.jwks_require_https && !quack_oauth::JwksUriIsAllowed(issuer.jwks_uri, why)) {
			throw InvalidInputException(string("quack_oauth: issuer ") + issuer.issuer + ": jwks_uri " +
			                            issuer.jwks_uri + " must be https (plain http only to a loopback host): it " +
			                            why);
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
	quack_oauth::SetGwCommandName(config.command_name);
	quack_oauth::SetGwConfigName(config.config_name);
	auto state = make_shared_ptr<QuackOauthServerState>(db, std::move(config), server_token);
	for (size_t i = 0; i < state->config.issuers.size(); i++) {
		auto &issuer = state->config.issuers[i];
		auto runtime = make_uniq<IssuerRuntime>();
		runtime->config = issuer;
		if (!issuer.static_jwks_json.empty()) {
			runtime->is_static = true;
			runtime->static_keys = std::move(loaded_static_keys[i]);
		}
		state->issuers.push_back(std::move(runtime));
	}
	std::lock_guard<std::mutex> guard(InstallMutex());
	if (GetQuackOauthServer(db)) {
		// F3: one host per database. A second one would take over the first one's callbacks.
		throw InvalidInputException(
		    GwErrorText(GwError::A020, "server-callback mode is already serving on this database"));
	}
	// A host whose start failed leaves an anchor to its dead state: a no-op guard, skipped by lookups.
	PlannerExtension extension;
	extension.post_bind_function = plan_guard;
	extension.planner_info = make_shared_ptr<QuackOauthServerAnchor>(state);
	PlannerExtension::Register(DBConfig::GetConfig(db), std::move(extension));
	return state;
}

shared_ptr<QuackOauthServerState> QuackOauthServerFromPlannerInfo(optional_ptr<PlannerExtensionInfo> info) {
	auto anchor = dynamic_cast<QuackOauthServerAnchor *>(info.get());
	return anchor ? anchor->state.lock() : nullptr;
}

shared_ptr<QuackOauthServerState> GetQuackOauthServer(DatabaseInstance &db) {
	for (auto &extension : ExtensionCallbackManager::Get(db).PlannerExtensions()) {
		if (auto state = QuackOauthServerFromPlannerInfo(extension.planner_info.get())) {
			return state;
		}
	}
	return nullptr;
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
	// F2: a call-out. Callers hold no host lock (records made under one are buffered).
	QuackOauthCalloutScope scope;
	try {
		state.config.audit_sink(record);
	} catch (...) {
		// an audit sink failure must not change an authentication decision
	}
}

void QuackOauthArmSentinel(QuackOauthServerState &state, const string &secret) {
	std::lock_guard<std::mutex> guard(state.sentinel_mu);
	quack_oauth::SecureScrub(state.sentinel_secret);
	state.sentinel_secret = secret;
	state.sentinel_id.clear();
}

string QuackOauthTakeSentinelId(QuackOauthServerState &state) {
	std::lock_guard<std::mutex> guard(state.sentinel_mu);
	quack_oauth::SecureScrub(state.sentinel_secret);
	state.sentinel_secret.clear();
	return state.sentinel_id;
}

void QuackOauthSetWakeup(QuackOauthServerState &state, std::function<void()> wakeup) {
	std::lock_guard<std::mutex> guard(state.wake_mu);
	state.wakeup = std::move(wakeup);
}

void QuackOauthRequestSweep(QuackOauthServerState &state) {
	// F1: the wake-up captures the host. It runs under wake_mu, and the host clears it under wake_mu
	// before it stops: a wake-up never runs on a host that is being destroyed.
	std::lock_guard<std::mutex> guard(state.wake_mu);
	if (state.wakeup) {
		QUACK_OAUTH_PAUSE("sweep.wakeup");
		state.wakeup();
	}
}

void QuackOauthSetPeerHooks(QuackOauthServerState &state, QuackOauthPeerHooks hooks) {
	std::lock_guard<std::mutex> guard(state.peer_mu);
	state.peer_hooks = std::move(hooks);
}

bool QuackOauthIsPeerSession(QuackOauthServerState &state, const string &connection_id) {
	std::lock_guard<std::mutex> guard(state.peer_mu);
	return state.peer_sessions.count(connection_id) != 0;
}

void QuackOauthSweepPeerSessions(QuackOauthServerState &state, const std::set<string> &live_ids, int64_t now_ms,
                                 int64_t bind_grace_ms, std::set<string> &active_out, vector<string> &reaped_out) {
	std::lock_guard<std::mutex> guard(state.peer_mu);
	for (auto it = state.peer_sessions.begin(); it != state.peer_sessions.end();) {
		if (live_ids.count(it->first) != 0) {
			active_out.insert(it->first);
			++it;
		} else if (now_ms - it->second.created_ms < bind_grace_ms) {
			// Bind grace: authn inserts before quack adds the connection to quack_active_connections().
			++it;
		} else {
			reaped_out.push_back(it->first);
			it = state.peer_sessions.erase(it);
		}
	}
}

vector<string> QuackOauthTakeAllPeerSessions(QuackOauthServerState &state) {
	vector<string> out;
	std::lock_guard<std::mutex> guard(state.peer_mu);
	out.reserve(state.peer_sessions.size());
	for (auto &kv : state.peer_sessions) {
		out.push_back(kv.first);
	}
	state.peer_sessions.clear();
	return out;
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

// What authorization knew about a statement when it decided (erpl-gateway G7): copied into its record.
struct StatementFacts {
	vector<string> roles;
	string kind;
	string object;
	string sql_sha256;
};

void AuditDenied(QuackOauthServerState &state, const char *event, GwError error, const string &principal,
                 const string &connection_id, const string &detail = string(), const StatementFacts *facts = nullptr) {
	QuackOauthAuditRecord record;
	record.event = event;
	record.error_id = quack_oauth::GwErrorId(error);
	record.code = quack_oauth::GwErrorCode(error);
	record.principal = principal;
	record.detail = detail;
	if (facts) {
		record.kind = facts->kind;
		record.object = facts->object;
		record.sql_sha256 = facts->sql_sha256;
		record.roles = facts->roles;
	}
	QuackOauthAudit(state, std::move(record), connection_id);
}

// SHA-256 (hex) of a statement's text, only when someone audits it.
string StatementHash(QuackOauthServerState &state, const string &sql) {
	if (!state.config.audit_sink) {
		return string();
	}
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int len = 0;
	EVP_Digest(sql.data(), sql.size(), digest, &len, EVP_sha256(), nullptr);
	return HexEncode(digest, len);
}

// `detail` goes to the audit only; `client_what` / `client_fix` replace the catalogue's <what> / <fix>
// for the client (never a secret).
[[noreturn]] void DenyAuthn(QuackOauthServerState &state, GwError error, const string &principal,
                            const string &connection_id, const string &detail = string(),
                            const string &client_what = string(), const string &client_fix = string()) {
	AuditDenied(state, "authn_denied", error, principal, connection_id, detail);
	Deny(error, client_what, client_fix);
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

using Clock = std::chrono::steady_clock;

// For verifying against a snapshot of cached keys outside the issuer lock: any network access means
// the cached keys did not settle it (a rotated key), and the caller takes the locked path instead.
class NoNetworkHttpClient : public quack_oauth::IHttpClient {
public:
	Answer Get(std::string_view) override {
		attempted = true;
		return std::nullopt;
	}
	Answer Post(const PostRequest &) override {
		attempted = true;
		return std::nullopt;
	}
	bool attempted = false;
};

// F10: how the signing keys are fetched for one connect or one prefetch. The deadline ends the whole fetch, with its
// one repeat and a pause that the provider asks for.
HostCaller FetchCaller(QuackOauthServerState &state, Clock::time_point deadline) {
	return HostCaller(state.db, deadline,
	                  state.config.allow_key_fetch_without_external_access ? HostAccess::ALLOWED_BY_HOST
	                                                                       : HostAccess::BY_SETTING,
	                  &state.stopping);
}

SendOptions FetchOptions(int64_t longest_ms) {
	SendOptions options;
	options.first_delay = std::chrono::milliseconds(200);
	options.transport.read_timeout = std::max(options.transport.read_timeout, std::chrono::milliseconds(longest_ms));
	return options;
}

// The JWKS fetch runs with the issuer lock released, one at a time per issuer (single flight). A
// thread that finds a fetch running waits for it until the connect's deadline (then GW-A015), so a slow
// or stuck identity provider blocks nobody for long, and no lock is held across the network (F6).
class SingleFlightJwksClient : public quack_oauth::IHttpClient {
public:
	SingleFlightJwksClient(QuackOauthServerState &state_p, IssuerRuntime &issuer_p,
	                       std::unique_lock<std::mutex> &lock_p, Clock::time_point deadline_p, int64_t longest_ms)
	    : state(state_p), issuer(issuer_p), lock(lock_p), deadline(deadline_p),
	      caller(FetchCaller(state_p, deadline_p)), inner(caller, FetchOptions(longest_ms)) {
	}

	// Under the lock: waits until no fetch runs. False, with `problem` set, if the time is over or the host stops.
	bool WaitForTurn() {
		const bool free =
		    issuer.fetch_cv.wait_until(lock, deadline, [&] { return !issuer.fetching || state.stopping; });
		if (state.stopping) {
			problem = "the host is stopping";
			return false;
		}
		if (!free) {
			problem = "another request for the signing keys was still running";
		}
		return free;
	}

	Answer Get(std::string_view url) override {
		problem.clear();
		if (!caller.MayAccess()) {
			problem =
			    "the signing keys of " + issuer.config.issuer +
			    " cannot be fetched: enable_external_access is false in this database. For the author of the host: "
			    "QuackOauthServerConfig::allow_key_fetch_without_external_access = true, set before "
			    "QuackOauthHost::Start, allows the requests to the configured jwks_uri addresses, and nothing else";
			return Answer::None(problem);
		}
		if (!WaitForTurn()) {
			return Answer::None(problem);
		}
		issuer.fetching = true;
		lock.unlock();
		Answer response;
		try {
			QUACK_OAUTH_PAUSE("jwks.fetch");
			response = inner.Get(url);
		} catch (const std::exception &error) {
			response = Answer::None(ErrorData(error).RawMessage());
		} catch (...) {
			response = Answer::None("unknown error");
		}
		if (Clock::now() > deadline) {
			response =
			    Answer::None("no answer in time"); // review F6: an answer after the connect's deadline is not used
		}
		lock.lock();
		issuer.fetching = false;
		issuer.fetch_cv.notify_all();
		const auto endpoint = "the JWKS endpoint " + quack_oauth::AddressForText(url);
		if (!response) {
			problem = endpoint + " could not be reached: " + response.Reason();
		} else if (response->status_code != 200) {
			problem = endpoint + " answered HTTP " + std::to_string(response->status_code);
		}
		return response;
	}
	Answer Post(const PostRequest &) override {
		return std::nullopt; // the JWKS path only reads
	}
	Ready ReadyFor(std::string_view url) override {
		return inner.ReadyFor(url);
	}

	// Why the last Get() brought no document, or empty. For the host, never for a client.
	string problem;

private:
	QuackOauthServerState &state;
	IssuerRuntime &issuer;
	std::unique_lock<std::mutex> &lock;
	Clock::time_point deadline;
	HostCaller caller;
	CallerHttpClient inner;
};

// `problem`: why the keys could not be fetched, for the host.
quack_oauth::VerifyResult VerifyWithIssuer(QuackOauthServerState &state, IssuerRuntime &issuer, const string &token,
                                           const string &kid, int64_t now_s, string &problem) {
	quack_oauth::VerifyOptions opts;
	opts.expected_issuer = issuer.config.issuer;
	opts.expected_audience = issuer.config.audience;
	opts.clock_skew_s = state.config.clock_skew_s;
	opts.now_s = now_s;
	opts.clock = QuackOauthNowS;
	opts.allowed_algorithms = AllowedAlgorithms();
	const auto longest_ms = std::max<int64_t>(0, state.config.jwks_wait_ms);
	const auto deadline = Clock::now() + std::chrono::milliseconds(longest_ms);

	// Static inline JWKS: verify purely offline with zero HTTP fetches and no key expiry.
	if (issuer.is_static) {
		vector<quack_oauth::Jwk> matching;
		for (const auto &k : issuer.static_keys) {
			if (k.kid == kid) {
				matching.push_back(k);
			}
		}
		if (matching.empty()) {
			return quack_oauth::VerifyResult::UnknownKid;
		}
		quack_oauth::JwksCache snapshot {kJwksMinRefreshS};
		snapshot.OnFetchSuccess(kid, matching, now_s, issuer.config.jwks_uri);
		NoNetworkHttpClient none;
		quack_oauth::ValidateContext vctx {none, snapshot, issuer.config.jwks_uri};
		return quack_oauth::ValidateToken(token, opts, vctx);
	}

	// F10: the common case, a cached key: copy it under the lock, verify the signature without it.
	// A key that is due for its hourly confirmation takes the shared path below; while a fetch runs the others go on.
	vector<quack_oauth::Jwk> cached;
	bool refresh_due = false;
	{
		std::lock_guard<std::mutex> guard(issuer.mu);
		auto hit = issuer.jwks.Lookup(kid, now_s, issuer.config.jwks_uri);
		if (hit.status == quack_oauth::JwksLookupStatus::Hit) {
			cached = std::move(hit.keys);
			refresh_due = !issuer.fetching && issuer.jwks.RefreshDue(kid, now_s, issuer.config.jwks_uri);
		}
	}
	std::unique_lock<std::mutex> lock(issuer.mu, std::defer_lock);
	if (!cached.empty()) {
		quack_oauth::JwksCache snapshot {kJwksMinRefreshS};
		snapshot.OnFetchSuccess(kid, cached, now_s, issuer.config.jwks_uri);
		NoNetworkHttpClient none; // the snapshot never refreshes: its throttle was just started
		quack_oauth::ValidateContext vctx {none, snapshot, issuer.config.jwks_uri};
		QUACK_OAUTH_PAUSE("jwks.verify");
		auto result = quack_oauth::ValidateToken(token, opts, vctx);
		const bool key_unusable = result == quack_oauth::VerifyResult::InvalidSignature ||
		                          result == quack_oauth::VerifyResult::UnusableKey ||
		                          result == quack_oauth::VerifyResult::NoMatchingKey;
		if (!key_unusable && !refresh_due) {
			return result;
		}
		// Review F5: the cached keys did not verify it, so the issuer may have rotated the key material
		// under the same kid. Take the shared path, which refreshes, but only when its throttle allows a
		// refresh now: a forged signature then costs no locked re-verification.
		lock.lock();
		if (!issuer.jwks.CanFetchJwks(now_s) || !issuer.jwks.CanReserveRefresh(kid, now_s, issuer.config.jwks_uri)) {
			return result;
		}
	} else {
		lock.lock();
	}
	// A key the cache lacks may be on its way: wait for a running fetch instead of starting one the
	// refresh throttle would refuse. A cached key needs no wait.
	SingleFlightJwksClient single_flight(state, issuer, lock, deadline, longest_ms);
	if (issuer.fetching &&
	    issuer.jwks.Lookup(kid, now_s, issuer.config.jwks_uri).status != quack_oauth::JwksLookupStatus::Hit &&
	    !single_flight.WaitForTurn()) {
		problem = single_flight.problem;
		return quack_oauth::VerifyResult::JwksFetchFailed;
	}
	quack_oauth::ValidateContext vctx {single_flight, issuer.jwks, issuer.config.jwks_uri};
	const auto result = quack_oauth::ValidateToken(token, opts, vctx);
	problem = single_flight.problem;
	return result;
}

} // namespace

vector<QuackOauthJwksPrefetchResult> QuackOauthPrefetchJwks(QuackOauthServerState &state, Clock::time_point deadline,
                                                            int64_t timeout_ms) {
	vector<QuackOauthJwksPrefetchResult> out;
	for (auto &runtime : state.issuers) {
		auto &issuer = *runtime;
		QuackOauthJwksPrefetchResult result;
		result.issuer = issuer.config.issuer;
		result.jwks_uri = issuer.config.jwks_uri;
		if (issuer.is_static) {
			std::set<string> kids;
			for (const auto &k : issuer.static_keys) {
				kids.insert(k.kid);
			}
			result.ok = true;
			result.kids = kids.size();
			out.push_back(std::move(result));
			continue;
		}
		const auto &uri = issuer.config.jwks_uri;
		std::unique_lock<std::mutex> lock(issuer.mu);
		// the connect path's fetch: single flight per issuer, the network outside the issuer lock
		SingleFlightJwksClient single_flight(state, issuer, lock, deadline, timeout_ms);
		auto response = single_flight.Get(uri); // returns with the lock held
		if (!response && Clock::now() >= deadline) {
			result.error = "the JWKS endpoint " + quack_oauth::AddressForText(uri) + " did not answer within " +
			               std::to_string(timeout_ms) + " ms";
		} else if (!single_flight.problem.empty()) {
			result.error = single_flight.problem;
		} else {
			string error;
			auto kids = quack_oauth::IngestJwksDocument(issuer.jwks, response->body, QuackOauthNowS(), uri, error);
			if (kids > 0) {
				result.ok = true;
				result.kids = kids;
			} else {
				result.error = "the JWKS document from " + quack_oauth::AddressForText(uri) + " " + error;
			}
		}
		out.push_back(std::move(result));
	}
	return out;
}

void QuackOauthStopFetches(QuackOauthServerState &state) {
	state.stopping = true;
	for (auto &issuer : state.issuers) {
		std::unique_lock<std::mutex> lock(
		    issuer->mu); // a thread that is about to wait has seen `stopping`, or waits by now
		issuer->fetch_cv.notify_all();
		issuer->fetch_cv.wait(lock, [&] { return !issuer->fetching; });
	}
}

namespace {

// Shared JWT verification (reused by Authenticate and QuackOauthHost::VerifyBearerToken).
// Does not touch SessionRegistry (caller either binds atomically or checks RevokedAt/min_iat_s).
QuackOauthVerifyOutcome VerifyJwtAndClaims(QuackOauthServerState &state, const string &auth, int64_t &out_iat_s,
                                           string &out_client_what, string &out_client_fix) {
	QuackOauthVerifyOutcome res;
	out_iat_s = 0;
	out_client_what.clear();
	out_client_fix.clear();

	string bearer(quack_oauth::StripBearerPrefix(auth));
	if (bearer.empty()) {
		res.error = GwError::A001;
		res.detail = "no bearer token";
		return res;
	}
	auto parsed = quack_oauth::ParseJwt(bearer);
	auto fail = [&](GwError error, string detail, string principal = string(), string what = string(),
	                string fix = string()) {
		quack_oauth::SecureScrub(bearer);
		res.ok = false;
		res.error = error;
		res.detail = std::move(detail);
		res.principal.principal = std::move(principal);
		out_client_what = std::move(what);
		out_client_fix = std::move(fix);
		return res;
	};
	if (!parsed || parsed->subject.empty() || parsed->issuer.empty()) {
		return fail(GwError::A002, "malformed token");
	}
	if (!quack_oauth::IsAlgorithmAllowed(parsed->alg, AllowedAlgorithms())) {
		return fail(GwError::A002, "algorithm not allowed");
	}
	auto issuer = FindIssuer(state, parsed->issuer);
	if (!issuer) {
		return fail(GwError::A002, "issuer not trusted");
	}
	if (parsed->exp == 0) {
		return fail(GwError::A002, "token has no exp");
	}
	if (parsed->iat == 0) {
		return fail(GwError::A002, "token has no iat");
	}
	auto now_s = QuackOauthNowS();
	string problem;
	auto outcome = VerifyWithIssuer(state, *issuer, bearer, parsed->kid, now_s, problem);
	quack_oauth::SecureScrub(bearer);
	if (outcome != quack_oauth::VerifyResult::Ok) {
		// Unverified claims must never be returned or audited.
		const auto error = MapVerifyResult(outcome);
		const bool no_keys = error == GwError::A015 && !problem.empty();
		return fail(error, no_keys ? "token verification failed: " + problem : "token verification failed");
	}
	// From here the claims are verified.
	const string principal = parsed->issuer + "#" + parsed->subject;
	if (parsed->exp - parsed->iat > state.config.max_token_lifetime_s) {
		return fail(GwError::A002, "token lifetime exceeds max_token_lifetime_s", principal,
		            "the token lives longer than this gateway accepts",
		            "Ask the identity provider's admin to issue access tokens that live at most "
		            "`identity.max_token_lifetime_s`.");
	}
	if (parsed->iat > now_s + std::min<int64_t>(state.config.clock_skew_s, 60)) {
		return fail(GwError::A014, "token issued in the future", principal);
	}
	out_iat_s = parsed->iat;
	res.ok = true;
	res.principal.principal = principal;
	res.principal.issuer = parsed->issuer;
	res.principal.subject = parsed->subject;
	// Roles from the roles claim only; scopes apart (a scope never grants a role, e.g. admin_role).
	res.principal.roles.assign(parsed->roles.begin(), parsed->roles.end());
	auto scopes = quack_oauth::ScopesFromJwt(*parsed);
	res.principal.scopes.assign(scopes.begin(), scopes.end());
	res.principal.exp_s = parsed->exp;
	return res;
}

} // namespace

QuackOauthVerifyOutcome QuackOauthVerifyBearerToken(QuackOauthServerState &state, const string &bearer_token) {
	int64_t iat_s = 0;
	string client_what;
	string client_fix;
	auto outcome = VerifyJwtAndClaims(state, bearer_token, iat_s, client_what, client_fix);
	if (!outcome.ok) {
		// Never return unverified/partial principal on failure.
		outcome.principal = QuackOauthPrincipal {};
		return outcome;
	}
	const int64_t skew = std::max<int64_t>(0, std::min<int64_t>(state.config.clock_skew_s, 60));
	const int64_t now_s = QuackOauthNowS();
	if (state.config.min_iat_s > 0 && iat_s < state.config.min_iat_s + skew) {
		const int64_t floor = state.config.min_iat_s + skew;
		outcome.ok = false;
		outcome.error = now_s < floor ? GwError::A016 : GwError::A003;
		outcome.detail = "token issued before the gateway started";
		outcome.principal = QuackOauthPrincipal {};
		return outcome;
	}
	const int64_t revoked_at = state.registry.RevokedAt(outcome.principal.principal);
	if (revoked_at > 0 && iat_s <= revoked_at + skew) {
		outcome.ok = false;
		outcome.error = GwError::A008;
		outcome.detail = "token issued before a revocation";
		outcome.principal = QuackOauthPrincipal {};
		return outcome;
	}
	if (outcome.principal.exp_s <= now_s) {
		outcome.ok = false;
		outcome.error = GwError::A003;
		outcome.detail = "token expired";
		outcome.principal = QuackOauthPrincipal {};
		return outcome;
	}
	return outcome;
}

namespace {

// I2. Verify first, then admit in one registry step (F6): an unverified token never holds a slot.
// Returns normally only after a successful admission; every other path throws a coded error.
void Authenticate(QuackOauthServerState &state, const string &connection_id, const string &auth,
                  const string &server_token) {
	if (!ConstantTimeEquals(server_token, state.server_token)) {
		AuditDenied(state, "security", GwError::A010, string(), connection_id, "server token mismatch at authn");
		Deny(GwError::A010);
	}
	{
		// §8: the host's own sentinel connection, once (see QuackOauthArmSentinel).
		std::lock_guard<std::mutex> guard(state.sentinel_mu);
		if (!state.sentinel_secret.empty() && state.sentinel_id.empty() &&
		    ConstantTimeEquals(auth, state.sentinel_secret)) {
			state.sentinel_id = connection_id;
			quack_oauth::SecureScrub(state.sentinel_secret);
			state.sentinel_secret.clear();
			return;
		}
	}
	// Optional mesh peer-link admission (separate peer_sessions_ set; never SessionRegistry, never admin).
	std::function<bool(const string &, const string &)> peer_auth;
	idx_t max_peer_sessions = 64;
	{
		std::lock_guard<std::mutex> guard(state.peer_mu);
		peer_auth = state.peer_hooks.authenticator;
		max_peer_sessions = state.peer_hooks.max_peer_sessions;
	}
	if (peer_auth) {
		bool admitted = false;
		bool failed = false;
		bool reentered = false;
		{
			QuackOauthCalloutScope scope;
			try {
				admitted = peer_auth(connection_id, auth);
			} catch (...) {
				failed = true;
			}
			reentered = scope.Reentered();
		}
		if (reentered) {
			AuditDenied(state, "peer_authn_denied", GwError::A002, string(), connection_id,
			            "peer authenticator re-entered the host");
			Deny(GwError::A002);
		}
		if (failed) {
			AuditDenied(state, "peer_authn_denied", GwError::A002, string(), connection_id,
			            "peer authenticator failed");
			Deny(GwError::A002);
		}
		if (admitted) {
			if (state.registry.Lookup(connection_id, nullptr)) {
				AuditDenied(state, "peer_authn_denied", GwError::A012, string(), connection_id,
				            "connection id already registered as user session");
				Deny(GwError::A012);
			}
			bool duplicate = false;
			bool cap_full = false;
			{
				std::lock_guard<std::mutex> guard(state.peer_mu);
				if (state.peer_sessions.count(connection_id) != 0) {
					duplicate = true;
				} else if (state.peer_sessions.size() >= max_peer_sessions) {
					cap_full = true;
				} else {
					state.peer_sessions.emplace(connection_id,
					                            QuackOauthServerState::PeerSessionEntry {QuackOauthNowMs()});
				}
			}
			if (duplicate) {
				AuditDenied(state, "peer_authn_denied", GwError::A012, string(), connection_id,
				            "peer connection id already registered");
				Deny(GwError::A012);
			}
			if (cap_full) {
				AuditDenied(state, "peer_authn_denied", GwError::A009, string(), connection_id, "max_peer_sessions");
				Deny(GwError::A009, "the peer session limit is reached");
			}
			QuackOauthAuditRecord ok;
			ok.event = "peer_authn_ok";
			QuackOauthAudit(state, std::move(ok), connection_id);
			return;
		}
	}
	int64_t iat_s = 0;
	string client_what;
	string client_fix;
	auto check = VerifyJwtAndClaims(state, auth, iat_s, client_what, client_fix);
	if (!check.ok) {
		DenyAuthn(state, check.error, check.principal.principal, connection_id, check.detail, client_what, client_fix);
	}
	if (QuackOauthIsPeerSession(state, connection_id)) {
		DenyAuthn(state, GwError::A012, check.principal.principal, connection_id,
		          "connection id already registered as peer session");
	}
	const string &principal = check.principal.principal;
	quack_oauth::SessionEntry verified;
	verified.principal = check.principal.principal;
	verified.issuer = check.principal.issuer;
	verified.subject = check.principal.subject;
	verified.iat_s = iat_s;
	verified.exp_s = check.principal.exp_s;
	verified.roles.assign(check.principal.roles.begin(), check.principal.roles.end());
	verified.scopes.assign(check.principal.scopes.begin(), check.principal.scopes.end());
	QUACK_OAUTH_PAUSE("authn.before_admit");
	// exp is re-checked here without skew, so a session never starts already expired
	switch (state.registry.ReserveAndBind(connection_id, verified, QuackOauthNowS(), QuackOauthNowMs())) {
	case quack_oauth::AdmitStatus::Ok:
		break;
	case quack_oauth::AdmitStatus::Revoked:
		DenyAuthn(state, GwError::A008, principal, connection_id, "token issued before a revocation");
	case quack_oauth::AdmitStatus::Expired:
		DenyAuthn(state, GwError::A003, principal, connection_id);
	case quack_oauth::AdmitStatus::Duplicate:
		DenyAuthn(state, GwError::A012, principal, connection_id, "connection id already registered");
	case quack_oauth::AdmitStatus::GlobalCap:
		DenyAuthn(state, GwError::A009, principal, connection_id, "max_sessions");
	case quack_oauth::AdmitStatus::PrincipalCap:
		DenyAuthn(state, GwError::A009, principal, connection_id, "max_sessions_per_principal",
		          "this principal is at its session limit",
		          "Close one of your other sessions, or ask the admin to raise "
		          "`identity.max_sessions_per_principal`.");
	case quack_oauth::AdmitStatus::RevocationsFull:
		DenyAuthn(state, GwError::A009, principal, connection_id, "revocation list full",
		          "the gateway's revocation list is full",
		          "Try again later, or ask the gateway admin to check the revocations (`identity.max_revocations`).");
	case quack_oauth::AdmitStatus::BeforeStart: {
		// Review F7 / owner decision 2026-12-11: within the restart window (start + skew still ahead) a
		// fresh sign-in works once it has passed: say so, with the time (GW-A016). After it, only an old
		// token gets here: it needs a fresh sign-in now (GW-A003).
		const int64_t floor = state.config.min_iat_s + state.config.clock_skew_s;
		const int64_t now = QuackOauthNowS();
		if (now < floor) {
			const int64_t wait_s = floor - now + 1; // iat has one-second resolution
			DenyAuthn(state, GwError::A016, principal, connection_id, "token issued before the gateway started",
			          string(),
			          "Try again in " + std::to_string(wait_s) +
			              " seconds with a fresh sign-in: run `%LOGIN%` and ATTACH again.");
		}
		DenyAuthn(state, GwError::A003, principal, connection_id, "token issued before the gateway started",
		          "the token was issued before the gateway started");
	}
	}
	QUACK_OAUTH_PAUSE("authn.after_bind");
	QuackOauthAuditRecord ok;
	ok.event = "authn_ok";
	ok.principal = principal;
	ok.roles.assign(verified.roles.begin(), verified.roles.end());
	QuackOauthAudit(state, std::move(ok), connection_id);
}

// B7: a hook's rewrite is client SQL again: I4 deny by kind for everyone; for non-admins one
// statement of the same §3 kind, calling the same pack.tool. Returns the reason it fails, or "".
string CheckHookRewrite(const string &rewrite, bool admin, const quack_oauth::GrammarVerdict &original) {
	quack_oauth::ParsedStatements statements;
	if (!quack_oauth::ParseRequest(rewrite, statements) || statements.empty()) {
		return "does not parse";
	}
	auto verdict = quack_oauth::CheckDenyByKind(statements);
	if (!verdict.allowed) {
		return verdict.detail;
	}
	if (admin) {
		return string();
	}
	if (statements.size() != 1) {
		return "several statements";
	}
	auto grammar = quack_oauth::CheckNonAdminGrammar(*statements[0]);
	if (grammar.kind != original.kind) {
		return grammar.kind == quack_oauth::GrammarVerdict::Kind::Reject ? grammar.detail : "another kind of statement";
	}
	if (grammar.kind == quack_oauth::GrammarVerdict::Kind::ToolCall &&
	    (!StringUtil::CIEquals(grammar.pack, original.pack) || !StringUtil::CIEquals(grammar.tool, original.tool))) {
		return "calls another tool";
	}
	return string();
}

// F5: a G4 policy function is a gateway call-out like a hook: run in a call-out scope, a throw or a
// call back into the host denies the statement with GW-A005 (the detail stays in the audit log).
template <class T, class CALL, class DENY>
T PolicyCall(CALL &&call, DENY &deny) {
	T out {};
	bool failed = false;
	bool reentered = false;
	{
		QuackOauthCalloutScope scope;
		try {
			out = call();
		} catch (...) {
			failed = true;
		}
		reentered = scope.Reentered();
	}
	if (reentered) {
		deny(GwError::A005, "policy call re-entered the host");
	}
	if (failed) {
		deny(GwError::A005, "policy call failed");
	}
	return out;
}

// Review F10: a hook or the G4 tool call-out may deny only with an authorization code a client can act
// on (A005-A008, A011). Any other code becomes GW-A005; `detail` (audit only) then notes the code.
static GwError ClampCalloutDenial(GwError error, string &detail, const char *who = "policy") {
	switch (error) {
	case GwError::A005:
	case GwError::A006:
	case GwError::A007:
	case GwError::A008:
	case GwError::A011:
		return error;
	default:
		detail += string(" (") + who + " denied with " + quack_oauth::GwErrorId(error) + ", clamped)";
		return GwError::A005;
	}
}

template <class DENY>
string RunAuthorizationHooks(QuackOauthServerState &state, const QuackOauthPrincipal &who, bool admin,
                             const quack_oauth::GrammarVerdict &grammar, const string &sql, DENY &deny) {
	shared_ptr<const vector<QuackOauthAuthorizationHook>> hooks;
	{
		std::lock_guard<std::mutex> guard(state.hooks_mu);
		hooks = state.hooks;
	}
	// Review F3: the kind the hooks see. Only ToolCall and Transaction pass the grammar for non-admins
	// (Reject was denied before); a grammar kind without a mapping here fails closed.
	auto kind = QuackOauthStatementKind::Admin;
	if (!admin) {
		switch (grammar.kind) {
		case quack_oauth::GrammarVerdict::Kind::ToolCall:
			kind = QuackOauthStatementKind::ToolCall;
			break;
		case quack_oauth::GrammarVerdict::Kind::Transaction:
			kind = QuackOauthStatementKind::Transaction;
			break;
		default:
			deny(GwError::A006, "grammar kind without a hook kind");
		}
	}
	string effective = sql;
	for (auto &hook : *hooks) {
		QuackOauthAuthzDecision decision;
		bool failed = false;
		bool reentered = false;
		{
			QuackOauthCalloutScope scope;
			try {
				QuackOauthAuthzContext ctx {who, admin, effective, grammar.pack, grammar.tool, kind};
				decision = hook(ctx);
			} catch (...) {
				failed = true;
			}
			reentered = scope.Reentered(); // also when the hook swallowed the QuackOauthHookReentry
		}
		if (reentered) {
			deny(GwError::A005, "authorization hook re-entered the host");
		}
		if (failed) {
			deny(GwError::A005, "authorization hook failed");
		}
		switch (decision.kind) {
		case QuackOauthAuthzDecision::Kind::Allow:
			break;
		case QuackOauthAuthzDecision::Kind::Deny: {
			auto detail = decision.detail.empty() ? string("denied by an authorization hook") : decision.detail;
			auto error = ClampCalloutDenial(decision.error, detail, "hook");
			deny(error, detail, decision.what);
			break;
		}
		case QuackOauthAuthzDecision::Kind::Rewrite: {
			auto reason = CheckHookRewrite(decision.sql, admin, grammar);
			if (!reason.empty()) {
				deny(GwError::A006, "authorization hook rewrite rejected: " + reason);
			}
			effective = decision.sql;
			break;
		}
		}
	}
	return effective;
}

string Authorize(QuackOauthServerState &state, const string &connection_id, const string &sql) {
	StatementFacts facts;
	facts.sql_sha256 = StatementHash(state, sql);
	// Peer sessions bypass user/admin/introspection paths completely and are strictly confined to a
	// single SELECT ... FROM mesh_exec('<string literal>') plus the peer_authorizer callback.
	if (QuackOauthIsPeerSession(state, connection_id)) {
		facts.kind = "peer_exec";
		auto deny_peer = [&](GwError error, const string &audit_detail) {
			AuditDenied(state, "peer_authz_denied", error, string(), connection_id, audit_detail, &facts);
			Deny(error);
		};
		quack_oauth::ParsedStatements statements;
		if (!quack_oauth::ParseRequest(sql, statements) || statements.empty()) {
			deny_peer(GwError::A006, "peer SQL does not parse");
		}
		string ast_detail;
		if (!quack_oauth::IsStrictMeshExecSelect(statements, ast_detail)) {
			deny_peer(GwError::A006, ast_detail);
		}
		std::function<bool(const string &, const string &)> peer_authz;
		{
			std::lock_guard<std::mutex> guard(state.peer_mu);
			peer_authz = state.peer_hooks.authorizer;
		}
		if (!peer_authz) {
			deny_peer(GwError::A005, "peer authorizer not configured");
		}
		bool allowed = false;
		bool failed = false;
		bool reentered = false;
		{
			QuackOauthCalloutScope scope;
			try {
				allowed = peer_authz(connection_id, sql);
			} catch (...) {
				failed = true;
			}
			reentered = scope.Reentered();
		}
		if (reentered) {
			deny_peer(GwError::A005, "peer authorizer re-entered the host");
		}
		if (failed) {
			deny_peer(GwError::A005, "peer authorizer failed");
		}
		if (!allowed) {
			deny_peer(GwError::A005, "peer authorizer denied query");
		}
		if (!QuackOauthIsPeerSession(state, connection_id)) {
			deny_peer(GwError::A008, "peer session ended during authorization");
		}
		if (state.config.audit_allowed) {
			QuackOauthAuditRecord ok;
			ok.event = "peer_authz_ok";
			ok.kind = facts.kind;
			ok.sql_sha256 = facts.sql_sha256;
			QuackOauthAudit(state, std::move(ok), connection_id);
		}
		return sql;
	}
	quack_oauth::SessionEntry entry;
	auto status = state.registry.Touch(connection_id, QuackOauthNowS(), QuackOauthNowMs(), &entry);
	switch (status) {
	case quack_oauth::LookupStatus::Ok:
		break;
	case quack_oauth::LookupStatus::Expired:
		AuditDenied(state, "authz_denied", GwError::A003, string(), connection_id, string(), &facts);
		QuackOauthRequestSweep(state);
		Deny(GwError::A003);
	case quack_oauth::LookupStatus::Terminating:
		// §8: the host ends the session with quack's CANCEL + DISCONNECT; until quack has dropped it,
		// every statement is refused here: the session ended (expired, revoked or idle).
		AuditDenied(state, "authz_denied", GwError::A008, string(), connection_id, "session terminating", &facts);
		Deny(GwError::A008);
	default:
		// F7: quack only asks for ids it holds, so an unknown one is a probe (or the orphan window, I3).
		AuditDenied(state, "authz_denied", GwError::A012, string(), connection_id, "unknown connection id", &facts);
		Deny(GwError::A012);
	}
	QuackOauthPrincipal who;
	who.principal = entry.principal;
	who.issuer = entry.issuer;
	who.subject = entry.subject;
	who.roles.assign(entry.roles.begin(), entry.roles.end());
	who.scopes.assign(entry.scopes.begin(), entry.scopes.end());
	who.exp_s = entry.exp_s;
	facts.roles = who.roles;
	auto deny = [&](GwError error, const string &audit_detail, const string &client_what = string()) {
		AuditDenied(state, "authz_denied", error, entry.principal, connection_id, audit_detail, &facts);
		Deny(error, client_what);
	};

	quack_oauth::ParsedStatements statements;
	if (!quack_oauth::ParseRequest(sql, statements) || statements.empty()) {
		deny(GwError::A006, "the SQL does not parse");
	}
	// I4: deny by kind, for every principal, admins included.
	auto verdict = quack_oauth::CheckDenyByKind(statements);
	if (!verdict.allowed) {
		deny(verdict.error, verdict.detail, verdict.client_what);
	}
	auto &policy = state.config.policy;
	const bool admin = policy.is_admin
	                       ? PolicyCall<bool>([&] { return policy.is_admin(who); }, deny)
	                       : std::find(who.roles.begin(), who.roles.end(), policy.admin_role) != who.roles.end();
	string effective = sql;
	int introspection = statements.size() == 1 ? quack_oauth::MatchIntrospection(*statements[0]) : -1;
	if (introspection >= 0) {
		facts.kind = "introspection";
		// §3: quack's ATTACH introspection, rewritten for everyone, whoever sent the text.
		auto packs = policy.visible_packs ? PolicyCall<vector<string>>([&] { return policy.visible_packs(who); }, deny)
		                                  : vector<string>();
		effective = quack_oauth::RewriteIntrospection(introspection, packs);
		QuackOauthAuditRecord record;
		record.event = "introspection_rewritten";
		record.principal = entry.principal;
		record.detail = introspection == 0 ? "schemas" : "tables";
		record.kind = facts.kind;
		record.sql_sha256 = facts.sql_sha256;
		QuackOauthAudit(state, std::move(record), connection_id);
	} else {
		quack_oauth::GrammarVerdict grammar;
		if (admin) {
			facts.kind = "admin";
		} else {
			// §3: the closed grammar for non-admins.
			if (statements.size() != 1) {
				deny(GwError::A007, "several statements");
			}
			grammar = quack_oauth::CheckNonAdminGrammar(*statements[0]);
			if (grammar.kind == quack_oauth::GrammarVerdict::Kind::Reject) {
				deny(GwError::A006, grammar.detail);
			}
			if (grammar.kind == quack_oauth::GrammarVerdict::Kind::ToolCall) {
				facts.kind = "tool_call";
				facts.object = grammar.pack + "." + grammar.tool;
			} else if (grammar.kind == quack_oauth::GrammarVerdict::Kind::Transaction) {
				facts.kind = "transaction";
			}
			if (grammar.kind == quack_oauth::GrammarVerdict::Kind::ToolCall) {
				auto answer = policy.tool ? PolicyCall<QuackOauthToolAnswer>(
				                                [&] { return policy.tool(who, grammar.pack, grammar.tool); }, deny)
				                          : QuackOauthToolAnswer(QuackOauthToolDecision::NotATool);
				switch (answer.decision) {
				case QuackOauthToolDecision::Allowed:
					break;
				case QuackOauthToolDecision::NotATool:
					deny(GwError::A006, "not a registered tool: " + grammar.pack + "." + grammar.tool);
					break;
				case QuackOauthToolDecision::Denied:
				default: {
					// G4: a denial with the policy's own text, clamped like a hook's (review F10).
					auto detail =
					    answer.detail.empty() ? "policy denies " + grammar.pack + "." + grammar.tool : answer.detail;
					auto error = ClampCalloutDenial(answer.error, detail);
					deny(error, detail, answer.what);
				}
				}
			}
		}
		effective = RunAuthorizationHooks(state, who, admin, grammar, sql, deny);
	}
	QUACK_OAUTH_PAUSE("authz.before_return");
	// Review F3: the policy and hook call-outs above may have blocked while the session was revoked or
	// expired. Re-check before quack runs the statement (fail closed); the bound-plan guard checks
	// again at plan time for the window after this.
	switch (state.registry.Touch(connection_id, QuackOauthNowS(), QuackOauthNowMs(), nullptr)) {
	case quack_oauth::LookupStatus::Ok:
		break;
	case quack_oauth::LookupStatus::Expired:
		QuackOauthRequestSweep(state);
		deny(GwError::A003, "session expired during authorization");
	default:
		deny(GwError::A008, "session ended during authorization");
	}
	QUACK_OAUTH_PAUSE("authz.after_recheck");
	if (state.config.audit_allowed && introspection < 0) {
		QuackOauthAuditRecord ok;
		ok.event = "authz_ok";
		ok.principal = entry.principal;
		ok.kind = facts.kind;
		ok.object = facts.object;
		ok.sql_sha256 = facts.sql_sha256;
		ok.roles = facts.roles;
		QuackOauthAudit(state, std::move(ok), connection_id);
	}
	return effective;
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
	// I1 (F11): this statement carries the client's token and the server token as parameters, which a
	// profiler would print as constants. The host switches profiling off on every connection; if
	// anything switched it back on (a callback registered later), refuse before reading the arguments.
	auto &client_config = ClientConfig::GetConfig(context);
	if (client_config.enable_profiler) {
		client_config.enable_profiler = false;
		AuditDenied(*state, "security", GwError::A020, string(), string(), "profiling was on for quack's authn");
		Deny(GwError::A020, "profiling is on for quack's authentication connection");
	}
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

void RequireGatewayHostContextIfServing(ClientContext &context) {
	if (GetQuackOauthServer(*context.db) && !IsGatewayHostContext(context)) {
		if (HasQuackSession(context)) {
			Deny(GwError::A011); // a client: the catalogue text
		}
		// review F11: no quack session, so host code on a connection it forgot to mark
		Deny(GwError::A011, "this function runs only on a connection the gateway host marked as its own",
		     "Host code: call MarkGatewayHostContext on the connection first.");
	}
}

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
