#ifndef CPPHTTPLIB_OPENSSL_SUPPORT
#define CPPHTTPLIB_OPENSSL_SUPPORT
#endif

#include "quack_oauth_host.hpp"

#include <chrono>
#include <set>
#include <type_traits>

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include "duckdb/common/exception.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/client_config.hpp"
#include "duckdb/main/extension_callback_manager.hpp"
#include "duckdb/planner/extension_callback.hpp"
#include "duckdb/planner/planner_extension.hpp"

#include "quack_fetch_collector.hpp"
#include "quack_server.hpp"
#include "quack_session_state.hpp"
#include "quack_storage.hpp"
#include "quack_uri.hpp"

#include "gw_errors.hpp"
#include "server_sql_guard.hpp"
#include "test_hooks.hpp"
#include "secure_scrub.hpp"
#include "mbedtls_wrapper.hpp"

#ifndef QUACK_OAUTH_HOST_QUACK_COMMIT
#define QUACK_OAUTH_HOST_QUACK_COMMIT "unknown"
#endif

namespace duckdb {

// I6 termination relies on these quack 3bc63c0 members, public but not an API. A quack bump that
// changes them fails to compile here, before any test runs.
static_assert(std::is_same<decltype(QuackConnection::statement), QuackStatementState>::value,
              "quack bump: QuackConnection::statement changed; re-review IDENTITY-CONTRACT I6 step 2");
static_assert(std::is_same<decltype(QuackStatementState::stream), shared_ptr<QuackResultStream>>::value,
              "quack bump: QuackStatementState::stream changed; re-review I6 step 2");
static_assert(std::is_same<decltype(QuackStatementState::lock), annotated_mutex>::value,
              "quack bump: QuackStatementState::lock changed; re-review I6 step 2");
static_assert(std::is_same<decltype(QuackConnection::duckdb_connection), unique_ptr<Connection>>::value,
              "quack bump: QuackConnection::duckdb_connection changed; re-review I6 step 3");
static_assert(std::is_same<decltype(QuackConnection::lease_lock), annotated_mutex>::value,
              "quack bump: QuackConnection::lease_lock changed; re-review the lease-dead sweep");

using quack_oauth::GwError;
using quack_oauth::GwErrorText;

namespace {

// IDENTITY-CONTRACT I4, second layer (second security crew, item 3): runs on every bound plan of
// every connection, right after binding and before any optimizer (so no optimizer setting turns it
// off). On any context but the gateway's own (gw_host_context) it refuses a plan that reads a table
// function or calls a function on the I4 deny list or named quack_*. quack's callback connection
// (no quack session) may call exactly the two quack_oauth_server_* callbacks.
void BoundPlanGuard(PlannerExtensionInput &input, BoundStatement &statement) {
	auto &context = input.context;
	if (!statement.plan || IsGatewayHostContext(context)) {
		return;
	}
	auto state = GetQuackOauthServer(*context.db);
	if (!state) {
		return;
	}
	auto session = QuackSessionState::Get(context);
	auto denied = quack_oauth::FindDeniedInPlan(*statement.plan, !session);
	if (denied.empty()) {
		return;
	}
	QuackOauthAuditRecord record;
	record.event = "plan_denied";
	record.error_id = quack_oauth::GwErrorId(GwError::A011);
	record.code = quack_oauth::GwErrorCode(GwError::A011);
	record.detail = "reserved function " + denied;
	string connection_id;
	if (session) {
		connection_id = session->ConnectionId();
		for (auto &entry : QuackOauthRegistry(*state).Snapshot()) {
			if (entry.first == connection_id) {
				record.principal = entry.second.principal;
			}
		}
	}
	QuackOauthAudit(*state, record, connection_id);
	throw InvalidInputException(GwErrorText(GwError::A011, quack_oauth::DeniedFunctionClientWhat(denied)));
}

// The sentinel never heartbeats; only our sweeper checks leases, and it skips the sentinel.
constexpr idx_t kSentinelHeartbeatS = 10ull * 365 * 24 * 3600;

string RandomHexToken() {
	unsigned char bytes[32];
	if (RAND_bytes(bytes, sizeof(bytes)) != 1) {
		throw InternalException("quack_oauth host: no randomness for the server token");
	}
	static const char *digits = "0123456789abcdef";
	string out;
	out.reserve(64);
	for (auto b : bytes) {
		out.push_back(digits[b >> 4]);
		out.push_back(digits[b & 0xF]);
	}
	OPENSSL_cleanse(bytes, sizeof(bytes));
	return out;
}

// quack draws connection ids (bearer credentials, I8), server tokens and its HMAC key from DuckDB's
// EncryptionUtil. A statically linked host without httpfs has none: DuckDB then refuses (read-only
// crypto module), and its force_mbedtls_unsafe escape hatch generates them with a non-cryptographic
// RandomEngine. This state keeps mbedtls for the ciphers and draws random bytes from OpenSSL.
class CsprngAesState : public duckdb_mbedtls::MbedTlsWrapper::AESStateMBEDTLS {
public:
	explicit CsprngAesState(unique_ptr<EncryptionStateMetadata> metadata)
	    : AESStateMBEDTLS(std::move(metadata)) {
	}
	void GenerateRandomData(data_ptr_t data, idx_t len) override {
		if (RAND_bytes(data, static_cast<int>(len)) != 1) {
			throw InternalException("quack_oauth host: OpenSSL has no randomness");
		}
	}
};

class CsprngEncryptionUtil : public duckdb_mbedtls::MbedTlsWrapper::AESStateMBEDTLSFactory {
public:
	shared_ptr<EncryptionState> CreateEncryptionState(unique_ptr<EncryptionStateMetadata> metadata) const override {
		return make_shared_ptr<CsprngAesState>(std::move(metadata));
	}
};

// I1: quack runs its callbacks as `SELECT fn(?, ?, ?)` with the connection id, the client's bearer
// and the server token bound as parameters, on a throwaway connection. With the query profiler on,
// the plan (and so the profiler output) shows them as constants. Profiling is connection-local and
// locked (I0), so only host C++ can switch it on; this callback, registered at start and so after
// any earlier hook, switches it off again on every connection as it opens.
class ProfilingOffForEveryConnection : public ExtensionCallback {
public:
	void OnConnectionOpened(ClientContext &context) override {
		auto &config = ClientConfig::GetConfig(context);
		config.enable_profiler = false;
		config.profiler_save_location.clear();
	}
};

string ReadSetting(DatabaseInstance &db, const string &name) {
	Value value;
	if (!DBConfig::GetConfig(db).TryGetCurrentSetting(Identifier(name), value) || value.IsNull()) {
		return string();
	}
	return value.ToString();
}

void RunHostSql(Connection &connection, const string &sql) {
	auto result = connection.Query(sql);
	if (result->HasError()) {
		throw InvalidInputException(GwErrorText(GwError::A020, "the gateway could not configure quack"));
	}
}

} // namespace

QuackOauthHost::QuackOauthHost(DatabaseInstance &db_p, QuackOauthHostOptions options_p)
    : db(db_p), options(std::move(options_p)) {
}

QuackOauthHost::~QuackOauthHost() {
	StopInternal(); // never throws the hook re-entry error from a destructor
}

const char *QuackOauthHost::QuackCommit() {
	return QUACK_OAUTH_HOST_QUACK_COMMIT;
}

unique_ptr<QuackOauthHost> QuackOauthHost::Start(DatabaseInstance &db, QuackOauthHostOptions options) {
	auto host = unique_ptr<QuackOauthHost>(new QuackOauthHost(db, std::move(options)));
	host->StartInternal();
	return host;
}

bool QuackOauthHost::RandomSourceIsOurs() {
	// quack draws connection ids (bearer credentials, I8), its HMAC key and server tokens from here.
	auto &db_config = DBConfig::GetConfig(db);
	if (db_config.options.force_mbedtls) {
		return false;
	}
	auto util = db_config.encryption_util;
	return util && dynamic_cast<CsprngEncryptionUtil *>(util.get()) != nullptr;
}

bool QuackOauthHost::CallbacksAreOurs(string &which) {
	if (!RandomSourceIsOurs()) {
		which = "the random source";
		return false;
	}
	if (ReadSetting(db, "quack_authentication_function") != QUACK_OAUTH_AUTHN_FUNCTION) {
		which = "quack_authentication_function";
		return false;
	}
	if (ReadSetting(db, "quack_authorization_function") != QUACK_OAUTH_AUTHZ_FUNCTION) {
		which = "quack_authorization_function";
		return false;
	}
	if (ReadSetting(db, "quack_enable_reconnects") != "false") {
		which = "quack_enable_reconnects";
		return false;
	}
	if (ReadSetting(db, "lock_configuration") != "true" || !DBConfig::GetConfig(db).GetAllowedConfigs().empty()) {
		which = "lock_configuration";
		return false;
	}
	return true;
}

void QuackOauthHost::StartInternal() {
	QuackUri uri(options.listen_uri, options.tls);
	if (!options.tls && !uri.IsLocal()) {
		throw InvalidInputException(GwErrorText(
		    GwError::A020, "quack may listen on a non-loopback address only with TLS (listen.quack.tls)"));
	}
	auto &db_config = DBConfig::GetConfig(db);
	// Installed only where DuckDB has no random source yet; one that is there already, or the
	// force_mbedtls_unsafe switch, makes the start fail below (RandomSourceIsOurs).
	if (!db_config.encryption_util && !db_config.options.force_mbedtls) {
		db_config.encryption_util = make_shared_ptr<CsprngEncryptionUtil>();
	}
	db_config.GetCallbackManager().Register(make_shared_ptr<ProfilingOffForEveryConnection>());
	// I4 second layer, before quack can accept a connection. A no-op until this host serves.
	PlannerExtension plan_guard;
	plan_guard.post_bind_function = BoundPlanGuard;
	PlannerExtension::Register(db_config, plan_guard);
	auto token = RandomHexToken();
	try {
		state = ConfigureQuackOauthServer(db, options.identity, token);
		if (!RandomSourceIsOurs()) {
			QuackOauthAuditRecord record;
			record.event = "serving_refused";
			record.error_id = quack_oauth::GwErrorId(GwError::A020);
			record.code = quack_oauth::GwErrorCode(GwError::A020);
			record.detail = "random source is not the OpenSSL CSPRNG";
			QuackOauthAudit(*state, record, string());
			throw InvalidInputException(
			    GwErrorText(GwError::A020, "DuckDB's random source is not the gateway's OpenSSL CSPRNG"));
		}
		host_connection = make_uniq<Connection>(db);
		MarkGatewayHostContext(*host_connection->context);

		// I0: ours, set once. I6: no reconnect cache, short result TTL. I7: the HTTP pool outgrows the
		// session cap, so slow FETCHes cannot starve new connects.
		auto pool = 2 * QuackOauthConfig(*state).max_sessions + 32;
		RunHostSql(*host_connection, StringUtil::Format("SET GLOBAL quack_authentication_function = '%s'",
		                                                QUACK_OAUTH_AUTHN_FUNCTION));
		RunHostSql(*host_connection, StringUtil::Format("SET GLOBAL quack_authorization_function = '%s'",
		                                                QUACK_OAUTH_AUTHZ_FUNCTION));
		RunHostSql(*host_connection, "SET GLOBAL quack_enable_reconnects = false");
		RunHostSql(*host_connection,
		           StringUtil::Format("SET GLOBAL quack_result_ttl = %lld", (long long)options.result_ttl_s));
		RunHostSql(*host_connection,
		           StringUtil::Format("SET GLOBAL quack_server_max_connections = %llu", (unsigned long long)pool));
#ifdef QUACK_OAUTH_TEST_HOOKS
		if (std::getenv("QUACK_OAUTH_TEST_SABOTAGE_START")) {
			RunHostSql(*host_connection, "SET GLOBAL quack_authorization_function = 'quack_nop_authorization'");
		}
#endif
		// Settings change through gateway.yaml and a restart only: no session can change any.
		RunHostSql(*host_connection, "SET GLOBAL lock_configuration = true");

		string which;
		if (!CallbacksAreOurs(which)) {
			QuackOauthAuditRecord record;
			record.event = "serving_refused";
			record.error_id = quack_oauth::GwErrorId(GwError::A020);
			record.code = quack_oauth::GwErrorCode(GwError::A020);
			record.detail = which + " is not the gateway's at start";
			QuackOauthAudit(*state, record, string());
			throw InvalidInputException(GwErrorText(GwError::A020));
		}

		auto &info = QuackStorageExtensionInfo::GetState(db);
		auto &created =
		    info.CreateServer(*host_connection->context, uri, token, options.ssl_cert_file, options.ssl_key_file);
		server = &created;
		listen_uri = created.ListenUri().Uri();
		canonical_uri = created.ListenUri().CanonicalUri();
		// F3: quack exposes no instance identity, so we plant one. The sentinel is a quack connection
		// with a random id nobody else knows (a PREPARE on it would still get GW-A012); only this
		// QuackServer instance lists it, so a server re-created at the same URI is told apart.
		sentinel_id = RandomHexToken();
		created.CreateNewConnection(sentinel_id, QUACK_OAUTH_HOST_SENTINEL_CLIENT, kSentinelHeartbeatS);
		serving = true;
	} catch (...) {
		quack_oauth::SecureScrub(token);
		throw;
	}
	quack_oauth::SecureScrub(token);

	QuackOauthSetWakeup(*state, [this]() {
		std::lock_guard<std::mutex> guard(sweeper_mu);
		sweeper_wake = true;
		sweeper_cv.notify_all();
	});
	cleaner = std::thread([this]() { CleanupLoop(); });
	sweeper = std::thread([this]() { SweeperLoop(); });
}

void QuackOauthHost::CleanupLoop() {
	std::unique_lock<std::mutex> lock(cleanup_mu);
	while (true) {
		cleanup_cv.wait(lock, [&] { return cleanup_stop || !doomed.empty(); });
		if (doomed.empty()) {
			return; // stop requested and nothing left
		}
		auto next = std::move(doomed.front());
		doomed.pop_front();
		lock.unlock();
		QUACK_OAUTH_PAUSE("cleanup.before_destroy");
		next.reset(); // may block until the interrupted statement's producer ends
		lock.lock();
	}
}

void QuackOauthHost::Dispose(shared_ptr<QuackConnection> connection) {
	{
		std::lock_guard<std::mutex> guard(cleanup_mu);
		if (!cleanup_stop && doomed.size() < QuackOauthConfig(*state).max_sessions) {
			doomed.push_back(std::move(connection));
			cleanup_cv.notify_one();
			return;
		}
	}
	// Backpressure: the sweeper waits instead of piling up teardown work. Never under tick_mu (F8):
	// Tick hands its connections over only after releasing it.
	QUACK_OAUTH_PAUSE("teardown.inline");
	connection.reset();
}

void QuackOauthHost::Stop() {
	QuackOauthRefuseFromHook("QuackOauthHost::Stop");
	StopInternal();
}

void QuackOauthHost::StopInternal() {
	{
		std::lock_guard<std::mutex> guard(sweeper_mu);
		sweeper_stop = true;
		sweeper_cv.notify_all();
	}
	if (sweeper.joinable()) {
		sweeper.join();
	}
	if (state) {
		QuackOauthSetWakeup(*state, nullptr);
	}
	{
		std::lock_guard<std::mutex> guard(tick_mu);
		if (serving && host_connection) {
			serving = false;
			server = nullptr;
			QuackStorageExtensionInfo::GetState(db).StopServer(*host_connection->context, QuackUri(listen_uri));
		}
	}
	{
		std::lock_guard<std::mutex> guard(cleanup_mu);
		cleanup_stop = true;
		cleanup_cv.notify_all();
	}
	if (cleaner.joinable()) {
		cleaner.join(); // drains every queued teardown first
	}
}

bool QuackOauthHost::StopQuackServer(const string &reason) {
	QuackOauthRefuseFromHook("QuackOauthHost::StopQuackServer");
	std::lock_guard<std::mutex> guard(tick_mu);
	if (!host_connection) {
		return false;
	}
	auto stopped =
	    QuackStorageExtensionInfo::GetState(db).StopServer(*host_connection->context, QuackUri(listen_uri));
	if (serving) {
		StopServingLocked(reason);
	}
	return stopped;
}

bool QuackOauthHost::Serving() const {
	return serving;
}

const string &QuackOauthHost::ListenUri() const {
	return listen_uri;
}

Connection &QuackOauthHost::HostConnection() {
	return *host_connection;
}

void QuackOauthHost::RegisterAuthorizationHook(QuackOauthAuthorizationHook hook) {
	::duckdb::RegisterAuthorizationHook(*state, std::move(hook));
}

QuackOauthServerState &QuackOauthHost::State() {
	return *state;
}

void QuackOauthHost::SweeperLoop() {
	const auto interval = std::chrono::milliseconds(QuackOauthConfig(*state).sweep_interval_ms);
	while (true) {
		{
			std::unique_lock<std::mutex> lock(sweeper_mu);
			sweeper_cv.wait_for(lock, interval, [&] { return sweeper_stop || sweeper_wake; });
			if (sweeper_stop) {
				return;
			}
			sweeper_wake = false;
		}
		try {
			Tick();
		} catch (...) {
			// a failed tick is retried on the next one; it must never take the process down
		}
	}
}

void QuackOauthHost::SweepNow() {
	QuackOauthRefuseFromHook("QuackOauthHost::SweepNow");
	Tick();
}

void QuackOauthHost::StopServingLocked(const string &reason) {
	QuackOauthAuditRecord record;
	record.event = "serving_stopped";
	record.error_id = quack_oauth::GwErrorId(GwError::A020);
	record.code = quack_oauth::GwErrorCode(GwError::A020);
	record.detail = reason;
	QuackOauthAudit(*state, record, string());
	serving = false;
	server = nullptr;
	// Removes quack's server if it is still registered; never touches a pointer we no longer trust.
	QuackStorageExtensionInfo::GetState(db).StopServer(*host_connection->context, QuackUri(listen_uri));
}

void QuackOauthHost::Terminate(QuackServer &quack, const string &connection_id, quack_oauth::TerminateReason reason,
                               vector<shared_ptr<QuackConnection>> &doomed_out) {
	// Step 1 (TERMINATING) is done by the registry before we get here.
	auto connection = quack.GetConnection(connection_id);
	if (connection) {
		// Step 2: a FETCH waiting on, or arriving at, this stream gets GW-A008.
		{
			annotated_lock_guard<annotated_mutex> guard(connection->statement.lock);
			if (connection->statement.stream) {
				connection->statement.stream->buffer.SetError(
				    ErrorData(ExceptionType::INVALID_INPUT, GwErrorText(GwError::A008)));
			}
		}
		// Step 3.
		if (connection->duckdb_connection) {
			connection->duckdb_connection->Interrupt();
		}
	}
	QUACK_OAUTH_PAUSE("sweeper.after_interrupt");
	// Step 4.
	quack.DisconnectConnection(connection_id);
	// Step 5, once in-flight statement handlers have drained (else on a later tick).
	QuackOauthRegistry(*state).EraseIfDrained(connection_id);
	QuackOauthAuditRecord record;
	record.event = "session_terminated";
	record.error_id = quack_oauth::GwErrorId(GwError::A008);
	record.code = quack_oauth::GwErrorCode(GwError::A008);
	record.detail = quack_oauth::TerminateReasonName(reason);
	QuackOauthAudit(*state, record, connection_id);
	if (connection) {
		// ~QuackConnection joins the statement's producer: released by the caller after tick_mu (F8).
		doomed_out.push_back(std::move(connection));
	}
}

void QuackOauthHost::Tick() {
	vector<shared_ptr<QuackConnection>> doomed_here;
	{
		std::lock_guard<std::mutex> guard(tick_mu);
		TickLocked(doomed_here);
	}
	// F8: no QuackConnection is ever destroyed under tick_mu (~QuackConnection may wait for a producer
	// in a long SAP call); the cleanup worker takes them, or this thread once its queue is full.
	for (auto &connection : doomed_here) {
		Dispose(std::move(connection));
	}
}

void QuackOauthHost::TickLocked(vector<shared_ptr<QuackConnection>> &doomed_here) {
	if (!serving) {
		return;
	}
	string which;
	if (!CallbacksAreOurs(which)) {
		StopServingLocked(which + " drifted");
		return;
	}
	// Re-resolve the server on every tick, by instance (F3). quack exposes no lookup by URI and no
	// instance id, so the pointer from CreateServer is trusted only while quack still lists our
	// sentinel connection on our URI: a server stopped and re-created at the same URI does not have
	// it. Every stop through the host holds tick_mu; quack_stop is denied by I4 (parser walk and the
	// bound-plan guard), the only other way to remove the server.
	auto &info = QuackStorageExtensionInfo::GetState(db);
	bool present = false;
	for (auto &snapshot : info.ListServers()) {
		if (snapshot.listen_uri == listen_uri) {
			present = true;
		}
	}
	QUACK_OAUTH_PAUSE("tick.after_list");
	if (!present) {
		QuackOauthAuditRecord record;
		record.event = "serving_stopped";
		record.error_id = quack_oauth::GwErrorId(GwError::A020);
		record.code = quack_oauth::GwErrorCode(GwError::A020);
		record.detail = "the quack server is gone";
		QuackOauthAudit(*state, record, string());
		serving = false;
		server = nullptr;
		return;
	}
	auto snapshots = info.GetActiveConnectionSnaps();
	bool ours = false;
	for (auto &snapshot : snapshots) {
		if (snapshot.server_id == canonical_uri && snapshot.connection_id == sentinel_id) {
			ours = true;
		}
	}
	if (!ours) {
		// fail closed: stop whatever now listens on our URI, never touch the old pointer
		StopServingLocked("the quack server was replaced");
		return;
	}
	auto &quack = *server;

	quack_oauth::SweepInput input;
	input.now_s = QuackOauthNowS();
	input.now_ms = QuackOauthNowMs();
	input.interval_ms = QuackOauthConfig(*state).sweep_interval_ms;
	input.idle_timeout_ms = QuackOauthConfig(*state).idle_timeout_s * 1000;
	const auto now = steady_clock::now();
	for (auto &snapshot : snapshots) {
		if (snapshot.server_id != canonical_uri || snapshot.connection_id == sentinel_id) {
			continue;
		}
		input.live_ids.insert(snapshot.connection_id);
		auto connection = quack.GetConnection(snapshot.connection_id);
		if (connection) {
			annotated_lock_guard<annotated_mutex> lease_guard(connection->lease_lock);
			if (connection->LeaseExpiredLocked(now)) {
				input.lease_dead_ids.insert(snapshot.connection_id);
			}
		}
	}
	auto plan = QuackOauthRegistry(*state).Plan(input);
	for (auto &item : plan.terminate) {
		Terminate(quack, item.first, item.second, doomed_here);
	}
	for (auto &id : plan.orphans) {
		Terminate(quack, id, quack_oauth::TerminateReason::Orphan, doomed_here);
	}
	for (auto &id : plan.finish) {
		QuackOauthRegistry(*state).EraseIfDrained(id);
	}
	for (auto &item : plan.reaped) {
		QuackOauthAuditRecord record;
		record.event = "session_reaped";
		record.principal = item.second.principal;
		record.detail = quack_oauth::SessionStateName(item.second.state);
		QuackOauthAudit(*state, record, item.first);
	}
}

idx_t QuackOauthHost::Revoke(const string &principal) {
	auto ids = QuackOauthRegistry(*state).Revoke(principal, QuackOauthNowS());
	QuackOauthAuditRecord record;
	record.event = "identity_revoked";
	record.principal = principal;
	record.detail = std::to_string(ids.size()) + " session(s)";
	QuackOauthAudit(*state, record, string());
	QuackOauthRequestSweep(*state);
	return ids.size();
}

vector<QuackOauthSessionInfo> QuackOauthHost::Sessions() {
	vector<QuackOauthSessionInfo> result;
	auto now_ms = QuackOauthNowMs();
	for (auto &kv : QuackOauthRegistry(*state).Snapshot()) {
		QuackOauthSessionInfo info;
		info.session_hmac = QuackOauthSessionHmac(*state, kv.first);
		info.principal = kv.second.principal;
		info.state = quack_oauth::SessionStateName(kv.second.state);
		info.exp_s = kv.second.exp_s;
		info.age_ms = now_ms - kv.second.created_ms;
		info.idle_ms = kv.second.last_activity_ms ? now_ms - kv.second.last_activity_ms : 0;
		result.push_back(std::move(info));
	}
	return result;
}

QuackOauthLiveSession::QuackOauthLiveSession(shared_ptr<QuackOauthServerState> state_p, string connection_id_p,
                                             quack_oauth::SessionEntry entry_p)
    : state(std::move(state_p)), connection_id(std::move(connection_id_p)), entry(std::move(entry_p)) {
}

QuackOauthLiveSession::~QuackOauthLiveSession() {
	QuackOauthRegistry(*state).Leave(connection_id);
}

unique_ptr<QuackOauthLiveSession> RequireLiveQuackSession(ClientContext &context) {
	auto session = QuackSessionState::Get(context);
	if (!session) {
		throw InvalidInputException(GwErrorText(GwError::A012, "this statement does not run in a quack session"));
	}
	auto state = GetQuackOauthServer(*context.db);
	if (!state) {
		throw InvalidInputException(GwErrorText(GwError::A020, "server-callback mode is not configured"));
	}
	quack_oauth::SessionEntry entry;
	auto status = QuackOauthRegistry(*state).Enter(session->ConnectionId(), QuackOauthNowS(), &entry);
	switch (status) {
	case quack_oauth::LookupStatus::Ok:
		break;
	case quack_oauth::LookupStatus::Expired:
		QuackOauthRequestSweep(*state);
		throw InvalidInputException(GwErrorText(GwError::A003));
	default:
		throw InvalidInputException(GwErrorText(GwError::A008));
	}
	auto guard = make_uniq<QuackOauthLiveSession>(state, session->ConnectionId(), std::move(entry));
	if (context.IsInterrupted()) {
		throw InvalidInputException(GwErrorText(GwError::A008));
	}
	return guard;
}

} // namespace duckdb
