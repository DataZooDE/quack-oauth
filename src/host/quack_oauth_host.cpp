#include "quack_oauth_host.hpp"
#include "server_callback_internal.hpp"

#include <chrono>
#include <set>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include "duckdb/common/error_data.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/query_parameters.hpp"
#include "duckdb/main/client_config.hpp"
#include "duckdb/main/extension_callback_manager.hpp"
#include "duckdb/main/extension_manager.hpp"
#include "duckdb/planner/extension_callback.hpp"
#include "duckdb/planner/planner_extension.hpp"

// quack's header, for QuackSessionState only: inline, read through the ClientContext. No quack symbol
// is linked (P27, §8).
#include "quack_session_state.hpp"

#include "gw_errors.hpp"
#include "http_send.hpp"
#include "quack_oauth_wire.hpp"
#include "server_sql_guard.hpp"
#include "test_hooks.hpp"
#include "secure_scrub.hpp"
#include "mbedtls_wrapper.hpp"

#ifndef QUACK_OAUTH_HOST_QUACK_COMMIT
#define QUACK_OAUTH_HOST_QUACK_COMMIT "unknown"
#endif

namespace duckdb {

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
	// F7: the state comes from this planner extension's own info, no lookup and no process-wide lock.
	auto state = QuackOauthServerFromPlannerInfo(input.info);
	if (!state) {
		return;
	}
	auto session = QuackSessionState::Get(context);
	bool is_peer = false;
	if (session) {
		is_peer = QuackOauthIsPeerSession(*state, session->ConnectionId());
		if (!is_peer) {
			// Review F3: every client statement, admin SQL included, plans only on a BOUND, unexpired
			// session. Closes the window between authz's last check and the plan (a revoke, an expiry).
			quack_oauth::SessionEntry entry;
			auto &registry = QuackOauthRegistry(*state);
			const bool known = registry.Lookup(session->ConnectionId(), &entry);
			if (!known || entry.state != quack_oauth::SessionState::Bound || QuackOauthNowS() >= entry.exp_s) {
				const auto error = !known ? GwError::A012 : entry.state == quack_oauth::SessionState::Bound
				                                                ? GwError::A003
				                                                : GwError::A008;
				QuackOauthAuditRecord record;
				record.event = "plan_denied";
				record.error_id = quack_oauth::GwErrorId(error);
				record.code = quack_oauth::GwErrorCode(error);
				record.principal = entry.principal;
				record.detail = !known ? "unknown connection id" : "session not live at plan time";
				QuackOauthAudit(*state, record, session->ConnectionId());
				if (error == GwError::A003) {
					QuackOauthRequestSweep(*state);
				}
				throw InvalidInputException(GwErrorText(error));
			}
		}
	}
	auto denied = quack_oauth::FindDeniedInPlan(*statement.plan, !session, is_peer);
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
		quack_oauth::SessionEntry entry;
		if (QuackOauthRegistry(*state).Lookup(connection_id, &entry)) {
			record.principal = entry.principal;
		}
	}
	QuackOauthAudit(*state, record, connection_id);
	if (!session) {
		// review F11: no quack session and not marked: host code on a connection it forgot to mark
		throw InvalidInputException(GwErrorText(GwError::A011,
		                                        "this function runs only on a connection the gateway host marked "
		                                        "as its own",
		                                        "Host code: call MarkGatewayHostContext on the connection first."));
	}
	throw InvalidInputException(GwErrorText(GwError::A011, quack_oauth::DeniedFunctionClientWhat(denied)));
}

// The sentinel never heartbeats: quack checks a lease only when a message for it arrives, and no
// message ever does.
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


// A result drained into rows (DuckDB 2.0 results stream). `error` is set instead of throwing.
struct Rows {
	string error;
	vector<vector<Value>> rows;
};

Rows Drain(unique_ptr<QueryResult> result) {
	Rows out;
	if (result->HasError()) {
		out.error = result->GetError();
		return out;
	}
	while (auto chunk = result->Fetch()) {
		if (chunk->size() == 0) {
			break;
		}
		for (idx_t r = 0; r < chunk->size(); r++) {
			vector<Value> row;
			for (idx_t c = 0; c < chunk->ColumnCount(); c++) {
				row.push_back(chunk->GetValue(c, r));
			}
			out.rows.push_back(std::move(row));
		}
	}
	if (result->HasError()) {
		out.error = result->GetError();
	}
	return out;
}

Rows Run(Connection &connection, const string &sql) {
	return Drain(connection.Query(sql));
}

// With bound parameters $1, $2, ...: values never enter the SQL text (I1: the query log).
Rows Run(Connection &connection, const string &sql, vector<Value> values) {
	// What Connection::Query(sql, args...) does, for a runtime-sized list.
	identifier_map_t<BoundParameterData> named;
	for (idx_t i = 0; i < values.size(); i++) {
		named[Identifier(std::to_string(i + 1))] = BoundParameterData(values[i]);
	}
	QueryParameters parameters;
	parameters.statement_args = named;
	auto result = Drain(connection.context->Query(sql, parameters));
	for (auto &value : values) {
		value = Value();
	}
	named.clear();
	return result;
}

// Every refusal to start serving: audited (serving_refused) and thrown as GW-A020. `client_what` is
// what the operator reads; `fix` replaces the catalogue's "Internal: ..." fix where the cause is the
// operator's configuration, not drift or an attack (review F8).
[[noreturn]] void RefuseToServe(QuackOauthServerState *state, const string &detail, const string &client_what,
                                const string &fix = string()) {
	if (state) {
		QuackOauthAuditRecord record;
		record.event = "serving_refused";
		record.error_id = quack_oauth::GwErrorId(GwError::A020);
		record.code = quack_oauth::GwErrorCode(GwError::A020);
		record.detail = detail;
		QuackOauthAudit(*state, record, string());
	}
	throw InvalidInputException(GwErrorText(GwError::A020, client_what, fix));
}

constexpr const char *kListenerConfigFix = "Fix the gateway's quack listener settings (listen.quack) and start it again.";

// quack's error text, with the server token taken out wherever it appears (I1): quack_serve gets the
// token as a parameter, and its errors must never carry it into the audit or an exception.
string Redacted(string text, const string &token) {
	if (!token.empty()) {
		for (size_t pos = 0; (pos = text.find(token, pos)) != string::npos;) {
			text.replace(pos, token.size(), "<redacted>");
		}
	}
	return text;
}

// The first certificate of a PEM file, which is the listener's own: the ones after it are its authorities. Empty if
// there is none.
string FirstCertificate(const string &path) {
	string pem;
	std::unique_ptr<BIO, decltype(&BIO_free)> file(BIO_new_file(path.c_str(), "rb"), BIO_free);
	std::unique_ptr<X509, decltype(&X509_free)> certificate(
	    file ? PEM_read_bio_X509(file.get(), nullptr, nullptr, nullptr) : nullptr, X509_free);
	std::unique_ptr<BIO, decltype(&BIO_free)> out(BIO_new(BIO_s_mem()), BIO_free);
	if (certificate && out && PEM_write_bio_X509(out.get(), certificate.get()) == 1) {
		char *data = nullptr;
		const auto size = BIO_get_mem_data(out.get(), &data);
		pem.assign(data, static_cast<size_t>(size));
	}
	ERR_clear_error();
	return pem;
}

void RunHostSql(QuackOauthServerState *state, Connection &connection, const string &sql) {
	auto result = connection.Query(sql);
	if (result->HasError()) {
		RefuseToServe(state, "configuring quack failed: " + sql + ": " + result->GetError(),
		              "the gateway could not configure quack: " + result->GetError());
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

void QuackOauthHost::RequireLoadedQuack() {
	// §8 / P27: quack is the gateway's pinned, LOADed release file. The wire messages and the header
	// this host uses are verified against one quack build; refuse any other.
	// Read from the extension manager, not duckdb_extensions(): that function lists the extension
	// directory, which erpl-gateway's enable_external_access=false (P29, set before Start) refuses.
	string version;
	bool loaded = false;
	if (auto info = ExtensionManager::Get(db).GetExtensionInfo("quack")) {
		std::lock_guard<std::mutex> guard(info->lock);
		loaded = info->is_loaded;
		if (loaded && info->install_info) {
			version = info->install_info->version;
		}
	}
	if (!loaded) {
		RefuseToServe(state.get(), "quack is not loaded", "quack is not loaded");
	}
	string expected = QuackCommit();
	if (expected != "unknown" && version.compare(0, expected.size(), expected) != 0) {
		RefuseToServe(state.get(), "quack build " + version + " is not " + expected,
		              "the loaded quack is not the build this gateway was made for");
	}
}

QuackOauthHost::SelfAnswer QuackOauthHost::SendToSelf(const string &body) {
	SelfAnswer answer;
	quack_oauth::IHttpClient::PostRequest request;
	request.url =
	    string(options.tls ? "https" : "http") + "://" + self_host + ":" + std::to_string(self_port) + "/quack";
	request.body = body;
	request.content_type = "application/vnd.duckdb";
	SendOptions how;
	how.repeat = datazoo::http::Repeat::NEVER; // and so on a connection of its own
	how.max_retries = 0;
	how.transport.read_timeout = std::chrono::seconds(std::max<int64_t>(1, options.self_message_timeout_s));
	if (!self_certificate.empty()) {
		how.transport.pinned_cert_pem = self_certificate;
	} else if (options.tls) {
		// quack made the pair itself: nothing to verify against, and the target is our own listen address
		how.transport.verify_server = false;
	}
	// The host's own listener, so no data leaves the process whatever enable_external_access says. The whole message
	// may take as long as its steps: connect, write, and quack's answer.
	const HostCaller caller(db,
	                        std::chrono::steady_clock::now() + how.transport.connect_timeout + std::chrono::seconds(5) +
	                            how.transport.read_timeout,
	                        HostAccess::ALLOWED_BY_HOST);
	quack_oauth::IHttpClient::Answer result;
	try {
		result = Send(caller, "POST", request, how);
	} catch (const std::exception &error) { // on the cleanup worker nobody else catches it
		result = quack_oauth::IHttpClient::Answer::None(ErrorData(error).RawMessage());
	}
	quack_oauth::SecureScrub(request.body);
	if (!result) {
		answer.error = "transport: " + result.Reason();
		return answer;
	}
	if (result->status_code != 200) {
		answer.error = "http " + std::to_string(result->status_code);
		return answer;
	}
	try {
		auto decoded = quack_oauth::wire::DecodeResponse(result->body);
		answer.delivered = true;
		answer.type = decoded.type;
		answer.error = decoded.error;
	} catch (std::exception &ex) {
		answer.error = "undecodable answer";
	}
	return answer;
}

void QuackOauthHost::PlantSentinel() {
	// F3: quack exposes no instance identity, so we plant one through its own protocol. The sentinel is
	// a quack connection admitted by our authn callback for a one-time secret, with an id nobody else
	// knows (a PREPARE on it gets GW-A012); only this quack server instance lists it, so a server
	// re-created at the same URI is told apart.
	auto secret = RandomHexToken();
	QuackOauthArmSentinel(*state, secret);
	auto request = quack_oauth::wire::EncodeConnectionRequest(secret, DuckDB::LibraryVersion(), DuckDB::Platform(),
	                                                          QUACK_OAUTH_HOST_SENTINEL_CLIENT, kSentinelHeartbeatS);
	quack_oauth::SecureScrub(secret);
	auto answer = SendToSelf(request);
	quack_oauth::SecureScrub(request);
	sentinel_id = QuackOauthTakeSentinelId(*state);
	if (!answer.delivered ||
	    answer.type != static_cast<uint8_t>(quack_oauth::wire::MessageType::CONNECTION_RESPONSE) || sentinel_id.empty()) {
		RefuseToServe(state.get(), "the instance sentinel could not connect: " + answer.error,
		              "the gateway could not verify its quack server");
	}
	auto rows = Run(*sweeper_connection, "SELECT server_id FROM quack_active_connections() WHERE connection_id = $1",
	                {Value(sentinel_id)});
	if (!rows.error.empty() || rows.rows.size() != 1 || rows.rows[0][0].IsNull()) {
		RefuseToServe(state.get(), "quack does not list the instance sentinel",
		              "the gateway could not verify its quack server");
	}
	server_id = rows.rows[0][0].ToString();
}

void QuackOauthHost::StartInternal() {
	if (options.peer_authenticator) {
		if (!options.peer_authorizer) {
			throw InvalidInputException("quack_oauth: peer_authorizer is required when peer_authenticator is set");
		}
		if (options.max_peer_sessions == 0) {
			throw InvalidInputException("quack_oauth: max_peer_sessions must be positive when peer_authenticator is set");
		}
	}
	auto &db_config = DBConfig::GetConfig(db);
	auto token = RandomHexToken();
	// Whether quack_serve succeeded: from then on a failure must stop quack's server again (F3).
	bool created = false;
	try {
		// F3: one host per database, checked before anything is changed. Registers the I4 second layer
		// (the bound-plan guard), before quack can accept a connection.
		state = InstallQuackOauthServer(db, options.identity, token, BoundPlanGuard);
		// Review F4: the host's hooks are in force before quack's callbacks are ours and before
		// quack_serve opens the port. Checked up front, so a bad one fails Start before anything listens.
		for (auto &hook : options.authorization_hooks) {
			::duckdb::RegisterAuthorizationHook(*state, hook);
		}
		if (options.peer_authenticator) {
			QuackOauthPeerHooks peer_hooks;
			peer_hooks.authenticator = options.peer_authenticator;
			peer_hooks.authorizer = options.peer_authorizer;
			peer_hooks.on_disconnected = options.on_peer_disconnected;
			peer_hooks.max_peer_sessions = options.max_peer_sessions;
			QuackOauthSetPeerHooks(*state, std::move(peer_hooks));
		}
		// Installed only where DuckDB has no random source yet; one that is there already, or the
		// force_mbedtls_unsafe switch, makes the start fail below (RandomSourceIsOurs).
		if (!db_config.encryption_util && !db_config.options.force_mbedtls) {
			db_config.encryption_util = make_shared_ptr<CsprngEncryptionUtil>();
		}
		bool profiling_off = false;
		for (auto &callback : db_config.GetCallbackManager().ExtensionCallbacks()) {
			profiling_off = profiling_off || dynamic_cast<ProfilingOffForEveryConnection *>(callback.get());
		}
		if (!profiling_off) { // once per database, also when an earlier start failed
			db_config.GetCallbackManager().Register(make_shared_ptr<ProfilingOffForEveryConnection>());
		}
		host_connection = make_uniq<Connection>(db);
		MarkGatewayHostContext(*host_connection->context);
		sweeper_connection = make_uniq<Connection>(db);
		MarkGatewayHostContext(*sweeper_connection->context);
		RequireLoadedQuack();
		if (!RandomSourceIsOurs()) {
			RefuseToServe(state.get(), "random source is not the OpenSSL CSPRNG",
			              "DuckDB's random source is not the gateway's OpenSSL CSPRNG");
		}

		// quack parses the URI; I8: plain text only on loopback.
		auto parsed = Run(*host_connection, "SELECT u.host, u.port, u.ipv6 FROM (SELECT quack_uri_parser($1, $2) AS u)",
		                  {Value(options.listen_uri), Value::BOOLEAN(options.tls)});
		if (!parsed.error.empty() || parsed.rows.size() != 1) {
			RefuseToServe(state.get(), "quack_uri_parser failed: " + parsed.error,
			              "the quack listen URI is not valid: " + parsed.error, kListenerConfigFix);
		}
		auto host = parsed.rows[0][0].ToString();
		auto lower = StringUtil::Lower(host);
		bool local = lower == "localhost" || host == "127.0.0.1" || host == "::1";
		if (!options.tls && !local) {
			RefuseToServe(state.get(), "plain-text listener on a non-loopback address",
			              "quack may listen on a non-loopback address only with TLS (listen.quack.tls)",
			              kListenerConfigFix);
		}
		bool ipv6 = parsed.rows[0][2].GetValue<bool>();
		if (host == "0.0.0.0" || host.empty()) {
			self_host = "127.0.0.1";
		} else if (host == "::") {
			self_host = "[::1]";
		} else {
			self_host = ipv6 ? "[" + host + "]" : host;
		}

		// I0: ours, set once. I6: no reconnect cache, short result TTL. I7: the HTTP pool outgrows the
		// session cap, so slow FETCHes cannot starve new connects.
		auto pool = 2 * QuackOauthConfig(*state).max_sessions + 32 +
		            (options.peer_authenticator ? 2 * options.max_peer_sessions : 0);
		RunHostSql(state.get(), *host_connection, StringUtil::Format("SET GLOBAL quack_authentication_function = '%s'",
		                                                QUACK_OAUTH_AUTHN_FUNCTION));
		RunHostSql(state.get(), *host_connection, StringUtil::Format("SET GLOBAL quack_authorization_function = '%s'",
		                                                QUACK_OAUTH_AUTHZ_FUNCTION));
		RunHostSql(state.get(), *host_connection, "SET GLOBAL quack_enable_reconnects = false");
		RunHostSql(state.get(), *host_connection,
		           StringUtil::Format("SET GLOBAL quack_result_ttl = %lld", (long long)options.result_ttl_s));
		RunHostSql(state.get(), *host_connection,
		           StringUtil::Format("SET GLOBAL quack_server_max_connections = %llu", (unsigned long long)pool));
#ifdef QUACK_OAUTH_TEST_HOOKS
		if (std::getenv("QUACK_OAUTH_TEST_SABOTAGE_START")) {
			RunHostSql(state.get(), *host_connection, "SET GLOBAL quack_authorization_function = 'quack_nop_authorization'");
		}
#endif
		// Settings change through gateway.yaml and a restart only: no session can change any.
		RunHostSql(state.get(), *host_connection, "SET GLOBAL lock_configuration = true");

		string which;
		if (!CallbacksAreOurs(which)) {
			RefuseToServe(state.get(), which + " is not the gateway's at start", which + " is not the gateway's");
		}

		// I1 (§8): the token reaches quack as a bound parameter of quack_serve on the host's own
		// connection: never in the SQL text (the query log), and profiling is off on every connection
		// the host did not switch on itself. The result row echoes the token: only listen_uri is read,
		// and the drained rows are scrubbed.
		string serve_sql = "SELECT listen_uri FROM quack_serve($1, token = $2, disable_ssl = $3, "
		                   "allow_other_hostname = $4";
		vector<Value> args {Value(options.listen_uri), Value(token), Value::BOOLEAN(!options.tls),
		                    Value::BOOLEAN(!local)};
		if (!options.ssl_cert_file.empty() || !options.ssl_key_file.empty()) {
			serve_sql += ", ssl_cert_file = $5, ssl_key_file = $6";
			args.push_back(Value(options.ssl_cert_file));
			args.push_back(Value(options.ssl_key_file));
		}
		serve_sql += ")";
		auto served = Run(*host_connection, serve_sql, std::move(args));
		if (!served.error.empty() || served.rows.size() != 1) {
			// review F8: quack's own reason (a port in use, a certificate it cannot read), token removed
			auto reason = Redacted(served.error.empty() ? "quack_serve returned no listener" : served.error, token);
			RefuseToServe(state.get(), "quack_serve failed: " + reason, "the gateway could not start quack: " + reason,
			              kListenerConfigFix);
		}
		listen_uri = served.rows[0][0].ToString();
		created = true;
		QUACK_OAUTH_PAUSE("start.after_serve"); // review F4 test: quack listens, Start not returned
		QUACK_OAUTH_FAIL_POINT("start.after_serve");
		auto port_rows = Run(*host_connection, "SELECT (quack_uri_parser($1, $2)).port",
		                     {Value(listen_uri), Value::BOOLEAN(options.tls)});
		if (!port_rows.error.empty() || port_rows.rows.size() != 1) {
			RefuseToServe(state.get(), "quack_uri_parser failed on " + listen_uri + ": " + port_rows.error,
			              "the gateway could not read quack's listen address");
		}
		self_port = port_rows.rows[0][0].GetValue<int32_t>();
		if (options.tls && !options.ssl_cert_file.empty()) {
			self_certificate = FirstCertificate(options.ssl_cert_file);
			if (self_certificate.empty()) {
				RefuseToServe(state.get(), "ssl_cert_file has no certificate that can be read",
				              "the gateway could not verify its quack server", kListenerConfigFix);
			}
		}
		serving = true;
		PlantSentinel();
	} catch (...) {
		quack_oauth::SecureScrub(token);
		serving = false;
		if (created) {
			QuackStopLocked(); // no sweeper yet: nothing else holds tick_mu
		}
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
		Terminate(next); // may block until the interrupted statement's producer ends
		lock.lock();
		terminating.erase(next.connection_id);
	}
}

void QuackOauthHost::Dispose(Termination termination) {
	{
		std::lock_guard<std::mutex> guard(cleanup_mu);
		if (!terminating.insert(termination.connection_id).second) {
			return; // queued or in flight already
		}
		auto queue_max = options.teardown_queue_max ? options.teardown_queue_max : QuackOauthConfig(*state).max_sessions;
		if (!cleanup_stop && doomed.size() < queue_max) {
			doomed.push_back(std::move(termination));
			cleanup_cv.notify_one();
			return;
		}
	}
	// Backpressure: the sweeper waits instead of piling up teardown work. Never under tick_mu (F8):
	// Tick hands its sessions over only after releasing it.
	QUACK_OAUTH_PAUSE("teardown.inline");
	Terminate(termination);
	std::lock_guard<std::mutex> guard(cleanup_mu);
	terminating.erase(termination.connection_id);
}

void QuackOauthHost::Stop() {
	QuackOauthRefuseFromHook("QuackOauthHost::Stop");
	StopInternal();
}

bool QuackOauthHost::QuackStopLocked() {
	if (!sweeper_connection || listen_uri.empty()) {
		return false;
	}
	auto rows = Run(*sweeper_connection, "SELECT status FROM quack_stop($1)", {Value(listen_uri)});
	return rows.error.empty() && !rows.rows.empty() &&
	       StringUtil::StartsWith(rows.rows[0][0].ToString(), "Stopped listening");
}

void QuackOauthHost::StopInternal() {
	// F1: first, so no authz or revoke thread can run the wake-up (it captures `this`) once this
	// returns: SetWakeup takes wake_mu, under which a wake-up in flight runs.
	if (state) {
		QuackOauthSetWakeup(*state, nullptr);
		// A connect that waits for signing keys ends now, before quack stops and the database may close.
		QuackOauthStopFetches(*state);
	}
	{
		std::lock_guard<std::mutex> guard(sweeper_mu);
		sweeper_stop = true;
		sweeper_cv.notify_all();
	}
	if (sweeper.joinable()) {
		sweeper.join();
	}
	vector<string> disconnected_peers;
	{
		std::lock_guard<std::mutex> guard(tick_mu);
		if (serving) {
			serving = false;
			QuackStopLocked();
		}
		if (state) {
			disconnected_peers = QuackOauthTakeAllPeerSessions(*state);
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
	if (state && !disconnected_peers.empty()) {
		QuackOauthAuditBuffer audit;
		for (auto &id : disconnected_peers) {
			QuackOauthAuditRecord record;
			record.event = "peer_disconnected";
			record.detail = "host stopped";
			audit.Add(std::move(record), id);
		}
		audit.EmitTo(*state);
		for (auto &id : disconnected_peers) {
			NotifyPeerDisconnected(id);
		}
	}
}

bool QuackOauthHost::StopQuackServer(const string &reason) {
	QuackOauthRefuseFromHook("QuackOauthHost::StopQuackServer");
	QuackOauthAuditBuffer audit;
	vector<string> disconnected_peers;
	bool stopped = false;
	{
		std::lock_guard<std::mutex> guard(tick_mu);
		if (!serving) {
			return false; // F9: whatever listens on our URI now is not ours to stop
		}
		stopped = StopServingLocked(reason, audit, disconnected_peers);
	}
	audit.EmitTo(*state);
	for (auto &id : disconnected_peers) {
		NotifyPeerDisconnected(id);
	}
	NotifyServingStopped(reason);
	return stopped;
}

void QuackOauthHost::NotifyServingStopped(const string &reason) {
	if (!options.on_serving_stopped) {
		return;
	}
	QuackOauthCalloutScope scope; // a call-out: no host lock held, host methods refuse to run
	try {
		options.on_serving_stopped(reason);
	} catch (...) {
		// the gateway's notification must not change the host's state
	}
}

void QuackOauthHost::NotifyPeerDisconnected(const string &connection_id) {
	if (!options.on_peer_disconnected) {
		return;
	}
	QuackOauthCalloutScope scope; // a call-out: no host lock held, host methods refuse to run
	try {
		options.on_peer_disconnected(connection_id);
	} catch (...) {
		// peer disconnect notification must not change the host's state
	}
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

QuackOauthVerifyOutcome QuackOauthHost::VerifyBearerToken(const string &bearer_token) {
	if (!state) {
		QuackOauthVerifyOutcome out;
		out.error = GwError::A020;
		out.detail = "host is not started";
		return out;
	}
	return QuackOauthVerifyBearerToken(*state, bearer_token);
}

#ifdef QUACK_OAUTH_TEST_HOOKS
QuackOauthServerState &QuackOauthHost::State() {
	return *state;
}
#endif

idx_t QuackOauthHost::QuackSessionCount() {
	Connection connection(db);
	MarkGatewayHostContext(*connection.context);
	auto rows = Run(connection,
	                "SELECT count(*) FROM quack_active_connections() WHERE server_id = $1 AND "
	                "connection_id IS DISTINCT FROM $2",
	                {Value(server_id), Value(sentinel_id)});
	if (!rows.error.empty() || rows.rows.empty()) {
		throw InvalidInputException(GwErrorText(GwError::A020, "quack's session list is not readable"));
	}
	return rows.rows[0][0].GetValue<idx_t>();
}

vector<QuackOauthJwksPrefetchResult> QuackOauthHost::PrefetchJwks(std::chrono::milliseconds timeout) {
	QuackOauthRefuseFromHook("QuackOauthHost::PrefetchJwks");
	const auto ms = std::max<int64_t>(0, timeout.count());
	return QuackOauthPrefetchJwks(*state, std::chrono::steady_clock::now() + std::chrono::milliseconds(ms), ms);
}

QuackOauthHostMetrics QuackOauthHost::Metrics() {
	QuackOauthHostMetrics m;
	m.termination_undelivered_total = termination_undelivered_total.load();
	auto now_ms = QuackOauthNowMs();
	std::lock_guard<std::mutex> guard(undelivered_mu);
	m.sessions_undelivered = undelivered.size();
	for (auto &kv : undelivered) {
		m.oldest_undelivered_ms = std::max<int64_t>(m.oldest_undelivered_ms, now_ms - kv.second.first_failure_ms);
	}
	return m;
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

bool QuackOauthHost::StopServingLocked(const string &reason, QuackOauthAuditBuffer &audit,
                                       vector<string> &disconnected_peers) {
	QuackOauthAuditRecord record;
	record.event = "serving_stopped";
	record.error_id = quack_oauth::GwErrorId(GwError::A020);
	record.code = quack_oauth::GwErrorCode(GwError::A020);
	record.detail = reason;
	audit.Add(std::move(record));
	serving = false;
	if (state) {
		auto remaining = QuackOauthTakeAllPeerSessions(*state);
		for (auto &id : remaining) {
			QuackOauthAuditRecord p;
			p.event = "peer_disconnected";
			p.detail = reason;
			audit.Add(std::move(p), id);
			disconnected_peers.push_back(std::move(id));
		}
	}
	// Removes whatever quack serves on our URI now (ours, or one that replaced it).
	return QuackStopLocked();
}

void QuackOauthHost::Terminate(const Termination &termination) {
	auto &id = termination.connection_id;
	// Step 1 (TERMINATING) is done by the registry before we get here: from then on authz refuses
	// every statement on this id with GW-A008, whatever quack does (fail closed).
	// Steps 2+3: quack's own CANCEL ends the running statement (AbortStatement + Interrupt; the client
	// sees "Interrupted: query was cancelled"). It returns once the producer has stopped.
	auto cancel = SendToSelf(quack_oauth::wire::EncodeCancel(id));
	QUACK_OAUTH_PAUSE("sweeper.after_interrupt");
	// Step 4: quack drops the connection.
	auto disconnect = SendToSelf(quack_oauth::wire::EncodeDisconnect(id));
	using quack_oauth::wire::MessageType;
	bool gone = disconnect.delivered && (disconnect.type == static_cast<uint8_t>(MessageType::SUCCESS_RESPONSE) ||
	                                     disconnect.error == "Invalid connection id" ||
	                                     disconnect.error == "Connection heartbeat lease expired" ||
	                                     disconnect.error == "Connection does not exist / already disconnected");
	if (!gone && serving) {
		// Review F4 (owner decision 2026-12-11): quack may still hold it. Never stop serving over this: the
		// entry stays TERMINATING (authz refuses it), the next tick sees it live and tries again, and the
		// operator is alerted, warning first, critical after termination_alert_after attempts.
		Undelivered now;
		{
			std::lock_guard<std::mutex> guard(undelivered_mu);
			auto &u = undelivered[id];
			if (u.attempts == 0) {
				u.first_failure_ms = QuackOauthNowMs();
			}
			u.attempts++;
			now = u;
		}
		termination_undelivered_total++;
		QuackOauthAuditRecord record;
		record.event = "termination_undelivered";
		record.error_id = quack_oauth::GwErrorId(GwError::A008);
		record.code = quack_oauth::GwErrorCode(GwError::A008);
		record.severity = now.attempts >= std::max<idx_t>(1, options.termination_alert_after) ? "critical" : "warning";
		quack_oauth::SessionEntry entry;
		if (QuackOauthRegistry(*state).Lookup(id, &entry)) {
			record.principal = entry.principal;
		}
		record.detail = string(quack_oauth::TerminateReasonName(termination.reason)) + "; attempt " +
		                std::to_string(now.attempts) + "; failing for " +
		                std::to_string(QuackOauthNowMs() - now.first_failure_ms) + " ms; cancel " +
		                (cancel.delivered ? "answered" : cancel.error) + "; disconnect " +
		                disconnect.error;
		QuackOauthAudit(*state, record, id);
		return;
	}
	{
		std::lock_guard<std::mutex> guard(undelivered_mu);
		undelivered.erase(id);
	}
	// Step 5, once in-flight statement handlers have drained (else on a later tick).
	QuackOauthRegistry(*state).EraseIfDrained(id);
	QuackOauthAuditRecord record;
	record.event = "session_terminated";
	record.error_id = quack_oauth::GwErrorId(GwError::A008);
	record.code = quack_oauth::GwErrorCode(GwError::A008);
	record.detail = quack_oauth::TerminateReasonName(termination.reason);
	QuackOauthAudit(*state, record, id);
}

void QuackOauthHost::Tick() {
	vector<Termination> work;
	QuackOauthAuditBuffer audit;
	string stopped_reason;
	vector<string> disconnected_peers;
	{
		std::lock_guard<std::mutex> guard(tick_mu);
		TickLocked(work, audit, stopped_reason, disconnected_peers);
	}
	// F2: the audit sink and the gateway's notification are call-outs, never run under tick_mu.
	audit.EmitTo(*state);
	for (auto &id : disconnected_peers) {
		NotifyPeerDisconnected(id);
	}
	if (!stopped_reason.empty()) {
		NotifyServingStopped(stopped_reason);
	}
	// F8: no termination message is sent under tick_mu (quack's CANCEL may wait for a producer in a
	// long SAP call); the cleanup worker takes them, or this thread once its queue is full.
	for (auto &termination : work) {
		Dispose(std::move(termination));
	}
}

void QuackOauthHost::TickLocked(vector<Termination> &out, QuackOauthAuditBuffer &audit, string &stopped_reason,
                                vector<string> &disconnected_peers) {
	if (!serving) {
		return;
	}
	string which;
	if (!CallbacksAreOurs(which)) {
		stopped_reason = which + " drifted";
		StopServingLocked(stopped_reason, audit, disconnected_peers);
		return;
	}
	// Re-resolve the server on every tick, by instance (F3). quack exposes no instance id, so our server
	// is the one that still lists the sentinel connection: a server stopped and re-created at the same
	// URI does not have it. Every stop through the host holds tick_mu; quack_stop is denied by I4
	// (parser walk and the bound-plan guard) to every session.
	auto servers = Run(*sweeper_connection, "SELECT listen_uri FROM quack_server_list()");
	if (!servers.error.empty()) {
		throw IOException("quack_server_list failed");
	}
	bool present = false;
	for (auto &row : servers.rows) {
		if (row[0].ToString() == listen_uri) {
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
		audit.Add(std::move(record));
		serving = false;
		stopped_reason = "the quack server is gone";
		return;
	}
	auto connections = Run(*sweeper_connection, "SELECT server_id, connection_id FROM quack_active_connections()");
	if (!connections.error.empty()) {
		throw IOException("quack_active_connections failed");
	}
	bool ours = false;
	quack_oauth::SweepInput input;
	for (auto &row : connections.rows) {
		auto row_server = row[0].IsNull() ? string() : row[0].ToString();
		auto row_id = row[1].IsNull() ? string() : row[1].ToString();
		if (row_server != server_id) {
			continue;
		}
		if (row_id == sentinel_id) {
			ours = true;
		} else {
			input.live_ids.insert(row_id);
		}
	}
	if (!ours) {
		// fail closed: stop whatever now listens on our URI
		stopped_reason = "the quack server was replaced";
		StopServingLocked(stopped_reason, audit, disconnected_peers);
		return;
	}
	// §8: a loaded quack exposes no lease state (it checks a lease only when a message arrives); a
	// client that went silent is reaped by the idle timeout instead. input.lease_dead_ids stays empty.
	input.now_s = QuackOauthNowS();
	input.now_ms = QuackOauthNowMs();
	input.interval_ms = QuackOauthConfig(*state).sweep_interval_ms;
	input.idle_timeout_ms = QuackOauthConfig(*state).idle_timeout_s * 1000;
	// F4: a session authn bound is not listed by quack until authn returns; give it time (a slow audit
	// sink, a busy scheduler) before calling it stale.
	input.bind_grace_ms = 0; // the registry's default: max(2 x interval, 5 s)
	const int64_t peer_grace_ms = std::max<int64_t>(2 * input.interval_ms, 5000);
	std::set<string> active_peers;
	vector<string> reaped_peers;
	QuackOauthSweepPeerSessions(*state, input.live_ids, input.now_ms, peer_grace_ms, active_peers, reaped_peers);
	for (auto &id : active_peers) {
		input.live_ids.erase(id); // exclude live peer links from user orphan termination
	}
	for (auto &id : reaped_peers) {
		QuackOauthAuditRecord record;
		record.event = "peer_disconnected";
		record.detail = "peer absent from live connections";
		audit.Add(std::move(record), id);
		disconnected_peers.push_back(std::move(id));
	}
	auto plan = QuackOauthRegistry(*state).Plan(input);
	for (auto &item : plan.terminate) {
		out.push_back({item.first, item.second});
	}
	for (auto &id : plan.orphans) {
		out.push_back({id, quack_oauth::TerminateReason::Orphan});
	}
	for (auto &id : plan.finish) {
		QuackOauthRegistry(*state).EraseIfDrained(id);
	}
	for (auto &item : plan.reaped) {
		QuackOauthAuditRecord record;
		record.event = "session_reaped";
		record.principal = item.second.principal;
		record.detail = quack_oauth::SessionStateName(item.second.state);
		audit.Add(std::move(record), item.first);
	}
}

idx_t QuackOauthHost::Revoke(const string &principal) {
	// Review F9: only `<configured issuer>#<sub>` can ever be bound; anything else (a typo) would take a
	// revocation slot for nothing, and enough of them refuse every sign-in (GW-A009).
	bool known = false;
	for (auto &issuer : QuackOauthConfig(*state).issuers) {
		if (principal.size() > issuer.issuer.size() + 1 && StringUtil::StartsWith(principal, issuer.issuer + "#")) {
			known = true;
		}
	}
	if (!known) {
		throw InvalidInputException("quack_oauth: '%s' is not a principal of a configured issuer (expected "
		                            "<issuer>#<subject>); nothing was revoked",
		                            principal);
	}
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
		info.roles.assign(kv.second.roles.begin(), kv.second.roles.end());
		info.scopes.assign(kv.second.scopes.begin(), kv.second.scopes.end());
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
