// PR M2: opt-in mesh peer hooks, I4 mesh_* confinement, sweeper safety, and VerifyBearerToken.
// Real hosts on a LOADed pinned quack release file, real loopback JWKS server, real RSA-2048 JWTs.

#define CPPHTTPLIB_OPENSSL_SUPPORT

#include "catch.hpp"

#include <atomic>
#include <chrono>
#include <future>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include <jwt-cpp/traits/kazuho-picojson/defaults.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include "duckdb.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/query_parameters.hpp"
#include "duckdb/planner/planner_extension.hpp"
#include "httplib.hpp"

#include "quack_oauth_host.hpp"
#include "quack_oauth_wire.hpp"
#include "quack_release.hpp"
#include "server_callback_internal.hpp"
#include "server_sql_guard.hpp"

using namespace duckdb;
namespace host_http = duckdb_httplib_openssl;

namespace {

using TraitsT = jwt::traits::kazuho_picojson;

unique_ptr<DuckDB> OpenDb() {
	DBConfig config;
	config.SetOptionByName("autoinstall_known_extensions", Value::BOOLEAN(false));
	config.SetOptionByName("autoload_known_extensions", Value::BOOLEAN(false));
	auto db = make_uniq<DuckDB>(nullptr, &config);
	Connection loader(*db);
	quack_oauth_test::LoadPinnedQuack(loader, quack_oauth_test::DefaultQuackPath());
	return db;
}

idx_t QuackServers(DuckDB &db) {
	Connection con(db);
	MarkGatewayHostContext(*con.context);
	auto r = con.Query("SELECT count(*) FROM quack_server_list()");
	REQUIRE_FALSE(r->HasError());
	auto chunk = r->Fetch();
	REQUIRE(chunk);
	return chunk->GetValue(0, 0).GetValue<idx_t>();
}

std::pair<string, int> ParseHostPort(const string &listen_uri) {
	// quack:localhost:12345 or quack://localhost:12345
	auto first = listen_uri.find(':');
	auto last = listen_uri.rfind(':');
	REQUIRE(first != string::npos);
	REQUIRE(last > first);
	string host = listen_uri.substr(first + 1, last - first - 1);
	if (host.rfind("//", 0) == 0) {
		host = host.substr(2);
	}
	if (host == "0.0.0.0") {
		host = "127.0.0.1";
	}
	int port = std::stoi(listen_uri.substr(last + 1));
	return {host, port};
}

quack_oauth::wire::Response PostWire(const string &listen_uri, const string &body) {
	auto hp = ParseHostPort(listen_uri);
	host_http::Client client(hp.first, hp.second);
	client.set_connection_timeout(5, 0);
	client.set_read_timeout(10, 0);
	auto res = client.Post("/quack", body.data(), body.size(), "application/vnd.duckdb");
	INFO("listen_uri=" << listen_uri << " host=" << hp.first << " port=" << hp.second
	                   << " err=" << (res ? "none" : host_http::to_string(res.error())));
	REQUIRE(res);
	REQUIRE(res->status == 200);
	return quack_oauth::wire::DecodeResponse(res->body);
}

string B64UrlNoPad(const string &raw) {
	auto s = jwt::base::encode<jwt::alphabet::base64url>(raw);
	while (s.size() >= 3 && s.substr(s.size() - 3) == "%3d") {
		s.resize(s.size() - 3);
	}
	while (!s.empty() && s.back() == '=') {
		s.pop_back();
	}
	return s;
}

struct RsaTestKey {
	string priv_pem;
	string kid = "mesh-m2-key-1";
	string jwks_json;
};

const RsaTestKey &TestRsaKey() {
	static const RsaTestKey k = [] {
		EVP_PKEY *pkey = EVP_RSA_gen(2048);
		REQUIRE(pkey != nullptr);
		BIO *bio = BIO_new(BIO_s_mem());
		PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
		char *data = nullptr;
		long len = BIO_get_mem_data(bio, &data);
		RsaTestKey key;
		key.priv_pem.assign(data, static_cast<size_t>(len));
		BIO_free(bio);

		BIGNUM *n_bn = nullptr;
		BIGNUM *e_bn = nullptr;
		EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &n_bn);
		EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &e_bn);
		auto bn_b64 = [](const BIGNUM *bn) {
			std::vector<unsigned char> buf(static_cast<size_t>(BN_num_bytes(bn)));
			BN_bn2bin(bn, buf.data());
			return B64UrlNoPad(string(buf.begin(), buf.end()));
		};
		key.jwks_json = R"({"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":")" + key.kid + R"(","n":")" +
		                bn_b64(n_bn) + R"(","e":")" + bn_b64(e_bn) + R"("}]})";
		BN_free(n_bn);
		BN_free(e_bn);
		EVP_PKEY_free(pkey);
		return key;
	}();
	return k;
}

string SignJwt(const string &iss, const string &sub, const string &aud, int64_t iat_s, int64_t exp_s,
               const vector<string> &roles = {}, const string &scope = "") {
	auto &k = TestRsaKey();
	auto b = jwt::create<TraitsT>()
	             .set_type("JWT")
	             .set_key_id(k.kid)
	             .set_issuer(iss)
	             .set_subject(sub)
	             .set_audience(aud)
	             .set_issued_at(std::chrono::system_clock::from_time_t(static_cast<time_t>(iat_s)))
	             .set_expires_at(std::chrono::system_clock::from_time_t(static_cast<time_t>(exp_s)));
	if (!roles.empty()) {
		picojson::array arr;
		for (auto &r : roles) {
			arr.emplace_back(r);
		}
		b.set_payload_claim("roles", jwt::claim(picojson::value(arr)));
	}
	if (!scope.empty()) {
		b.set_payload_claim("scope", jwt::claim(scope));
	}
	return b.sign(jwt::algorithm::rs256("", k.priv_pem, "", ""));
}

struct LoopbackJwksServer {
	host_http::Server server;
	std::thread thread;
	int port = 0;
	std::atomic<int> hits {0};

	LoopbackJwksServer() {
		server.Get("/jwks", [&](const host_http::Request &, host_http::Response &res) {
			hits++;
			res.set_content(TestRsaKey().jwks_json, "application/json");
		});
		port = server.bind_to_any_port("127.0.0.1");
		REQUIRE(port > 0);
		thread = std::thread([this] { server.listen_after_bind(); });
		std::this_thread::sleep_for(std::chrono::milliseconds(50));
	}
	~LoopbackJwksServer() {
		server.stop();
		if (thread.joinable()) {
			thread.join();
		}
	}
	string Uri() const {
		return "http://127.0.0.1:" + std::to_string(port) + "/jwks";
	}
};

QuackOauthHostOptions BaseOptions(const string &jwks_uri = "http://127.0.0.1:9/jwks") {
	QuackOauthHostOptions options;
	options.listen_uri = "quack:localhost:0";
	options.identity.issuers = {{"https://issuer.test", "erpl-gateway", jwks_uri}};
	options.identity.sweep_interval_ms = 600000;
	options.identity.clock_skew_s = 5;
	options.identity.min_iat_s = 0;
	return options;
}

string CallAuthorize(DuckDB &db, const string &connection_id, const string &sql) {
	Connection con(db);
	identifier_map_t<BoundParameterData> named;
	named[Identifier("1")] = BoundParameterData(Value(connection_id));
	named[Identifier("2")] = BoundParameterData(Value(sql));
	QueryParameters params;
	params.statement_args = named;
	auto r = con.context->Query("SELECT system.main.quack_oauth_server_authorize($1, $2)", params);
	if (r->HasError()) {
		return "ERR:" + r->GetError();
	}
	auto chunk = r->Fetch();
	REQUIRE(chunk);
	return chunk->GetValue(0, 0).ToString();
}

string CallAuthenticate(DuckDB &db, const string &connection_id, const string &auth, const string &server_token) {
	Connection con(db);
	identifier_map_t<BoundParameterData> named;
	named[Identifier("1")] = BoundParameterData(Value(connection_id));
	named[Identifier("2")] = BoundParameterData(Value(auth));
	named[Identifier("3")] = BoundParameterData(Value(server_token));
	QueryParameters params;
	params.statement_args = named;
	auto r = con.context->Query("SELECT system.main.quack_oauth_server_authenticate($1, $2, $3)", params);
	if (r->HasError()) {
		return "ERR:" + r->GetError();
	}
	return "OK";
}

// Stub table/scalar functions to test BoundPlanGuard for mesh_exec and mesh_up.
struct StubBindData : public TableFunctionData {};
unique_ptr<FunctionData> StubMeshExecBind(ClientContext &, TableFunctionBindInput &, vector<LogicalType> &types,
                                          vector<Identifier> &names) {
	types.push_back(LogicalType::VARCHAR);
	names.emplace_back("result");
	return make_uniq<StubBindData>();
}
void StubMeshExecFunc(ClientContext &, TableFunctionInput &, DataChunk &output) {
	output.SetCardinality(0);
}
void StubMeshScalarFunc(DataChunk &args, ExpressionState &, Vector &result) {
	result.SetValue(0, Value("ok"));
}

void RegisterMeshStubs(DatabaseInstance &db) {
	ExtensionLoader loader(db, "mesh_stub");
	TableFunction mesh_exec("mesh_exec", {LogicalType::VARCHAR}, StubMeshExecFunc, StubMeshExecBind);
	loader.RegisterFunction(mesh_exec);
	ScalarFunction mesh_up("mesh_up", {}, LogicalType::VARCHAR, StubMeshScalarFunc);
	loader.RegisterFunction(mesh_up);
	ScalarFunction mesh_exec_scalar("mesh_exec", {LogicalType::VARCHAR}, LogicalType::VARCHAR, StubMeshScalarFunc);
	loader.RegisterFunction(mesh_exec_scalar);
}

string g_last_plan_denied;
void CapturePlanGuard(PlannerExtensionInput &, BoundStatement &stmt) {
	if (stmt.plan) {
		g_last_plan_denied = quack_oauth::FindDeniedInPlan(*stmt.plan, false, false);
	}
}
void CapturePeerPlanGuard(PlannerExtensionInput &, BoundStatement &stmt) {
	if (stmt.plan) {
		g_last_plan_denied = quack_oauth::FindDeniedInPlan(*stmt.plan, false, true);
	}
}

} // namespace

TEST_CASE("M2: default-off peer options preserve defaults and reject mesh_exec/mesh_up", "[m2][peer]") {
	QuackOauthHostOptions opts;
	CHECK_FALSE(static_cast<bool>(opts.peer_authenticator));
	CHECK_FALSE(static_cast<bool>(opts.peer_authorizer));
	CHECK_FALSE(static_cast<bool>(opts.on_peer_disconnected));
	CHECK(opts.max_peer_sessions == 64);

	auto db = OpenDb();
	auto host = QuackOauthHost::Start(*db->instance, BaseOptions());
	CHECK(host->Serving());

	auto v_exec = quack_oauth::CheckDenyByKind("SELECT * FROM mesh_exec('{\"op\":\"READ\"}')");
	CHECK_FALSE(v_exec.allowed);
	CHECK(quack_oauth::GwErrorId(v_exec.error) == string("GW-A011"));

	auto v_up = quack_oauth::CheckDenyByKind("SELECT mesh_up()");
	CHECK_FALSE(v_up.allowed);
	CHECK(quack_oauth::GwErrorId(v_up.error) == string("GW-A011"));
}

TEST_CASE("M2: peer_authenticator without peer_authorizer or zero cap fails Start before listening", "[m2][peer]") {
	{
		auto db = OpenDb();
		auto opts = BaseOptions();
		opts.peer_authenticator = [](const string &, const string &) { return false; };
		CHECK_THROWS_WITH(QuackOauthHost::Start(*db->instance, opts), Catch::Contains("peer_authorizer"));
		CHECK(QuackServers(*db) == 0);
	}
	{
		auto db = OpenDb();
		auto opts = BaseOptions();
		opts.peer_authenticator = [](const string &, const string &) { return false; };
		opts.peer_authorizer = [](const string &, const string &) { return false; };
		opts.max_peer_sessions = 0;
		CHECK_THROWS_WITH(QuackOauthHost::Start(*db->instance, opts), Catch::Contains("max_peer_sessions"));
		CHECK(QuackServers(*db) == 0);
	}
}

TEST_CASE("M2: peer session lifecycle, sweeper survival, cap, disconnect reap, and stop cleanup", "[m2][peer]") {
	auto db = OpenDb();
	auto opts = BaseOptions();
	opts.max_peer_sessions = 2;

	std::mutex mu;
	vector<string> admitted_ids;
	vector<string> disconnected_ids;
	vector<QuackOauthAuditRecord> audits;
	std::atomic<bool> authn_throw {false};
	std::atomic<QuackOauthHost *> self {nullptr};
	std::atomic<int> reentry_refused {0};
	std::atomic<bool> authn_reenter {false};

	const string valid_peer_token = "mesh-peer-secret-token-xyz";
	opts.peer_authenticator = [&](const string &cid, const string &token) {
		if (authn_reenter.load()) {
			try {
				self.load()->SweepNow();
			} catch (QuackOauthHookReentry &) {
				reentry_refused++;
			}
			return true;
		}
		if (authn_throw.load()) {
			throw std::runtime_error("boom");
		}
		if (token == valid_peer_token) {
			std::lock_guard<std::mutex> g(mu);
			admitted_ids.push_back(cid);
			return true;
		}
		return false;
	};
	opts.peer_authorizer = [&](const string &, const string &) { return true; };
	opts.on_peer_disconnected = [&](const string &cid) {
		std::lock_guard<std::mutex> g(mu);
		disconnected_ids.push_back(cid);
	};
	opts.identity.audit_sink = [&](const QuackOauthAuditRecord &rec) {
		std::lock_guard<std::mutex> g(mu);
		audits.push_back(rec);
	};

	auto host = QuackOauthHost::Start(*db->instance, opts);
	self = host.get();

	// Connect peer 1 via real quack wire protocol.
	auto req1 = quack_oauth::wire::EncodeConnectionRequest(valid_peer_token, DuckDB::LibraryVersion(),
	                                                       DuckDB::Platform(), "peer-1", 3600);
	auto resp1 = PostWire(host->ListenUri(), req1);
	REQUIRE(resp1.Is(quack_oauth::wire::MessageType::CONNECTION_RESPONSE));

	// Connect peer 2.
	auto req2 = quack_oauth::wire::EncodeConnectionRequest(valid_peer_token, DuckDB::LibraryVersion(),
	                                                       DuckDB::Platform(), "peer-2", 3600);
	auto resp2 = PostWire(host->ListenUri(), req2);
	REQUIRE(resp2.Is(quack_oauth::wire::MessageType::CONNECTION_RESPONSE));

	// Peer sessions NEVER appear in user SessionRegistry.
	CHECK(host->Sessions().empty());
	CHECK(host->QuackSessionCount() == 2);

	// 3rd peer exceeds max_peer_sessions = 2 -> GW-A009.
	auto req3 = quack_oauth::wire::EncodeConnectionRequest(valid_peer_token, DuckDB::LibraryVersion(),
	                                                       DuckDB::Platform(), "peer-3", 3600);
	auto resp3 = PostWire(host->ListenUri(), req3);
	CHECK(resp3.Is(quack_oauth::wire::MessageType::ERROR_RESPONSE));
	CHECK(resp3.error.find("GW-A009") != string::npos);

	// Invalid peer token falls through to normal JWT Bearer authn (GW-A002).
	auto req_bad = quack_oauth::wire::EncodeConnectionRequest("not-a-peer-or-jwt", DuckDB::LibraryVersion(),
	                                                          DuckDB::Platform(), "bad-client", 3600);
	auto resp_bad = PostWire(host->ListenUri(), req_bad);
	CHECK(resp_bad.Is(quack_oauth::wire::MessageType::ERROR_RESPONSE));
	CHECK(resp_bad.error.find("GW-A002") != string::npos);

	// Throwing peer_authenticator fails closed with GW-A002.
	authn_throw = true;
	auto resp_throw = PostWire(host->ListenUri(), req_bad);
	authn_throw = false;
	CHECK(resp_throw.Is(quack_oauth::wire::MessageType::ERROR_RESPONSE));
	CHECK(resp_throw.error.find("GW-A002") != string::npos);

	// Re-entering host from peer_authenticator is refused and fails closed.
	authn_reenter = true;
	auto resp_reenter = PostWire(host->ListenUri(), req_bad);
	authn_reenter = false;
	CHECK(reentry_refused.load() == 1);
	CHECK(resp_reenter.Is(quack_oauth::wire::MessageType::ERROR_RESPONSE));

	// Survive multiple sweeper ticks (NOT treated as orphans!).
	for (int i = 0; i < 5; i++) {
		host->SweepNow();
	}
	CHECK(host->QuackSessionCount() == 2);
	{
		std::lock_guard<std::mutex> g(mu);
		CHECK(disconnected_ids.empty());
		int peer_authn_ok = 0;
		for (auto &a : audits) {
			CHECK(a.detail.find(valid_peer_token) == string::npos);
			if (a.event == "peer_authn_ok") {
				peer_authn_ok++;
				CHECK_FALSE(a.session_hmac.empty());
			}
		}
		CHECK(peer_authn_ok == 2);
	}

	// Peer 1 disconnects; after bind grace window, sweeper reaps peer 1 and calls on_peer_disconnected.
	string peer1_id;
	string peer2_id;
	{
		std::lock_guard<std::mutex> g(mu);
		REQUIRE(admitted_ids.size() >= 2);
		peer1_id = admitted_ids[0];
		peer2_id = admitted_ids[1];
	}
	// Disconnect peer 1 on quack server.
	auto disc1 = PostWire(host->ListenUri(), quack_oauth::wire::EncodeDisconnect(peer1_id));
	REQUIRE(disc1.Is(quack_oauth::wire::MessageType::SUCCESS_RESPONSE));

	// Directly verify bind-grace reap logic via internal helper with future timestamp.
	{
		std::set<string> live_ids {peer2_id};
		std::set<string> active_out;
		vector<string> reaped_out;
		QuackOauthSweepPeerSessions(host->State(), live_ids, QuackOauthNowMs() + 10000, 5000, active_out, reaped_out);
		CHECK(active_out.count(peer2_id) == 1);
		CHECK(reaped_out.size() == 1);
		CHECK(reaped_out[0] == peer1_id);
	}

	// Stop() cleanly cleans up remaining peer sessions and notifies on_peer_disconnected.
	host->Stop();
	{
		std::lock_guard<std::mutex> g(mu);
		CHECK(std::find(disconnected_ids.begin(), disconnected_ids.end(), peer2_id) != disconnected_ids.end());
	}
}

TEST_CASE("M2: empty auth delegates to peer_authenticator (admit true, fall through GW-A001 on false)", "[m2][peer]") {
	auto db = OpenDb();
	auto opts = BaseOptions();
	std::atomic<bool> admit_empty {false};
	std::atomic<int> calls {0};
	opts.peer_authenticator = [&](const string &, const string &token) {
		calls++;
		return token.empty() && admit_empty.load();
	};
	opts.peer_authorizer = [](const string &, const string &) { return true; };

	auto host = QuackOauthHost::Start(*db->instance, opts);
	auto req = quack_oauth::wire::EncodeConnectionRequest("", DuckDB::LibraryVersion(), DuckDB::Platform(),
	                                                      "peer-empty", 3600);

	// Empty auth returning false falls through to normal JWT authn -> GW-A001.
	auto resp_deny = PostWire(host->ListenUri(), req);
	CHECK(resp_deny.Is(quack_oauth::wire::MessageType::ERROR_RESPONSE));
	CHECK(resp_deny.error.find("GW-A001") != string::npos);
	CHECK(calls.load() == 1);

	// Empty auth returning true is admitted into peer_sessions_ (flat gw_tunnel discovery mode).
	admit_empty = true;
	auto resp_ok = PostWire(host->ListenUri(), req);
	CHECK(resp_ok.Is(quack_oauth::wire::MessageType::CONNECTION_RESPONSE));
	CHECK(calls.load() == 2);
	CHECK(host->Sessions().empty());
	CHECK(host->QuackSessionCount() == 1);
}

TEST_CASE("M2: peer session Authorize strictly confines SQL to single SELECT ... FROM mesh_exec('<literal>')",
          "[m2][peer]") {
	auto db = OpenDb();
	auto opts = BaseOptions();
	opts.identity.audit_allowed = true;

	std::mutex mu;
	string peer_id;
	std::atomic<bool> authz_allow {true};
	std::atomic<bool> authz_throw {false};
	std::atomic<int> authz_calls {0};
	vector<QuackOauthAuditRecord> audits;

	const string peer_tok = "peer-confinement-token";
	opts.peer_authenticator = [&](const string &cid, const string &token) {
		if (token == peer_tok) {
			std::lock_guard<std::mutex> g(mu);
			peer_id = cid;
			return true;
		}
		return false;
	};
	opts.peer_authorizer = [&](const string &cid, const string &sql) {
		authz_calls++;
		CHECK(cid == peer_id);
		CHECK(sql.find("mesh_exec") != string::npos);
		if (authz_throw.load()) {
			throw std::runtime_error("authz failed");
		}
		return authz_allow.load();
	};
	opts.identity.audit_sink = [&](const QuackOauthAuditRecord &rec) {
		std::lock_guard<std::mutex> g(mu);
		audits.push_back(rec);
	};

	auto host = QuackOauthHost::Start(*db->instance, opts);
	auto resp = PostWire(host->ListenUri(),
	                     quack_oauth::wire::EncodeConnectionRequest(peer_tok, DuckDB::LibraryVersion(),
	                                                                DuckDB::Platform(), "peer-sql", 3600));
	REQUIRE(resp.Is(quack_oauth::wire::MessageType::CONNECTION_RESPONSE));
	REQUIRE_FALSE(peer_id.empty());

	// Allowed forms
	CHECK(CallAuthorize(*db, peer_id, "SELECT * FROM mesh_exec('{\"op\":\"READ\"}')") ==
	      "SELECT * FROM mesh_exec('{\"op\":\"READ\"}')");
	CHECK(CallAuthorize(*db, peer_id, "SELECT col1, col2 FROM mesh_exec('payload')") ==
	      "SELECT col1, col2 FROM mesh_exec('payload')");
	CHECK(authz_calls.load() == 2);

	// Denied by peer_authorizer -> GW-A005
	authz_allow = false;
	auto denied_cb = CallAuthorize(*db, peer_id, "SELECT * FROM mesh_exec('payload')");
	CHECK(denied_cb.find("GW-A005") != string::npos);
	authz_allow = true;

	// Throwing peer_authorizer -> GW-A005
	authz_throw = true;
	auto denied_throw = CallAuthorize(*db, peer_id, "SELECT * FROM mesh_exec('payload')");
	CHECK(denied_throw.find("GW-A005") != string::npos);
	authz_throw = false;

	int before_ast = authz_calls.load();
	// Every form outside strict single SELECT <cols|*> FROM mesh_exec('<non-null string literal>') -> GW-A006
	vector<string> forbidden = {
	    "SELECT * FROM mesh_exec('a') WHERE 1 = 1",
	    "WITH c AS (SELECT 1) SELECT * FROM mesh_exec('a')",
	    "SELECT * FROM (SELECT * FROM mesh_exec('a'))",
	    "SELECT (SELECT 1) FROM mesh_exec('a')",
	    "SELECT * FROM mesh_exec('a'); SELECT 1",
	    "SELECT * FROM range(1)",
	    "SELECT * FROM mesh_exec('a') UNION ALL SELECT * FROM mesh_exec('b')",
	    "SELECT * FROM mesh_exec('a') LIMIT 1",
	    "SELECT DISTINCT * FROM mesh_exec('a')",
	    "SELECT * FROM mesh_exec(123)",
	    "SELECT * FROM mesh_exec(NULL)",
	    "SELECT * FROM mesh_exec(concat('a', 'b'))",
	    "SELECT * FROM mesh_exec(?)",
	    "SELECT * FROM main.mesh_exec('a')",
	    "SELECT 1",
	    "CALL mesh_exec('a')",
	    "SELECT count(*) FROM mesh_exec('a')",
	    quack_oauth::PinnedIntrospectionTexts()[0], // introspection bypassed for peers
	};
	for (auto &sql : forbidden) {
		INFO("forbidden peer sql: " << sql);
		auto res = CallAuthorize(*db, peer_id, sql);
		CHECK(res.find("GW-A006") != string::npos);
	}
	// None of the AST-rejected statements reached peer_authorizer.
	CHECK(authz_calls.load() == before_ast);

	{
		std::lock_guard<std::mutex> g(mu);
		int denied_rows = 0;
		for (auto &a : audits) {
			if (a.event == "peer_authz_denied") {
				denied_rows++;
			}
		}
		CHECK(denied_rows >= static_cast<int>(forbidden.size()) + 2);
	}
}

TEST_CASE("M2: I4 denies mesh_* to normal user/admin and allows mesh_exec table-get only for peers", "[m2][i4]") {
	vector<string> mesh_fns = {"mesh_up",      "mesh_down",      "mesh_invite",    "mesh_join",
	                           "mesh_approve", "mesh_revoke",    "mesh_discover",  "mesh_reconcile",
	                           "mesh_rotate_key", "mesh_set_peer_uri", "mesh_exec"};
	for (auto &fn : mesh_fns) {
		INFO("function: " << fn);
		auto v_scalar = quack_oauth::CheckDenyByKind("SELECT " + fn + "()");
		CHECK_FALSE(v_scalar.allowed);
		CHECK(quack_oauth::GwErrorId(v_scalar.error) == string("GW-A011"));

		auto v_table = quack_oauth::CheckDenyByKind("SELECT * FROM " + fn + "('x')");
		CHECK_FALSE(v_table.allowed);
		CHECK(quack_oauth::GwErrorId(v_table.error) == string("GW-A011"));
	}

	// Bound-plan guard check with stub functions
	{
		DBConfig cfg;
		PlannerExtension ext;
		ext.post_bind_function = CapturePlanGuard;
		PlannerExtension::Register(cfg, ext);
		DuckDB db(nullptr, &cfg);
		RegisterMeshStubs(*db.instance);
		Connection con(db);

		g_last_plan_denied.clear();
		con.context->ExtractPlan("SELECT * FROM mesh_exec('payload')");
		CHECK(g_last_plan_denied == "mesh_exec");

		g_last_plan_denied.clear();
		con.context->ExtractPlan("SELECT mesh_up()");
		CHECK(g_last_plan_denied == "mesh_up");
	}
	{
		DBConfig cfg;
		PlannerExtension ext;
		ext.post_bind_function = CapturePeerPlanGuard;
		PlannerExtension::Register(cfg, ext);
		DuckDB db(nullptr, &cfg);
		RegisterMeshStubs(*db.instance);
		Connection con(db);

		// Peer plan allows LOGICAL_GET mesh_exec...
		g_last_plan_denied.clear();
		con.context->ExtractPlan("SELECT * FROM mesh_exec('payload')");
		CHECK(g_last_plan_denied.empty());

		// ...but STILL denies scalar mesh_exec() and mesh_up()!
		g_last_plan_denied.clear();
		con.context->ExtractPlan("SELECT mesh_exec('payload')");
		CHECK(g_last_plan_denied == "mesh_exec");

		g_last_plan_denied.clear();
		con.context->ExtractPlan("SELECT mesh_up()");
		CHECK(g_last_plan_denied == "mesh_up");
	}

	// Normal user AND admin JWT sessions are both denied mesh_exec/mesh_up through Authorize.
	LoopbackJwksServer jwks;
	auto db = OpenDb();
	auto opts = BaseOptions(jwks.Uri());
	opts.identity.policy.is_admin = [](const QuackOauthPrincipal &p) {
		return std::find(p.roles.begin(), p.roles.end(), "gw-admin") != p.roles.end();
	};
	auto host = QuackOauthHost::Start(*db->instance, opts);

	auto now_s = QuackOauthNowS();
	string admin_jwt = SignJwt("https://issuer.test", "admin1", "erpl-gateway", now_s, now_s + 300, {"gw-admin"});
	string user_jwt = SignJwt("https://issuer.test", "user1", "erpl-gateway", now_s, now_s + 300, {"viewer"});

	auto admin_req = quack_oauth::wire::EncodeConnectionRequest("Bearer " + admin_jwt, DuckDB::LibraryVersion(),
	                                                            DuckDB::Platform(), "admin-c", 3600);
	auto user_req = quack_oauth::wire::EncodeConnectionRequest("Bearer " + user_jwt, DuckDB::LibraryVersion(),
	                                                           DuckDB::Platform(), "user-c", 3600);
	REQUIRE(PostWire(host->ListenUri(), admin_req).Is(quack_oauth::wire::MessageType::CONNECTION_RESPONSE));
	REQUIRE(PostWire(host->ListenUri(), user_req).Is(quack_oauth::wire::MessageType::CONNECTION_RESPONSE));

	// Verify directly via Registry Snapshot? Easier: test via VerifyBearerToken + peer_sessions exclusion
	// and Authorize with a session admitted into Registry directly.
	auto &reg = QuackOauthRegistry(host->State());
	quack_oauth::SessionEntry admin_e;
	admin_e.principal = "https://issuer.test#admin-direct";
	admin_e.issuer = "https://issuer.test";
	admin_e.subject = "admin-direct";
	admin_e.roles = {"gw-admin"};
	admin_e.iat_s = now_s;
	admin_e.exp_s = now_s + 300;
	REQUIRE(reg.ReserveAndBind("admin-direct-id", admin_e, now_s, QuackOauthNowMs()) == quack_oauth::AdmitStatus::Ok);

	quack_oauth::SessionEntry user_e = admin_e;
	user_e.principal = "https://issuer.test#user-direct";
	user_e.subject = "user-direct";
	user_e.roles = {"viewer"};
	REQUIRE(reg.ReserveAndBind("user-direct-id", user_e, now_s, QuackOauthNowMs()) == quack_oauth::AdmitStatus::Ok);

	CHECK(CallAuthorize(*db, "admin-direct-id", "SELECT * FROM mesh_exec('x')").find("GW-A011") != string::npos);
	CHECK(CallAuthorize(*db, "admin-direct-id", "SELECT mesh_up()").find("GW-A011") != string::npos);
	CHECK(CallAuthorize(*db, "user-direct-id", "SELECT * FROM mesh_exec('x')").find("GW-A011") != string::npos);
	CHECK(CallAuthorize(*db, "user-direct-id", "SELECT mesh_up()").find("GW-A011") != string::npos);
}

TEST_CASE("M2: VerifyBearerToken reuses cached JWKS, enforces claims/min_iat_s/revocations, allocates no session",
          "[m2][verify]") {
	LoopbackJwksServer jwks;
	auto db = OpenDb();
	auto opts = BaseOptions(jwks.Uri());
	auto now_s = QuackOauthNowS();
	opts.identity.min_iat_s = now_s - 10;
	opts.identity.clock_skew_s = 5;
	auto host = QuackOauthHost::Start(*db->instance, opts);

	// Empty token -> GW-A001
	auto empty_res = host->VerifyBearerToken("");
	CHECK_FALSE(empty_res.ok);
	CHECK(empty_res.error == quack_oauth::GwError::A001);

	// Valid JWT (raw and Bearer prefix) -> ok, cached JWKS hit only once, NO session allocated.
	string valid = SignJwt("https://issuer.test", "alice", "erpl-gateway", now_s, now_s + 300, {"analyst"},
	                       "orders:read inventory:read");
	auto r1 = host->VerifyBearerToken(valid);
	REQUIRE(r1.ok);
	CHECK(r1.principal.principal == "https://issuer.test#alice");
	CHECK(r1.principal.issuer == "https://issuer.test");
	CHECK(r1.principal.subject == "alice");
	CHECK(r1.principal.roles == vector<string> {"analyst"});
	CHECK(r1.principal.scopes == vector<string> {"orders:read", "inventory:read"});
	CHECK(r1.principal.exp_s == now_s + 300);

	auto r2 = host->VerifyBearerToken("Bearer " + valid);
	REQUIRE(r2.ok);
	CHECK(jwks.hits.load() == 1); // cached JWKS reused!
	CHECK(host->Sessions().empty());

	// Expired JWT -> GW-A003
	string expired = SignJwt("https://issuer.test", "alice", "erpl-gateway", now_s - 600, now_s - 60);
	auto r_exp = host->VerifyBearerToken(expired);
	CHECK_FALSE(r_exp.ok);
	CHECK(r_exp.error == quack_oauth::GwError::A003);

	// Wrong audience -> GW-A004
	string wrong_aud = SignJwt("https://issuer.test", "alice", "other-service", now_s, now_s + 300);
	auto r_aud = host->VerifyBearerToken(wrong_aud);
	CHECK_FALSE(r_aud.ok);
	CHECK(r_aud.error == quack_oauth::GwError::A004);

	// Untrusted issuer -> GW-A002
	string bad_iss = SignJwt("https://evil.test", "alice", "erpl-gateway", now_s, now_s + 300);
	auto r_iss = host->VerifyBearerToken(bad_iss);
	CHECK_FALSE(r_iss.ok);
	CHECK(r_iss.error == quack_oauth::GwError::A002);

	// Pre-min_iat_s (min_iat_s + clock_skew_s = now_s - 5; iat = now_s - 6 < floor) -> GW-A003
	string old_iat = SignJwt("https://issuer.test", "alice", "erpl-gateway", now_s - 6, now_s + 300);
	auto r_old = host->VerifyBearerToken(old_iat);
	CHECK_FALSE(r_old.ok);
	CHECK((r_old.error == quack_oauth::GwError::A003 || r_old.error == quack_oauth::GwError::A016));

	// Revoked principal -> GW-A008
	host->Revoke("https://issuer.test#alice");
	auto r_rev = host->VerifyBearerToken(valid);
	CHECK_FALSE(r_rev.ok);
	CHECK(r_rev.error == quack_oauth::GwError::A008);

	// Another subject still valid
	string bob = SignJwt("https://issuer.test", "bob", "erpl-gateway", now_s, now_s + 300);
	CHECK(host->VerifyBearerToken(bob).ok);

	// Thread-safety under concurrent calls
	std::vector<std::thread> threads;
	std::atomic<int> ok_count {0};
	for (int t = 0; t < 8; t++) {
		threads.emplace_back([&] {
			for (int i = 0; i < 25; i++) {
				if (host->VerifyBearerToken(bob).ok) {
					ok_count++;
				}
				CHECK_FALSE(host->VerifyBearerToken(valid).ok);
			}
		});
	}
	for (auto &th : threads) {
		th.join();
	}
	CHECK(ok_count.load() == 200);
	CHECK(jwks.hits.load() == 1);
	CHECK(host->Sessions().empty());
}
