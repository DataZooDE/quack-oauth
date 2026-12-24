// Native host integration tests. Authentication uses the production validator;
// only the IdP is synthetic. No SQL-callable trusted-session hook is registered.
#include "duckdb.hpp"
#include "duckdb_compat.hpp"
#include "http_send.hpp"
#include "quack_oauth_extension.hpp"
#include "check_token_function.hpp"
#include "quack_oauth_state.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_set.hpp"
#include "duckdb/function/table_function.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/secret/secret_manager.hpp"
#include "duckdb/main/secret/secret_storage.hpp"

#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <thread>

using namespace duckdb;

static void Require(bool condition, const string &message) {
	if (!condition) {
		throw std::runtime_error(message);
	}
}

template <typename... Args>
static std::vector<std::vector<Value>> Query(Connection &conn, const string &sql, Args... args) {
	unique_ptr<QueryResult> result = conn.Query(sql, Value(args)...);
	if (result->HasError()) {
		throw std::runtime_error(result->GetError());
	}
	// Fetch drains deferred execution on 2.0 and materialized results on 1.5.
	auto rows = duckdb_compat::FetchRows(*result);
	if (result->HasError()) {
		throw std::runtime_error(result->GetError());
	}
	return rows;
}

template <typename... Args>
static bool Boolean(Connection &conn, const string &sql, Args... args) {
	auto result = Query(conn, sql, args...);
	Require(result.size() == 1, "boolean query must return exactly one row");
	const Value value = result.at(0).at(0);
	return !value.IsNull() && value.GetValue<bool>();
}

static idx_t PrincipalCount(Connection &conn, const string &sid) {
	return Query(conn, "SELECT count(*) FROM quack_oauth_current_principal() WHERE session_id = ?", sid)
	    .at(0)
	    .at(0)
	    .GetValue<int64_t>();
}

static void RequirePrincipal(Connection &conn, const string &sid, const string &subject, const string &scope) {
	auto result = Query(conn, "SELECT subject, scopes FROM quack_oauth_current_principal() WHERE session_id = ?", sid);
	Require(result.size() == 1, "expected exactly one seeded principal");
	Require(result.at(0).at(0).GetValue<string>() == subject, "principal subject changed");
	auto scopes = ListValue::GetChildren(result.at(0).at(1));
	Require(scopes.size() == 1 && scopes[0].GetValue<string>() == scope, "principal scopes changed");
}

static idx_t AuditCount(Connection &conn, const string &subject) {
	return Query(conn, "SELECT count(*) FROM quack_oauth_audit_log() WHERE subject = ?", subject)
	    .at(0)
	    .at(0)
	    .GetValue<int64_t>();
}

static bool Authorize(Connection &conn, const string &sid, const string &sql = "SELECT 1") {
	return Boolean(conn, "SELECT quack_oauth_check_authorization(?, ?)", sid, sql);
}

static void Configure(Connection &conn, const string &endpoint) {
	Query(conn, "LOAD quack_oauth");
	// endpoint is produced by the localhost test harness, never user input.
	Require(endpoint.find('\'') == string::npos, "invalid fixture endpoint");
	Query(conn, "CREATE SECRET isolation_server (TYPE quack_oauth_server, "
	            "issuer 'https://isolation.test', audience 'isolation-test', introspection_endpoint '" +
	                endpoint + "')");
	Query(conn, "SET quack_oauth_server_secret_name = 'isolation_server'");
	Query(conn, "SET quack_oauth_validation_mode = 'introspect'");
}

struct AuthzSqlResult {
	bool allowed = false;
	string reason;
	string subject;
	string action;
};

static AuthzSqlResult CallAuthorizeSql(Connection &conn, const Value &token, const Value &sql) {
	unique_ptr<QueryResult> result = conn.Query("SELECT r.allowed, r.reason, r.subject, r.action "
	                                            "FROM (SELECT quack_oauth_authorize_sql(?, ?) AS r)",
	                                            token, sql);
	if (result->HasError()) {
		throw std::runtime_error(result->GetError());
	}
	auto rows = duckdb_compat::FetchRows(*result);
	if (result->HasError()) {
		throw std::runtime_error(result->GetError());
	}
	Require(rows.size() == 1, "authorize_sql must return exactly one row");
	const auto &row = rows[0];
	Require(!row[0].IsNull() && !row[1].IsNull() && !row[2].IsNull() && !row[3].IsNull(),
	        "authorize_sql struct fields must never be NULL");
	return AuthzSqlResult {
	    row[0].GetValue<bool>(),
	    row[1].GetValue<string>(),
	    row[2].GetValue<string>(),
	    row[3].GetValue<string>(),
	};
}

static idx_t TotalPrincipalCount(Connection &conn) {
	return Query(conn, "SELECT count(*) FROM quack_oauth_current_principal()").at(0).at(0).GetValue<int64_t>();
}

static idx_t AuditEventCount(Connection &conn, const string &event_type) {
	return Query(conn, "SELECT count(*) FROM quack_oauth_audit_log() WHERE event_type = ?", event_type)
	    .at(0)
	    .at(0)
	    .GetValue<int64_t>();
}

static idx_t AuditEventCountFor(Connection &conn, const string &event_type, const string &subject) {
	return Query(conn, "SELECT count(*) FROM quack_oauth_audit_log() WHERE event_type = ? AND subject = ?", event_type,
	             subject)
	    .at(0)
	    .at(0)
	    .GetValue<int64_t>();
}

static void RunAuthorizeSql(const string &test, const string &endpoint, const string &owner_token,
                            const string &other_token, const string &subject, const string &other_subject) {
	auto db = make_uniq<DuckDB>(nullptr);
	db->LoadStaticExtension<QuackOauthExtension>();
	Connection conn(*db);
	Configure(conn, endpoint);
	Query(conn, "CREATE TABLE isolation_marker AS SELECT 42 AS value");
	Query(conn, "CREATE TABLE private_tbl AS SELECT 99 AS secret_val");

	auto configure_policy_secret = [&](const string &policy_table) {
		Query(conn, "DROP SECRET isolation_server");
		Query(conn, "CREATE SECRET isolation_server (TYPE quack_oauth_server, "
		            "issuer 'https://isolation.test', audience 'isolation-test', introspection_endpoint '" +
		                endpoint + "', policy_table '" + policy_table + "')");
	};

	if (test == "authorize_sql_valid_select_allowed_and_audited") {
		auto r = CallAuthorizeSql(conn, Value(owner_token), Value("SELECT value FROM isolation_marker"));
		Require(r.allowed, "expected SELECT to be allowed, got reason=" + r.reason);
		Require(r.reason == "ok", "expected reason 'ok', got " + r.reason);
		Require(r.subject == subject, "expected subject " + subject + ", got " + r.subject);
		Require(r.action == "Scan", "expected action 'Scan', got " + r.action);
		Require(AuditEventCountFor(conn, "token_accepted", subject) == 1, "expected token_accepted audit event");
		Require(AuditEventCountFor(conn, "authz_allow", subject) == 1, "expected authz_allow audit event");
		// Call repeatedly and confirm zero session_principals entries leak.
		for (int i = 0; i < 5; ++i) {
			auto r2 = CallAuthorizeSql(conn, Value(owner_token), Value("SELECT value FROM isolation_marker"));
			Require(r2.allowed, "repeat SELECT must be allowed");
		}
		Require(TotalPrincipalCount(conn) == 0, "authorize_sql must not populate session_principals");
	} else if (test == "authorize_sql_denied_delete_and_table") {
		auto d = CallAuthorizeSql(conn, Value(owner_token), Value("DELETE FROM isolation_marker WHERE value = 42"));
		Require(!d.allowed, "read-only token DELETE must be denied");
		Require(d.reason == "requires quack:write", "unexpected DELETE deny reason: " + d.reason);
		Require(d.subject == subject, "expected subject on deny");
		Require(d.action == "Delete", "expected action 'Delete', got " + d.action);
		Require(AuditEventCountFor(conn, "authz_deny", subject) == 1, "expected authz_deny audit event for DELETE");

		Query(conn, "CREATE TABLE authz_policies (priority INTEGER NOT NULL, subject VARCHAR, any_scope VARCHAR[], "
		            "actions VARCHAR[], object_pattern VARCHAR, column_pattern VARCHAR, allow BOOLEAN NOT NULL)");
		Query(conn, "INSERT INTO authz_policies VALUES "
		            "(10, NULL, ['quack:read'], ['Scan'], 'main.isolation_marker', NULL, true)");
		configure_policy_secret("main.authz_policies");

		auto ok = CallAuthorizeSql(conn, Value(owner_token), Value("SELECT value FROM main.isolation_marker"));
		Require(ok.allowed, "permitted table SELECT must be allowed");
		auto denied = CallAuthorizeSql(conn, Value(owner_token), Value("SELECT secret_val FROM main.private_tbl"));
		Require(!denied.allowed, "unpermitted table SELECT must be denied");
		Require(denied.subject == subject, "expected subject on table deny");
		Require(denied.action == "Scan", "expected action 'Scan' on table deny");
		Require(AuditEventCountFor(conn, "authz_deny", subject) == 2, "expected second authz_deny audit event");
		Require(TotalPrincipalCount(conn) == 0, "authorize_sql must not populate session_principals");
	} else if (test == "authorize_sql_authn_only_null_and_empty") {
		auto r_null = CallAuthorizeSql(conn, Value(owner_token), Value(LogicalType::VARCHAR));
		Require(r_null.allowed && r_null.reason == "ok" && r_null.subject == subject && r_null.action.empty(),
		        "NULL query_string must run AuthN-only and succeed");
		auto r_empty = CallAuthorizeSql(conn, Value(owner_token), Value(""));
		Require(r_empty.allowed && r_empty.reason == "ok" && r_empty.subject == subject && r_empty.action.empty(),
		        "empty query_string must run AuthN-only and succeed");
		Require(AuditEventCountFor(conn, "token_accepted", subject) == 2, "expected 2 token_accepted audit events");
		Require(AuditEventCount(conn, "authz_allow") == 0, "AuthN-only must not emit authz_allow");
		Require(AuditEventCount(conn, "authz_deny") == 0, "AuthN-only must not emit authz_deny");
		Require(TotalPrincipalCount(conn) == 0, "AuthN-only must not populate session_principals");
	} else if (test == "authorize_sql_default_scope_policy") {
		auto r_read_ok = CallAuthorizeSql(conn, Value(owner_token), Value("SELECT value FROM isolation_marker"));
		Require(r_read_ok.allowed && r_read_ok.action == "Scan", "quack:read must allow SELECT");
		auto r_read_del = CallAuthorizeSql(conn, Value(owner_token), Value("DELETE FROM isolation_marker"));
		Require(!r_read_del.allowed && r_read_del.action == "Delete", "quack:read must deny DELETE");
		auto r_write_del = CallAuthorizeSql(conn, Value(other_token), Value("DELETE FROM isolation_marker"));
		Require(r_write_del.allowed && r_write_del.subject == other_subject && r_write_del.action == "Delete",
		        "quack:write must allow DELETE");
		auto r_write_ddl = CallAuthorizeSql(conn, Value(other_token), Value("CREATE TABLE t2 (i INT)"));
		Require(!r_write_ddl.allowed && r_write_ddl.action == "Ddl", "default policy must deny DDL for quack:write");
		auto r_write_pragma = CallAuthorizeSql(conn, Value(other_token), Value("PRAGMA version"));
		Require(!r_write_pragma.allowed && r_write_pragma.action == "Pragma",
		        "default policy must deny PRAGMA for quack:write");
		Require(TotalPrincipalCount(conn) == 0, "authorize_sql must not populate session_principals");
	} else if (test == "authorize_sql_policy_default_and_load_failure") {
		Query(conn, "CREATE TABLE empty_policies (priority INTEGER NOT NULL, subject VARCHAR, any_scope VARCHAR[], "
		            "actions VARCHAR[], allow BOOLEAN NOT NULL)");
		configure_policy_secret("main.empty_policies");

		Query(conn, "SET quack_oauth_policy_default = 'deny'");
		auto denied = CallAuthorizeSql(conn, Value(owner_token), Value("SELECT value FROM isolation_marker"));
		Require(!denied.allowed, "empty policy table with default=deny must deny");

		Query(conn, "SET quack_oauth_policy_default = 'allow'");
		auto allowed = CallAuthorizeSql(conn, Value(owner_token), Value("SELECT value FROM isolation_marker"));
		Require(allowed.allowed, "empty policy table with default=allow must allow");

		// Missing/broken policy_table must fail closed even when default=allow.
		configure_policy_secret("main.does_not_exist_policy");
		auto fail_closed = CallAuthorizeSql(conn, Value(owner_token), Value("SELECT value FROM isolation_marker"));
		Require(!fail_closed.allowed, "broken policy_table must fail closed");
		Require(AuditEventCountFor(conn, "authz_deny", subject) >= 2, "expected authz_deny for policy denials");
		Require(TotalPrincipalCount(conn) == 0, "authorize_sql must not populate session_principals");
	} else if (test == "authorize_sql_invalid_and_null_tokens") {
		auto bad = CallAuthorizeSql(conn, Value("synthetic-invalid-token"), Value("SELECT 1"));
		Require(!bad.allowed && bad.reason.rfind("authn:", 0) == 0 && bad.subject.empty() && bad.action.empty(),
		        "invalid token must fail with authn:* reason, got " + bad.reason);
		auto bad_null_q = CallAuthorizeSql(conn, Value("synthetic-invalid-token"), Value(LogicalType::VARCHAR));
		Require(!bad_null_q.allowed && bad_null_q.reason.rfind("authn:", 0) == 0 && bad_null_q.subject.empty() &&
		            bad_null_q.action.empty(),
		        "invalid token with NULL query must fail with authn:*");
		auto null_tok = CallAuthorizeSql(conn, Value(LogicalType::VARCHAR), Value("SELECT 1"));
		Require(!null_tok.allowed && null_tok.reason == "authn:malformed" && null_tok.subject.empty() &&
		            null_tok.action.empty(),
		        "NULL token must fail with authn:malformed");
		auto empty_tok = CallAuthorizeSql(conn, Value(""), Value("SELECT 1"));
		Require(!empty_tok.allowed && empty_tok.reason == "authn:malformed" && empty_tok.subject.empty() &&
		            empty_tok.action.empty(),
		        "empty token must fail with authn:malformed");
		Require(AuditEventCount(conn, "token_rejected") >= 2, "expected token_rejected audit events");
		Require(TotalPrincipalCount(conn) == 0, "invalid tokens must not populate session_principals");
	} else if (test == "authorize_sql_unsafe_sql_fails_closed") {
		auto pragma = CallAuthorizeSql(conn, Value(other_token), Value("PRAGMA database_list"));
		Require(!pragma.allowed && pragma.reason == "authz:parse_error" && pragma.subject == other_subject,
		        "non-allowlisted PRAGMA must fail with authz:parse_error, got " + pragma.reason);
		auto sys_view = CallAuthorizeSql(conn, Value(other_token), Value("SELECT * FROM pg_catalog.pg_settings"));
		Require(!sys_view.allowed && sys_view.reason == "authz:parse_error" && sys_view.subject == other_subject,
		        "system view must fail with authz:parse_error, got " + sys_view.reason);
		auto parse_err = CallAuthorizeSql(conn, Value(other_token), Value("this is not valid sql @@@"));
		Require(!parse_err.allowed && parse_err.reason == "authz:parse_error" && parse_err.subject == other_subject,
		        "parse error must fail with authz:parse_error, got " + parse_err.reason);
		Require(AuditEventCountFor(conn, "authz_deny", other_subject) == 3,
		        "expected 3 authz_deny audit events for unsafe SQL");
		Require(TotalPrincipalCount(conn) == 0, "unsafe SQL must not populate session_principals");
	} else {
		throw std::runtime_error("unknown authorize_sql test case: " + test);
	}
}

static void Run(const string &test, const string &endpoint, const string &owner_token, const string &other_token,
                const string &subject, const string &other_subject) {
	if (test.rfind("authorize_sql_", 0) == 0) {
		RunAuthorizeSql(test, endpoint, owner_token, other_token, subject, other_subject);
		return;
	}
	auto db = make_uniq<DuckDB>(nullptr);
	DuckDB other_db(nullptr);
	db->LoadStaticExtension<QuackOauthExtension>();
	other_db.LoadStaticExtension<QuackOauthExtension>();
	auto owner = make_uniq<Connection>(*db);
	auto peer = make_uniq<Connection>(*db);
	Connection other(other_db);
	Configure(*owner, endpoint);
	Configure(other, endpoint);
	Query(*owner, "CREATE TABLE isolation_marker AS SELECT 42 AS value");
	Require(Query(*peer, "SELECT value FROM isolation_marker").at(0).at(0).GetValue<int>() == 42,
	        "peer must share the owner's database");
	const string sid = "owner-session";
	Require(AuthenticateQuackOauthSession(*owner->context, sid, owner_token), "owner token must validate");
	RequirePrincipal(*owner, sid, subject, "quack:read");
	Require(AuditCount(*owner, subject) > 0, "owner audit must be seeded");
	Require(Authorize(*owner, sid), "owner read must be authorized");
	Require(!Authorize(*owner, sid, "INSERT INTO isolation_marker VALUES (1)"), "owner write must be denied");

	auto seed_peer = [&]() {
		Require(AuthenticateQuackOauthSession(*peer->context, "peer-session", other_token), "peer token must validate");
		RequirePrincipal(*peer, "peer-session", other_subject, "quack:write");
		Require(Authorize(*peer, "peer-session", "INSERT INTO isolation_marker VALUES (1)"),
		        "peer write must be authorized");
	};
	auto sql_validate = [&](Connection &conn, const string &session, const string &token) {
		return Boolean(conn, "SELECT quack_oauth_check_token(?, ?, '')", session, token);
	};

	if (test == "unrelated_database_cannot_read_principal") {
		Require(PrincipalCount(other, sid) == 0, "unrelated database exposed principal");
	} else if (test == "unrelated_database_cannot_read_audit") {
		Require(AuditCount(other, subject) == 0, "unrelated database exposed audit");
	} else if (test == "unrelated_database_cannot_replace_principal") {
		Require(Boolean(other, "SELECT quack_oauth_check_token(?)", other_token), "other token must validate");
		sql_validate(other, sid, other_token);
		RequirePrincipal(*owner, sid, subject, "quack:read");
	} else if (test == "same_database_unbound_connection_cannot_read_principal") {
		Require(PrincipalCount(*peer, sid) == 0, "unbound peer exposed principal");
		Require(AuditCount(*peer, subject) == 0, "unbound peer exposed audit");
	} else if (test == "same_database_distinct_sessions_cannot_read_each_others_principal") {
		seed_peer();
		Require(PrincipalCount(*peer, sid) == 0, "peer exposed owner principal");
		Require(PrincipalCount(*owner, "peer-session") == 0, "owner exposed peer principal");
	} else if (test == "same_database_distinct_sessions_cannot_read_each_others_audit") {
		seed_peer();
		Require(AuditCount(*peer, other_subject) > 0, "peer audit must be seeded");
		Require(AuditCount(*peer, subject) == 0, "peer exposed owner audit");
		Require(AuditCount(*owner, other_subject) == 0, "owner exposed peer audit");
	} else if (test == "same_database_connection_cannot_replace_principal") {
		seed_peer();
		sql_validate(*peer, sid, other_token);
		RequirePrincipal(*owner, sid, subject, "quack:read");
		RequirePrincipal(*peer, "peer-session", other_subject, "quack:write");
	} else if (test == "sql_validation_cannot_create_session_principal") {
		Require(Boolean(*owner, "SELECT quack_oauth_check_token(?)", other_token), "other token must validate");
		Require(PrincipalCount(*owner, "ordinary-sql") == 0, "new identity must not exist");
		sql_validate(*owner, "ordinary-sql", other_token);
		Require(PrincipalCount(*owner, "ordinary-sql") == 0, "SQL created principal");
		RequirePrincipal(*owner, sid, subject, "quack:read");
	} else if (test == "closing_owner_connection_revokes_session" || test == "closing_owner_database_revokes_session") {
		weak_ptr<QuackOauthSessionState> lifetime =
		    owner->context->registered_state->Get<QuackOauthSessionState>("quack_oauth_session");
		Require(!lifetime.expired(), "session state must exist before close");
		owner.reset();
		Require(lifetime.expired(), "session state outlived its connection");
		if (test == "closing_owner_database_revokes_session") {
			peer.reset();
			db.reset();
			Require(!Authorize(other, sid), "closed database retained authority");
		} else {
			Require(!Authorize(*peer, sid), "closed connection retained authority");
		}
	} else if (test == "one_argument_validation_preserves_principal") {
		Require(Boolean(*peer, "SELECT quack_oauth_check_token(?)", other_token), "other token must validate");
		RequirePrincipal(*owner, sid, subject, "quack:read");
	} else if (test == "invalid_token_cannot_replace_principal") {
		Require(!sql_validate(*peer, sid, "synthetic-invalid-token"), "invalid SQL token accepted");
		RequirePrincipal(*owner, sid, subject, "quack:read");
	} else if (test == "validation_caches_are_database_local") {
		auto &owner_cache = GetQuackOauthState(*owner->context);
		auto &peer_cache = GetQuackOauthState(*peer->context);
		auto &other_cache = GetQuackOauthState(*other.context);
		Require(&owner_cache == &peer_cache, "same database must share validation caches");
		Require(&owner_cache != &other_cache, "different databases shared validation caches");
		Require(owner_cache.decision_cache.Size() > 0, "owner decision cache must be populated");
		Require(other_cache.decision_cache.Size() == 0, "other database inherited cached decisions");
		Query(*owner, "SET quack_oauth_jwks_min_refresh_s = 3600");
		Require(GetQuackOauthState(*peer->context).jwks_cache.GetMinRefreshSeconds() == 3600,
		        "database setting must apply on peer connection");
		Require(GetQuackOauthState(*other.context).jwks_cache.GetMinRefreshSeconds() != 3600,
		        "JWKS setting crossed databases");
	} else if (test == "native_configuration_error_revokes_principal") {
		Query(*owner, "SET quack_oauth_server_secret_name = 'missing'");
		bool rejected = false;
		try {
			AuthenticateQuackOauthSession(*owner->context, sid, owner_token);
		} catch (const InvalidInputException &) {
			rejected = true;
		}
		Require(rejected, "missing secret must reject authentication");
		Query(*owner, "SET quack_oauth_server_secret_name = 'isolation_server'");
		Require(PrincipalCount(*owner, sid) == 0, "configuration failure retained principal");
		Require(!Authorize(*owner, sid), "configuration failure retained authority");
	} else if (test == "failed_native_reauthentication_revokes_principal") {
		Require(!AuthenticateQuackOauthSession(*owner->context, sid, "synthetic-invalid-token"),
		        "invalid native token accepted");
		Require(PrincipalCount(*owner, sid) == 0, "failed reauthentication retained principal");
		Require(!Authorize(*owner, sid), "failed reauthentication retained authority");
	} else if (test == "connection_cannot_be_rebound_to_another_session") {
		bool rejected = false;
		try {
			AuthenticateQuackOauthSession(*owner->context, "another-session", other_token);
		} catch (const InvalidInputException &) {
			rejected = true;
		}
		Require(rejected, "native session rebinding must be rejected");
		RequirePrincipal(*owner, sid, subject, "quack:read");
	} else if (test == "authorization_cannot_select_another_sessions_principal") {
		seed_peer();
		Require(!Authorize(*owner, "peer-session"), "owner selected peer authority");
		Require(!Authorize(*peer, sid), "peer selected owner authority");
	} else {
		throw std::runtime_error("unknown test case: " + test);
	}
}

// The statement harness of test_check_hardening.py: one database, any number of connections. Each input line is
// "<connection>\t<SQL or !command>", each answer one line: "ok" and the rows, or "error" and the text.
// "!start <SQL or !command>" runs it on a thread and answers at once, "!wait" gives its answer.
struct FakeListenerState : public GlobalTableFunctionState {
	bool done = false;
};
static string fake_listener; // what the stand-in for quack's quack_server_list() answers; empty: it fails

static unique_ptr<FunctionData> FakeListenerBind(ClientContext &, TableFunctionBindInput &, vector<LogicalType> &types,
                                                 duckdb_compat::BindNames &names) {
	types = {LogicalType::VARCHAR};
	names = {"listen_uri"};
	return make_uniq<TableFunctionData>();
}

static unique_ptr<GlobalTableFunctionState> FakeListenerInit(ClientContext &, TableFunctionInitInput &) {
	return make_uniq<FakeListenerState>();
}

static void FakeListenerScan(ClientContext &, TableFunctionInput &input, DataChunk &output) {
	if (fake_listener.empty()) {
		throw IOException("the listener list is not available");
	}
	auto &state = input.global_state->Cast<FakeListenerState>();
	if (!state.done) {
		output.data[0].SetValue(0, Value(fake_listener));
		duckdb_compat::SetChildCardinality(output, 1);
		state.done = true;
	}
}

// Stands for the secret storage of another extension.
class OtherStorage : public CatalogSetSecretStorage {
public:
	OtherStorage(DatabaseInstance &db, const string &name) : CatalogSetSecretStorage(db, name, 50) {
		persistent = true;
		secrets = make_uniq<CatalogSet>(Catalog::GetSystemCatalog(db));
	}
};

static string OneLine(string text) {
	for (auto &c : text) {
		if (c == '\n' || c == '\r') {
			c = ' ';
		}
	}
	return text;
}

static string RunLine(DuckDB &db, Connection &conn, const string &text) {
	auto after = [&](const string &command) {
		return text.substr(command.size());
	};
	if (text == "!load") {
		db.LoadStaticExtension<QuackOauthExtension>();
		return "ok";
	}
	if (text.rfind("!listener ", 0) == 0) { // "!listener fails" or "!listener <uri>"
		const bool registered =
		    !Query(conn, "SELECT 1 FROM duckdb_functions() WHERE function_name = 'quack_server_list'").empty();
		fake_listener = after("!listener ") == "fails" ? "" : after("!listener ");
		if (!registered) {
			ExtensionLoader loader(*db.instance, "fake_quack");
			loader.RegisterFunction(
			    TableFunction("quack_server_list", {}, FakeListenerScan, FakeListenerBind, FakeListenerInit));
		}
		return "ok";
	}
	if (text.rfind("!authenticate ", 0) == 0) { // "!authenticate <session> <token>"
		const auto rest = after("!authenticate ");
		const auto space = rest.find(' ');
		const bool ok = AuthenticateQuackOauthSession(*conn.context, rest.substr(0, space), rest.substr(space + 1));
		return ok ? "ok\ttrue" : "ok\tfalse";
	}
	if (text.rfind("!storage ", 0) == 0) { // "!storage <name>": one more place for persistent secrets
		SecretManager::Get(*db.instance).LoadSecretStorage(make_uniq<OtherStorage>(*db.instance, after("!storage ")));
		return "ok";
	}
	if (text.rfind("!host ", 0) == 0) { // "!host setting|allowed <milliseconds> <url>": a GET without a query
		std::istringstream words(after("!host "));
		string access, url;
		int64_t limit = 0;
		words >> access >> limit >> url;
		const HostCaller caller(*db.instance, std::chrono::steady_clock::now() + std::chrono::milliseconds(limit),
		                        access == "allowed" ? HostAccess::ALLOWED_BY_HOST : HostAccess::BY_SETTING);
		const auto response = CallerHttpClient(caller).Get(url);
		return "ok\t" + (response ? to_string(response->status_code) : OneLine(response.Reason()));
	}
	unique_ptr<QueryResult> result;
	if (text.rfind("!prepared ", 0) == 0) {
		auto prepared = conn.Prepare(after("!prepared "));
		if (prepared->HasError()) {
			return "error\t" + OneLine(prepared->GetError());
		}
		result = prepared->Execute();
	} else {
		result = conn.Query(text);
	}
	if (result->HasError()) {
		return "error\t" + OneLine(result->GetError());
	}
	auto rows = duckdb_compat::FetchRows(*result);
	if (result->HasError()) {
		return "error\t" + OneLine(result->GetError());
	}
	string out = "ok";
	for (auto &row : rows) {
		string line;
		for (auto &value : row) {
			line += (line.empty() ? "" : "|") + value.ToString();
		}
		out += "\t" + OneLine(line);
	}
	return out;
}

static int RunLines() {
	DuckDB db(nullptr);
	{ // no extension from outside, the real quack in particular
		Connection conn(db);
		Query(conn, "SET GLOBAL autoinstall_known_extensions = false");
		Query(conn, "SET GLOBAL autoload_known_extensions = false");
	}
	struct Session {
		unique_ptr<Connection> conn;
		std::thread started;
		string answer; // of `started`
	};
	std::map<string, Session> sessions;
	auto run = [&](Connection &conn, const string &text) -> string {
		try {
			return RunLine(db, conn, text);
		} catch (const std::exception &error) {
			return "error\t" + OneLine(ErrorData(error).Message());
		}
	};
	string line;
	while (std::getline(std::cin, line)) {
		const auto tab = line.find('\t');
		const auto name = line.substr(0, tab);
		const auto text = line.substr(tab + 1);
		auto &session = sessions[name];
		if (!session.conn) {
			session.conn = make_uniq<Connection>(db);
		}
		string answer = "ok";
		if (text.rfind("!start ", 0) == 0) {
			session.started = std::thread(
			    [&session, &run, text] { session.answer = run(*session.conn, text.substr(string("!start ").size())); });
		} else if (text == "!wait") {
			session.started.join();
			answer = session.answer;
		} else if (text == "!interrupt") {
			session.conn->Interrupt();
		} else if (text == "!close") {
			sessions.erase(name);
		} else {
			answer = run(*session.conn, text);
		}
		std::cout << answer << std::endl;
	}
	for (auto &session : sessions) {
		if (session.second.started.joinable()) {
			session.second.started.join();
		}
	}
	return 0;
}

int main(int argc, char **argv) {
	if (argc == 2 && string(argv[1]) == "statements") {
		return RunLines();
	}
	try {
		Require(argc == 7, "usage: security_tests CASE ENDPOINT OWNER_TOKEN OTHER_TOKEN OWNER_SUB OTHER_SUB");
		Run(argv[1], argv[2], argv[3], argv[4], argv[5], argv[6]);
		std::cout << "PASS " << argv[1] << std::endl;
		return 0;
	} catch (const std::exception &error) {
		std::cerr << "FAIL: " << error.what() << std::endl;
		return 1;
	}
}
