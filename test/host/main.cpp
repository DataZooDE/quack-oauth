// quack_oauth_test_host: the production C++ startup path of server-callback mode, as the gateway
// runs it (IDENTITY-CONTRACT §5 setup, §8). DuckDB v2.0.1 + quack_oauth, statically linked; quack is
// NOT linked: like erpl-gateway (P27) the host LOADs DuckDB's signed v2.0.1 release file, checked
// against its SHA-256 pin (--quack-extension, else $QUACK_OAUTH_QUACK_EXTENSION), then starts
// serving through QuackOauthHost::Start.
//
// Test-only. Driven by the pytest suite in test/server_callback over stdin/stdout:
//   stdout line 1: "LISTEN <uri>" once serving; then one reply line per command.
//   commands: revoke <principal> | sessions | live | sweep | serving | sapcalls | force-stop | drift
//             | arm <point> <barrier> | wait <point> <count> <ms> | release <point>
//             | query <sql> | quit
// Audit records go to --audit-file as JSON lines. Nothing here prints a token.

#include <atomic>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "duckdb.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/logging/log_manager.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/client_config.hpp"
#include "duckdb/main/extension_callback_manager.hpp"
#include "duckdb/planner/extension_callback.hpp"

#define CPPHTTPLIB_OPENSSL_SUPPORT
#include "httplib.hpp"

#include "mbedtls_wrapper.hpp"
#include "quack_oauth_host.hpp"
#include "quack_oauth_wire.hpp"
#include "server_callback_internal.hpp"
#include "quack_release.hpp"
#include "test_hooks.hpp"

using namespace duckdb;

namespace {

std::atomic<int64_t> g_sap_calls {0};
std::mutex g_out_mu;

string Json(const string &s) {
	string out = "\"";
	for (char c : s) {
		switch (c) {
		case '"':
			out += "\\\"";
			break;
		case '\\':
			out += "\\\\";
			break;
		case '\n':
			out += "\\n";
			break;
		case '\r':
			out += "\\r";
			break;
		case '\t':
			out += "\\t";
			break;
		default:
			if (static_cast<unsigned char>(c) < 0x20) {
				char buf[8];
				snprintf(buf, sizeof(buf), "\\u%04x", c);
				out += buf;
			} else {
				out += c;
			}
		}
	}
	return out + "\"";
}

string JsonList(const vector<string> &items) {
	string out = "[";
	for (idx_t i = 0; i < items.size(); i++) {
		out += (i ? "," : "") + Json(items[i]);
	}
	return out + "]";
}

void Reply(const string &line) {
	std::lock_guard<std::mutex> guard(g_out_mu);
	std::cout << line << std::endl;
}

// Stands in for gw_invoke: who the executing session is, read in C++ from QuackSessionState (I5).
void WhoamiFun(DataChunk &args, ExpressionState &state, Vector &result) {
	auto live = RequireLiveQuackSession(state.GetContext());
	for (idx_t i = 0; i < args.size(); i++) {
		result.SetValue(i, Value(live->Principal()));
	}
}

// Stands in for a SAP call: the execution-time guard runs before it, then it is counted (I6).
void SapCallFun(DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t i = 0; i < args.size(); i++) {
		auto live = RequireLiveQuackSession(state.GetContext());
		QUACK_OAUTH_PAUSE("sap.call"); // a SAP call in progress, under the execution guard
		g_sap_calls++;
		result.SetValue(i, Value::BIGINT(args.GetValue(0, i).GetValue<int64_t>()));
	}
}

void RegisterTestFunctions(DatabaseInstance &db) {
	ExtensionLoader loader(db, "quack_oauth_test_host");
	ScalarFunction whoami("gw_whoami", {}, LogicalType::VARCHAR, WhoamiFun);
	whoami.SetVolatile();
	whoami.SetFallible();
	loader.RegisterFunction(whoami);
	ScalarFunction sap("gw_test_sap_call", {LogicalType::BIGINT}, LogicalType::BIGINT, SapCallFun);
	sap.SetVolatile();
	sap.SetFallible();
	loader.RegisterFunction(sap);
}

string QueryToJson(Connection &con, const string &sql) {
	auto result = con.Query(sql);
	if (result->HasError()) {
		return "ERR " + Json(result->GetError());
	}
	string out = "OK [";
	bool first_row = true;
	while (auto chunk = result->Fetch()) {
		for (idx_t r = 0; r < chunk->size(); r++) {
			out += first_row ? "[" : ",[";
			first_row = false;
			for (idx_t c = 0; c < chunk->ColumnCount(); c++) {
				auto v = chunk->GetValue(c, r);
				out += (c ? "," : "") + (v.IsNull() ? string("null") : Json(v.ToString()));
			}
			out += "]";
		}
	}
	return out + "]";
}

// I1 test: profiling is connection-local in DuckDB 2.0.1 (no SET GLOBAL), so switch it on for every
// connection as it opens, quack's throwaway authn/authz connections and session connections included.
class ProfileEveryConnection : public ExtensionCallback {
public:
	explicit ProfileEveryConnection(string dir_p) : dir(std::move(dir_p)) {
	}
	void OnConnectionOpened(ClientContext &context) override {
		auto &config = ClientConfig::GetConfig(context);
		config.enable_profiler = true;
		config.profiler_print_format = "json";
		config.profiler_save_location = dir + "/profile-" + std::to_string(counter++) + ".json";
	}

private:
	string dir;
	std::atomic<int64_t> counter {0};
};

struct Args {
	string listen = "quack:localhost:0";
	string quack_extension = quack_oauth_test::DefaultQuackPath();
	bool no_quack = false; // start the host without LOADing quack (it must refuse)
	bool external_access_off = false; // as erpl-gateway (P29): external access off before Start
	bool allow_key_fetch = false;     // the option that a gateway needs together with --external-access-off
	vector<QuackOauthIssuer> issuers;
	idx_t max_sessions = 256;
	idx_t max_per_principal = 8;
	int64_t idle_timeout_s = 3600;
	int64_t sweep_ms = 0; // 0 = the library default
	bool force_mbedtls_unsafe = false;
	bool preset_mbedtls_util = false;
	string audit_file;
	bool audit_allowed = false; // erpl-gateway G7: authz_ok records too
	string all_logging; // directory for profiler output; empty = off
	string late_profiling; // directory: a profiling callback registered after Start (I1 test)
	int64_t jwks_wait_ms = -1;
	int64_t max_token_lifetime_s = -1;
	int64_t max_revocations = -1;
	int64_t clock_skew_s = -1;
	int64_t teardown_queue = -1;
	int64_t self_message_timeout_s = -1;
	bool jwks_allow_plain_http = false;
	// B7 host hooks, in this order: "pack.tool=N" adds LIMIT N; "text=A0nn" denies any statement whose
	// SQL contains text; "pack.tool=<sql>" rewrites to sql; "pack.tool" throws.
	vector<std::pair<string, string>> hook_limit, hook_deny, hook_rewrite;
	vector<string> hook_throw;
	// Review F4/F3 (QuackOauthHostOptions::authorization_hooks, installed before quack serves):
	// "--hook-deny-at-start text=A0nn" as --hook-deny; "--hook-record" logs each statement's kind,
	// admin flag and pack.tool (the `hook-log` command prints them).
	vector<std::pair<string, string>> hook_deny_at_start;
	// "--tool-deny pack.tool=A0nn:what": the G4 tool call-out denies that tool with its own code and
	// <what> (QuackOauthToolAnswer::Deny); audit detail "policy: custom".
	std::map<string, std::pair<string, string>> tool_deny;
	bool hook_record = false;
	// "--hook-reenter <method>": on demo.orders the hook calls a host method (F8 re-entry test):
	// sweep, stop-quack, stop or register.
	vector<string> hook_reenter;
	// "--policy-admin throw|sweep": the G4 is_admin policy call throws, or calls host->SweepNow()
	// (concurrency crew F5: policy call-outs follow the hook rules).
	string policy_admin;
	// G4 stand-in: "pack.tool" -> roles allowed to call it (empty: registered, nobody but admins).
	std::map<string, std::set<string>> tools;
};

bool ParseArgs(int argc, char **argv, Args &args) {
	for (int i = 1; i < argc; i++) {
		string a = argv[i];
		auto next = [&]() -> string {
			if (i + 1 >= argc) {
				throw std::runtime_error("missing value for " + a);
			}
			return argv[++i];
		};
		if (a == "--listen") {
			args.listen = next();
		} else if (a == "--quack-extension") {
			args.quack_extension = next();
		} else if (a == "--no-quack") {
			args.no_quack = true;
		} else if (a == "--allow-key-fetch") {
			args.allow_key_fetch = true;
		} else if (a == "--external-access-off") {
			args.external_access_off = true;
		} else if (a == "--issuer") {
			// issuer|audience|jwks_uri
			auto spec = next();
			auto p1 = spec.find('|');
			auto p2 = spec.find('|', p1 + 1);
			if (p1 == string::npos || p2 == string::npos) {
				throw std::runtime_error("--issuer wants issuer|audience|jwks_uri");
			}
			args.issuers.push_back({spec.substr(0, p1), spec.substr(p1 + 1, p2 - p1 - 1), spec.substr(p2 + 1)});
		} else if (a == "--max-sessions") {
			args.max_sessions = std::stoull(next());
		} else if (a == "--max-per-principal") {
			args.max_per_principal = std::stoull(next());
		} else if (a == "--idle-timeout-s") {
			args.idle_timeout_s = std::stoll(next());
		} else if (a == "--sweep-ms") {
			args.sweep_ms = std::stoll(next());
		} else if (a == "--hook-limit" || a == "--hook-deny" || a == "--hook-rewrite") {
			auto spec = next();
			auto eq = spec.find('=');
			auto &list = a == "--hook-limit" ? args.hook_limit : a == "--hook-deny" ? args.hook_deny : args.hook_rewrite;
			list.emplace_back(spec.substr(0, eq), eq == string::npos ? string() : spec.substr(eq + 1));
		} else if (a == "--hook-deny-at-start") {
			auto spec = next();
			auto eq = spec.find('=');
			args.hook_deny_at_start.emplace_back(spec.substr(0, eq), eq == string::npos ? string() : spec.substr(eq + 1));
		} else if (a == "--tool-deny") {
			auto spec = next();
			auto eq = spec.find('=');
			auto colon = spec.find(':', eq);
			if (eq == string::npos || colon == string::npos) {
				throw std::runtime_error("--tool-deny wants pack.tool=A0nn:what");
			}
			args.tool_deny[spec.substr(0, eq)] = {spec.substr(eq + 1, colon - eq - 1), spec.substr(colon + 1)};
		} else if (a == "--hook-record") {
			args.hook_record = true;
		} else if (a == "--hook-throw") {
			args.hook_throw.push_back(next());
		} else if (a == "--hook-reenter") {
			args.hook_reenter.push_back(next());
		} else if (a == "--policy-admin") {
			args.policy_admin = next();
		} else if (a == "--tool") {
			// pack.tool=role1,role2
			auto spec = next();
			auto eq = spec.find('=');
			auto &roles = args.tools[spec.substr(0, eq)];
			if (eq != string::npos) {
				auto list = spec.substr(eq + 1);
				size_t pos = 0;
				while (pos <= list.size() && !list.empty()) {
					auto comma = list.find(',', pos);
					roles.insert(list.substr(pos, comma == string::npos ? string::npos : comma - pos));
					if (comma == string::npos) {
						break;
					}
					pos = comma + 1;
				}
			}
		} else if (a == "--force-mbedtls-unsafe") {
			args.force_mbedtls_unsafe = true;
		} else if (a == "--preset-mbedtls-util") {
			args.preset_mbedtls_util = true;
		} else if (a == "--audit-file") {
			args.audit_file = next();
		} else if (a == "--audit-allowed") {
			args.audit_allowed = true;
		} else if (a == "--all-logging") {
			args.all_logging = next();
		} else if (a == "--late-profiling") {
			args.late_profiling = next();
		} else if (a == "--jwks-wait-ms") {
			args.jwks_wait_ms = std::stoll(next());
		} else if (a == "--max-token-lifetime-s") {
			args.max_token_lifetime_s = std::stoll(next());
		} else if (a == "--max-revocations") {
			args.max_revocations = std::stoll(next());
#ifdef QUACK_OAUTH_TEST_HOOKS
		} else if (a == "--test-disable-parser-walk") {
			quack_oauth::test_hooks::DisableParserWalk();
#endif
		} else if (a == "--jwks-allow-plain-http") {
			args.jwks_allow_plain_http = true;
		} else if (a == "--self-message-timeout-s") {
			args.self_message_timeout_s = std::stoll(next());
		} else if (a == "--teardown-queue") {
			args.teardown_queue = std::stoll(next());
		} else if (a == "--clock-skew-s") {
			args.clock_skew_s = std::stoll(next());
		} else {
			throw std::runtime_error("unknown argument " + a);
		}
	}
	return true;
}

int Version() {
	DuckDB db(nullptr);
	Connection con(db);
	quack_oauth_test::LoadPinnedQuack(con, quack_oauth_test::DefaultQuackPath());
	std::cout << "quack_oauth_test_host DuckDB " << DuckDB::LibraryVersion() << " quack "
	          << QuackOauthHost::QuackCommit() << "\n";
	std::cout << QueryToJson(con, "SELECT extension_name, extension_version, install_mode FROM duckdb_extensions() "
	                              "WHERE loaded ORDER BY 1")
	          << "\n";
	return 0;
}

} // namespace

// Removes quack's server while clients are connected. Like every StopServer, it goes through the
// host, under its tick lock (F4).
bool ForceStop(QuackOauthHost &host, DatabaseInstance &) {
	return host.StopQuackServer("forced stop (test)");
}

int main(int argc, char **argv) {
	if (argc >= 2 && std::strcmp(argv[1], "--version") == 0) {
		return Version();
	}
	Args args;
	try {
		ParseArgs(argc, argv, args);
	} catch (std::exception &ex) {
		std::cerr << ex.what() << "\n";
		return 2;
	}

	DBConfig config;
	config.SetOptionByName("autoinstall_known_extensions", Value::BOOLEAN(false));
	config.SetOptionByName("autoload_known_extensions", Value::BOOLEAN(false));
	if (args.force_mbedtls_unsafe) {
		// I1/I8 start-up test: DuckDB's non-cryptographic random source for quack's ids.
		config.SetOptionByName("force_mbedtls_unsafe", Value::BOOLEAN(true));
	}
	if (args.external_access_off) {
		// As erpl-gateway opens its database: with external access off, the persistent secret directory
		// cannot be read, and quack_serve looks secrets up.
		config.SetOptionByName("allow_persistent_secrets", Value::BOOLEAN(false));
	}
	DuckDB db(nullptr, &config);
	if (args.preset_mbedtls_util) {
		// I1/I8 start-up test: a random source that is not the gateway's OpenSSL CSPRNG.
		DBConfig::GetConfig(*db.instance).encryption_util =
		    make_shared_ptr<duckdb_mbedtls::MbedTlsWrapper::AESStateMBEDTLSFactory>();
	}
	RegisterTestFunctions(*db.instance);
	if (!args.no_quack) {
		// P27: quack is a LOADed, pinned, signed release file (I9 in the gateway).
		try {
			Connection loader(db);
			quack_oauth_test::LoadPinnedQuack(loader, args.quack_extension);
		} catch (std::exception &ex) {
			std::cerr << "quack: " << ex.what() << "\n";
			Reply("FAILED " + Json(ex.what()));
			return 2;
		}
	}

	if (args.external_access_off) {
		Connection setup(db);
		auto r = setup.Query("SET GLOBAL enable_external_access = false");
		if (r->HasError()) {
			std::cerr << "external access setup failed: " << r->GetError() << "\n";
			return 2;
		}
	}

	if (!args.all_logging.empty()) {
		// I1 test: every log type at trace level, and profiling on every connection, before the server
		// starts and the configuration lock is set.
		DBConfig::GetConfig(*db.instance)
		    .GetCallbackManager()
		    .Register(make_shared_ptr<ProfileEveryConnection>(args.all_logging));
		Connection setup(db);
		// Every log type DuckDB and quack register, listed explicitly so opt-in types are on too.
		string types;
		for (auto name : {"QueryLog", "FileSystem", "HTTP", "PhysicalOperator", "Metrics", "Checkpoint",
		                  "Transaction", "AdaptiveFilter", "ParquetPrefetch", "AsyncTaskSchedule", "ReadAheadBudget",
		                  "ProgressVerification", "ExternalResource", "Quack"}) {
			if (db.instance->GetLogManager().LookupLogType(name)) {
				types += string(types.empty() ? "" : ", ") + "'" + name + "'";
			}
		}
		auto r = setup.Query("CALL enable_logging([" + types + "], level = 'trace')");
		if (r->HasError()) {
			std::cerr << "logging setup failed: " << r->GetError() << "\n";
			return 2;
		}
	}

	std::ofstream audit;
	std::mutex audit_mu;
	if (!args.audit_file.empty()) {
		audit.open(args.audit_file, std::ios::app);
	}

	QuackOauthHostOptions options;
	options.listen_uri = args.listen;
	options.identity.issuers = args.issuers;
	options.identity.max_sessions = args.max_sessions;
	options.identity.max_sessions_per_principal = args.max_per_principal;
	options.identity.idle_timeout_s = args.idle_timeout_s;
	if (args.sweep_ms > 0) {
		options.identity.sweep_interval_ms = args.sweep_ms;
	}
	if (args.jwks_wait_ms >= 0) {
		options.identity.jwks_wait_ms = args.jwks_wait_ms;
	}
	if (args.max_token_lifetime_s >= 0) {
		options.identity.max_token_lifetime_s = args.max_token_lifetime_s;
	}
	if (args.max_revocations >= 0) {
		options.identity.max_revocations = static_cast<idx_t>(args.max_revocations);
	}
	if (args.clock_skew_s >= 0) {
		options.identity.clock_skew_s = args.clock_skew_s;
	}
	if (args.teardown_queue >= 0) {
		options.teardown_queue_max = static_cast<idx_t>(args.teardown_queue);
	}
	options.identity.allow_key_fetch_without_external_access = args.allow_key_fetch;
	if (args.jwks_allow_plain_http) {
		options.identity.jwks_require_https = false;
	}
	if (args.self_message_timeout_s >= 0) {
		options.self_message_timeout_s = args.self_message_timeout_s;
	}
	options.identity.audit_key = "test-host-audit-key";
	options.identity.audit_key_id = "test-k1";
	options.identity.audit_allowed = args.audit_allowed;
	options.identity.audit_sink = [&](const QuackOauthAuditRecord &r) {
		std::lock_guard<std::mutex> guard(audit_mu);
		if (!audit.is_open()) {
			return;
		}
		audit << "{\"ts\":" << r.ts_s << ",\"event\":" << Json(r.event) << ",\"error_id\":" << Json(r.error_id)
		      << ",\"code\":" << Json(r.code) << ",\"principal\":" << Json(r.principal)
		      << ",\"session_hmac\":" << Json(r.session_hmac) << ",\"key_id\":" << Json(r.key_id)
		      << ",\"detail\":" << Json(r.detail) << ",\"severity\":" << Json(r.severity)
		      << ",\"kind\":" << Json(r.kind) << ",\"object\":" << Json(r.object)
		      << ",\"sql_sha256\":" << Json(r.sql_sha256) << ",\"roles\":[";
		for (size_t i = 0; i < r.roles.size(); i++) {
			audit << (i ? "," : "") << Json(r.roles[i]);
		}
		audit << "]}" << std::endl;
	};

	for (auto tool : {"gwtest.whoami", "gwtest.sap"}) {
		if (!args.tools.count(tool)) {
			args.tools[tool] = {"gw-user", "gw-admin"};
		}
	}
	// "<role>" matches the token's roles claim; "scope:<name>" matches its scopes (scope/scp), which a
	// policy must ask for explicitly: roles never include scopes.
	auto has_role = [](const QuackOauthPrincipal &who, const std::set<string> &roles) {
		for (auto &role : who.roles) {
			if (roles.count(role)) {
				return true;
			}
		}
		for (auto &scope : who.scopes) {
			if (roles.count("scope:" + scope)) {
				return true;
			}
		}
		return false;
	};
	auto gw_error_of = [](const string &id) {
		auto error = quack_oauth::GwError::A005;
		for (int i = 0; i <= static_cast<int>(quack_oauth::GwError::A020); i++) {
			auto e = static_cast<quack_oauth::GwError>(i);
			if (string(quack_oauth::GwErrorId(e)) == "GW-" + id) {
				error = e;
			}
		}
		return error;
	};
	options.identity.policy.tool = [&](const QuackOauthPrincipal &who, const string &pack,
	                                   const string &tool) -> QuackOauthToolAnswer {
		auto denied = args.tool_deny.find(pack + "." + tool);
		if (denied != args.tool_deny.end()) {
			return QuackOauthToolAnswer::Deny(gw_error_of(denied->second.first), denied->second.second,
			                                  "policy: custom");
		}
		auto it = args.tools.find(pack + "." + tool);
		if (it == args.tools.end()) {
			return QuackOauthToolDecision::NotATool;
		}
		return has_role(who, it->second) ? QuackOauthToolDecision::Allowed : QuackOauthToolDecision::Denied;
	};
	options.identity.policy.visible_packs = [&](const QuackOauthPrincipal &who) {
		std::set<string> packs;
		for (auto &kv : args.tools) {
			if (has_role(who, kv.second)) {
				packs.insert(kv.first.substr(0, kv.first.find('.')));
			}
		}
		return vector<string>(packs.begin(), packs.end());
	};

	std::atomic<QuackOauthHost *> policy_host {nullptr};
	if (!args.policy_admin.empty()) {
		auto mode = args.policy_admin;
		options.identity.policy.is_admin = [mode, &policy_host](const QuackOauthPrincipal &) -> bool {
			if (mode == "throw") {
				throw std::runtime_error("policy store unavailable (test)");
			}
			try {
				if (auto h = policy_host.load()) {
					h->SweepNow();
				}
			} catch (std::exception &) {
				// swallowed on purpose: the re-entry must be refused even if the policy ignores the error
			}
			return false;
		};
	}

	// Review F4: hooks handed to Start, in force before quack opens its port.
	std::mutex hook_log_mu;
	vector<string> hook_log;
	if (args.hook_record) {
		options.authorization_hooks.push_back([&hook_log_mu, &hook_log](const QuackOauthAuthzContext &ctx) {
			string kind;
			switch (ctx.kind) {
			case QuackOauthStatementKind::ToolCall:
				kind = "ToolCall";
				break;
			case QuackOauthStatementKind::Transaction:
				kind = "Transaction";
				break;
			case QuackOauthStatementKind::Admin:
				kind = "Admin";
				break;
			}
			std::lock_guard<std::mutex> guard(hook_log_mu);
			hook_log.push_back("{\"kind\":" + Json(kind) + ",\"admin\":" + (ctx.admin ? "true" : "false") +
			                   ",\"pack\":" + Json(ctx.pack) + ",\"tool\":" + Json(ctx.tool) + "}");
			return QuackOauthAuthzDecision::Allow();
		});
	}
	for (auto &kv : args.hook_deny_at_start) {
		auto error = gw_error_of(kv.second);
		options.authorization_hooks.push_back([kv, error](const QuackOauthAuthzContext &ctx) {
			if (ctx.sql.find(kv.first) == string::npos) {
				return QuackOauthAuthzDecision::Allow();
			}
			return QuackOauthAuthzDecision::Deny(error, string(), "host hook: " + kv.first);
		});
	}

	unique_ptr<QuackOauthHost> host;
	try {
		host = QuackOauthHost::Start(*db.instance, options);
	} catch (std::exception &ex) {
		ErrorData error(ex);
		std::cerr << "START FAILED " << error.RawMessage() << "\n";
		Reply("FAILED " + Json(error.RawMessage()));
		return 3;
	}
	policy_host = host.get();
	{
		// B7: the gateway's kind of hook, as a test stand-in.
		auto tool_of = [](const QuackOauthAuthzContext &ctx) {
			return ctx.pack.empty() ? string() : ctx.pack + "." + ctx.tool;
		};
		for (auto &kv : args.hook_limit) {
			host->RegisterAuthorizationHook([kv, tool_of](const QuackOauthAuthzContext &ctx) {
				if (tool_of(ctx) != kv.first || ctx.sql.find("LIMIT") != string::npos) {
					return QuackOauthAuthzDecision::Allow();
				}
				return QuackOauthAuthzDecision::Rewrite(ctx.sql + " LIMIT " + kv.second);
			});
		}
		for (auto &kv : args.hook_deny) {
			auto error = quack_oauth::GwError::A005;
			for (int i = 0; i <= static_cast<int>(quack_oauth::GwError::A020); i++) {
				auto e = static_cast<quack_oauth::GwError>(i);
				if (string(quack_oauth::GwErrorId(e)) == "GW-" + kv.second) {
					error = e;
				}
			}
			host->RegisterAuthorizationHook([kv, error](const QuackOauthAuthzContext &ctx) {
				if (ctx.sql.find(kv.first) == string::npos) {
					return QuackOauthAuthzDecision::Allow();
				}
				return QuackOauthAuthzDecision::Deny(error, string(), "host hook: " + kv.first);
			});
		}
		for (auto &kv : args.hook_rewrite) {
			host->RegisterAuthorizationHook([kv, tool_of](const QuackOauthAuthzContext &ctx) {
				return tool_of(ctx) == kv.first ? QuackOauthAuthzDecision::Rewrite(kv.second)
				                                : QuackOauthAuthzDecision::Allow();
			});
		}
		for (auto &method : args.hook_reenter) {
			auto *h = host.get();
			host->RegisterAuthorizationHook([method, tool_of, h](const QuackOauthAuthzContext &ctx) {
				if (tool_of(ctx) != "demo.orders") {
					return QuackOauthAuthzDecision::Allow();
				}
				try {
					if (method == "sweep") {
						h->SweepNow();
					} else if (method == "stop-quack") {
						h->StopQuackServer("stopped from a hook (test)");
					} else if (method == "stop") {
						h->Stop();
					} else if (method == "register") {
						h->RegisterAuthorizationHook(
						    [](const QuackOauthAuthzContext &) { return QuackOauthAuthzDecision::Allow(); });
					}
				} catch (std::exception &) {
					// swallowed on purpose: the re-entry must be refused even if the hook ignores the error
				}
				return QuackOauthAuthzDecision::Allow();
			});
		}
		for (auto &name : args.hook_throw) {
			host->RegisterAuthorizationHook([name, tool_of](const QuackOauthAuthzContext &ctx) {
				if (tool_of(ctx) == name) {
					throw std::runtime_error("host hook failed");
				}
				return QuackOauthAuthzDecision::Allow();
			});
		}
	}
	if (!args.all_logging.empty()) {
		// Proves the profiling hook works: the host's own connection profiles (C++ bypass of the lock).
		auto &config = ClientConfig::GetConfig(*host->HostConnection().context);
		config.enable_profiler = true;
		config.profiler_print_format = "json";
		config.profiler_save_location = args.all_logging + "/profile-host.json";
	}
	if (!args.late_profiling.empty()) {
		// I1 test: an extension callback registered after Start switches profiling back on for every new
		// connection, quack's authn connections included. Authn must refuse to run profiled.
		DBConfig::GetConfig(*db.instance)
		    .GetCallbackManager()
		    .Register(make_shared_ptr<ProfileEveryConnection>(args.late_profiling));
	}
	{
		// Tools every test can call: who am I (gw_invoke stand-in), and n SAP calls.
		auto &con = host->HostConnection();
		for (auto sql : {"CREATE SCHEMA gwtest", "CREATE MACRO gwtest.whoami() AS TABLE SELECT gw_whoami() AS principal",
		                 "CREATE MACRO gwtest.sap(n) AS TABLE SELECT range AS i, gw_test_sap_call(range) AS v FROM range(n)"}) {
			auto r = con.Query(sql);
			if (r->HasError()) {
				std::cerr << "setup failed: " << r->GetError() << "\n";
				return 2;
			}
		}
	}
	Reply("LISTEN " + host->ListenUri());

	std::mutex force_stop_mu;
	string force_stop_result = "none";
	std::thread force_stopper;
	string line;
	while (std::getline(std::cin, line)) {
		auto space = line.find(' ');
		auto cmd = line.substr(0, space);
		auto rest = space == string::npos ? string() : line.substr(space + 1);
		try {
			if (cmd == "quit") {
				break;
			} else if (cmd == "revoke") {
				Reply("OK " + std::to_string(host->Revoke(rest)));
			} else if (cmd == "sessions") {
				string out = "OK [";
				bool first = true;
				for (auto &s : host->Sessions()) {
					out += (first ? "" : ",");
					first = false;
					out += "{\"hmac\":" + Json(s.session_hmac) + ",\"principal\":" + Json(s.principal) +
					       ",\"state\":" + Json(s.state) + ",\"exp\":" + std::to_string(s.exp_s) +
					       ",\"idle_ms\":" + std::to_string(s.idle_ms) + ",\"roles\":" + JsonList(s.roles) +
					       ",\"scopes\":" + JsonList(s.scopes) + "}";
				}
				Reply(out + "]");
			} else if (cmd == "live") {
				// quack's own listing of this server's client sessions (the sentinel excluded)
				Reply("OK " + std::to_string(host->QuackSessionCount()));
			} else if (cmd == "sweep") {
				host->SweepNow();
				Reply("OK");
			} else if (cmd == "serving") {
				Reply(string("OK ") + (host->Serving() ? "true" : "false"));
			} else if (cmd == "prefetch") {
				// QuackOauthHost::PrefetchJwks(<ms>): one JSON object per issuer
				auto results = host->PrefetchJwks(std::chrono::milliseconds(std::stoll(rest.empty() ? "5000" : rest)));
				string out = "OK [";
				for (idx_t i = 0; i < results.size(); i++) {
					auto &r = results[i];
					out += string(i ? "," : "") + "{\"issuer\":" + Json(r.issuer) + ",\"jwks_uri\":" + Json(r.jwks_uri) +
					       ",\"ok\":" + (r.ok ? "true" : "false") + ",\"kids\":" + std::to_string(r.kids) +
					       ",\"error\":" + Json(r.error) + "}";
				}
				Reply(out + "]");
			} else if (cmd == "metrics") {
				auto m = host->Metrics();
				Reply("OK {\"termination_undelivered_total\":" + std::to_string(m.termination_undelivered_total) +
				      ",\"sessions_undelivered\":" + std::to_string(m.sessions_undelivered) +
				      ",\"oldest_undelivered_ms\":" + std::to_string(m.oldest_undelivered_ms) + "}");
			} else if (cmd == "hook-log") {
				std::lock_guard<std::mutex> guard(hook_log_mu);
				string out = "OK [";
				for (idx_t i = 0; i < hook_log.size(); i++) {
					out += (i ? "," : "") + hook_log[i];
				}
				Reply(out + "]");
			} else if (cmd == "sapcalls") {
				Reply("OK " + std::to_string(g_sap_calls.load()));
			} else if (cmd == "force-stop-async") {
				// Like force-stop, from another thread, so a test can pause the sweeper's tick meanwhile.
				force_stop_result = "pending";
				force_stopper = std::thread([&]() {
					auto stopped = ForceStop(*host, *db.instance);
					std::lock_guard<std::mutex> guard(force_stop_mu);
					force_stop_result = stopped ? "stopped" : "absent";
				});
				Reply("OK");
			} else if (cmd == "force-stop-result") {
				std::lock_guard<std::mutex> guard(force_stop_mu);
				Reply("OK " + force_stop_result);
			} else if (cmd == "force-stop") {
				// Simulates a quack_stop that got past I4: quack frees the server under the host.
				auto stopped = ForceStop(*host, *db.instance);
				Reply(string("OK ") + (stopped ? "stopped" : "absent"));
			} else if (cmd == "replace-server") {
				// Simulates a quack_stop + quack_serve at the same URI behind the host's back (F3): a new
				// quack server instance, through quack's own SQL (the host links no quack symbol).
				auto &con = host->HostConnection();
				auto stop = con.Query("SELECT * FROM quack_stop('" + host->ListenUri() + "')");
				auto serve = con.Query("SELECT * FROM quack_serve('" + host->ListenUri() +
				                       "', token = 'replacement-server-token-0000', disable_ssl = true)");
				Reply(stop->HasError() || serve->HasError() ? "ERR " + Json(stop->HasError() ? stop->GetError()
				                                                                         : serve->GetError())
				                                            : "OK");
			} else if (cmd == "drift") {
				// Simulates a callback setting changed behind the lock (C++ bypass).
				DBConfig::GetConfig(*db.instance)
				    .SetOptionByName(Identifier("quack_authorization_function"), Value("quack_nop_authorization"));
				Reply("OK");
			} else if (cmd == "statement-type") {
				// The parser's statement type for one statement (pins parser facts the deny list relies on).
				auto parser = Parser::GetBuiltinParser();
				parser.ParseQuery(rest);
				Reply("OK " + (parser.statements.size() == 1 ? StatementTypeToString(parser.statements[0]->type)
				                                              : string("MULTI")));
			} else if (cmd == "query-unmarked") {
				// A connection the host did not mark as its own (I4 primary barrier).
				Connection unmarked(db);
				Reply(QueryToJson(unmarked, rest));
			} else if (cmd == "query") {
				Reply(QueryToJson(host->HostConnection(), rest));
#ifdef QUACK_OAUTH_TEST_HOOKS
			} else if (cmd == "arm") {
				auto sp = rest.find(' ');
				quack_oauth::test_hooks::Arm(rest.substr(0, sp), sp == string::npos ? 0 : std::stoi(rest.substr(sp + 1)));
				Reply("OK");
			} else if (cmd == "wait") {
				auto sp1 = rest.find(' ');
				auto sp2 = rest.find(' ', sp1 + 1);
				auto ok = quack_oauth::test_hooks::WaitParked(rest.substr(0, sp1),
				                                              std::stoi(rest.substr(sp1 + 1, sp2 - sp1 - 1)),
				                                              std::stoi(rest.substr(sp2 + 1)));
				Reply(ok ? "OK" : "ERR timeout");
			} else if (cmd == "disconnect-sessions") {
				// As if every client sent quack its DISCONNECT_MESSAGE now, whatever runs on the session
				// (review F2: quack drops the connection while a guarded SAP call is still running).
				auto uri = host->ListenUri();
				auto port = std::stoi(uri.substr(uri.rfind(':') + 1));
				string out;
				for (auto &kv : QuackOauthRegistry(host->State()).Snapshot()) {
					duckdb_httplib_openssl::Client http("localhost", port);
					http.set_read_timeout(10, 0);
					auto body = quack_oauth::wire::EncodeDisconnect(kv.first);
					auto res = http.Post("/quack", body.data(), body.size(), "application/vnd.duckdb");
					string answer;
					if (!res) {
						answer = "transport " + duckdb_httplib_openssl::to_string(res.error());
					} else if (res->status != 200) {
						answer = "http " + std::to_string(res->status);
					} else {
						auto decoded = quack_oauth::wire::DecodeResponse(res->body);
						answer = decoded.Is(quack_oauth::wire::MessageType::SUCCESS_RESPONSE) ? "ok" : decoded.error;
					}
					out += (out.empty() ? "" : ",") + answer;
				}
				Reply("OK " + out);
			} else if (cmd == "scan-token") {
				std::ifstream in(rest, std::ios::binary);
				string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
				Reply(string("OK ") + (QuackOauthTestTokenAppearsIn(host->State(), text) ? "found" : "absent"));
			} else if (cmd == "release") {
				quack_oauth::test_hooks::Release(rest);
				Reply("OK");
#endif
			} else {
				Reply("ERR unknown command");
			}
		} catch (std::exception &ex) {
			ErrorData error(ex);
			Reply("ERR " + Json(error.RawMessage()));
		}
	}
	if (force_stopper.joinable()) {
		force_stopper.join();
	}
	host->Stop();
	policy_host = nullptr;
	host.reset();
	return 0;
}
