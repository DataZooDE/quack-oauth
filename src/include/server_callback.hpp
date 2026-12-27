#pragma once

#include <stdexcept>

// Server-callback mode (erpl-gateway IDENTITY-CONTRACT v3, I0-I8).
//
// quack 3bc63c0 runs `SELECT <quack_authentication_function>(id, auth, server_token)` when a client
// connects and `SELECT <quack_authorization_function>(id, sql)` before every PREPARE, both on a
// throwaway connection. In this mode those two settings name the functions below; a C++ host (the
// gateway) owns the server token, the registry and the sweeper (quack_oauth_host.hpp).
//
// Nothing here is reachable from client SQL in a way that binds, lists or ends a session:
//   - the callbacks refuse to run in a context that carries a quack session (GW-A011),
//   - authn additionally requires the host's server token, which no SQL can read (I1),
//   - the host-only SQL functions require the gateway-owned context marker (I4).

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "duckdb/common/shared_ptr.hpp"
#include "duckdb/common/string.hpp"
#include "duckdb/common/vector.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

#include "gw_errors.hpp"
#include "session_registry.hpp"

namespace duckdb {

class ClientContext;
class DatabaseInstance;

// The fully qualified names the host writes into quack's two GLOBAL callback settings (I0). The
// `system.main.` qualification means no macro in any user schema can shadow them.
constexpr const char *QUACK_OAUTH_AUTHN_FUNCTION = "system.main.quack_oauth_server_authenticate";
constexpr const char *QUACK_OAUTH_AUTHZ_FUNCTION = "system.main.quack_oauth_server_authorize";

struct QuackOauthIssuer {
	string issuer;   // exact `iss`
	string audience; // required `aud` member
	string jwks_uri;
	// Optional inline JWKS JSON (RFC 7517). When non-empty, signing keys are loaded from this string at
	// startup with zero HTTP fetches (jwks_uri may be empty and is never fetched). Malformed JSON or zero
	// usable signing keys fails closed at startup.
	string static_jwks_json;
};

// One audit row. Never carries a token or a raw connection id: `session_hmac` is
// HMAC-SHA256(audit_key, connection id), hex, under `key_id` (I8).
struct QuackOauthAuditRecord {
	int64_t ts_s = 0;
	string event;     // authn_ok | authn_denied | authz_denied | session_terminated | security | serving_stopped ...
	string error_id;  // "GW-A010", empty on success
	string code;      // HLD stable code, empty on success
	string principal; // iss#sub when known
	string session_hmac;
	string key_id;
	string detail; // short, never a secret
	// "" (informational), "warning" or "critical": how urgently an operator should look (review F4:
	// a termination that cannot be delivered escalates to critical).
	string severity;
	// authz_ok, authz_denied and introspection_rewritten (erpl-gateway G7): what the statement was, as far
	// as authorization got before it decided. `kind`: "tool_call", "transaction", "admin",
	// "introspection", or empty when the statement was refused before it was classified. `object`:
	// "<pack>.<tool>" for a tool call, as written. `sql_sha256`: the SHA-256 (hex) of the request text
	// as quack received it; the text itself is never in a record.
	string kind;
	string object;
	string sql_sha256;
	// authn_ok, authz_ok and authz_denied of a bound session: the token's `roles` claim, as bound.
	vector<string> roles;
};

// One issuer's result of QuackOauthHost::PrefetchJwks.
struct QuackOauthJwksPrefetchResult {
	string issuer;
	string jwks_uri;
	bool ok = false;
	idx_t kids = 0; // kids whose usable signing keys are now cached
	string error;   // why not (no secret, no key material); empty when ok
};

// Who is asking, as the registry bound it at authn (I5: from the server side only).
struct QuackOauthPrincipal {
	string principal; // iss#sub
	string issuer;
	string subject;
	vector<string> roles;  // the token's `roles` claim only, snapshot at authn
	vector<string> scopes; // its `scope` (space-split) and `scp`, snapshot at authn; never in roles
	int64_t exp_s = 0;
};

// Result of QuackOauthHost::VerifyBearerToken (stateless, no session slot allocated).
struct QuackOauthVerifyOutcome {
	bool ok = false;
	quack_oauth::GwError error = quack_oauth::GwError::A001;
	string detail; // for the host's own log, never for a client: may name addresses and options of the host
	QuackOauthPrincipal principal;
};

// G4's answer for one `<pack>.<tool>` (§3). NotATool: not a registered tool (GW-A006).
enum class QuackOauthToolDecision { NotATool, Allowed, Denied };

// What QuackOauthPolicy::tool returns: a QuackOauthToolDecision (it converts implicitly, so a call-out
// that returns the enum keeps working), or a denial with its own text (erpl-gateway G4: the policy
// decides alone, and the client still gets the gateway's GW-A005 line). The denial has the shape of a
// hook's QuackOauthAuthzDecision::Deny and the same clamp: `error` may be GW-A005, A006, A007, A008 or
// A011; any other code reaches the client as GW-A005, and the audit detail notes the code.
// A bare Denied keeps the catalogue's text ("the policy does not allow this tool for this principal").
struct QuackOauthToolAnswer {
	QuackOauthToolDecision decision = QuackOauthToolDecision::NotATool;
	quack_oauth::GwError error = quack_oauth::GwError::A005; // Denied: the GW id the client sees
	string what;   // Denied: replaces the catalogue's <what>; empty: keep it
	string detail; // Denied: audit only, never shown to the client; empty: "policy denies <pack>.<tool>"

	QuackOauthToolAnswer() = default;
	QuackOauthToolAnswer(QuackOauthToolDecision decision) : decision(decision) { // NOLINT: implicit on purpose
	}
	static QuackOauthToolAnswer Deny(quack_oauth::GwError error, string what = string(), string detail = string()) {
		QuackOauthToolAnswer a(QuackOauthToolDecision::Denied);
		a.error = error;
		a.what = std::move(what);
		a.detail = std::move(detail);
		return a;
	}
	bool operator==(QuackOauthToolDecision other) const {
		return decision == other;
	}
	bool operator!=(QuackOauthToolDecision other) const {
		return decision != other;
	}
};

// The gateway's policy (G4), asked on every statement; nothing is cached here (I6). Call-outs on quack's
// request threads (see QuackOauthHookReentry): a function that throws denies the statement with
// GW-A005, one that calls back into the host too. A blocking store read holds one HTTP worker.
struct QuackOauthPolicy {
	// Unset: nothing is a tool. Returns a QuackOauthToolDecision or a QuackOauthToolAnswer::Deny with its
	// own text (see QuackOauthToolAnswer).
	std::function<QuackOauthToolAnswer(const QuackOauthPrincipal &, const string &pack, const string &tool)> tool;
	// The pack schemas the principal may see in ATTACH introspection. Unset: none.
	std::function<vector<string>(const QuackOauthPrincipal &)> visible_packs;
	// Unset: the principal is an admin when its roles contain `admin_role` (roles only, never scopes).
	std::function<bool(const QuackOauthPrincipal &)> is_admin;
	string admin_role = "gw-admin";
};

struct QuackOauthServerConfig {
	vector<QuackOauthIssuer> issuers;
	idx_t max_sessions = 256;
	idx_t max_sessions_per_principal = 8;
	int64_t idle_timeout_s = 3600;
	// nbf/iat skew, capped at 60 s (I2). exp is enforced without skew. Every "issued before" check widens
	// by it, so for clock_skew_s after Start fresh tokens are refused too (GW-A016, "try again in N
	// seconds"): owner decision 2026-12-11 lowered the default from 60 s to 5 s.
	int64_t clock_skew_s = 5;
	int64_t sweep_interval_ms = 1000;
	// Longest token lifetime accepted (exp - iat), and how long a revocation is remembered: a token
	// issued before a revocation has expired once this horizon has passed (I2, I6).
	int64_t max_token_lifetime_s = 24 * 3600;
	// Revocations remembered at most; past it, authentication is refused (GW-A009) until old ones age
	// out. A revoke itself is never refused and never evicts.
	idx_t max_revocations = 4096;
	// Tokens issued before this Unix second (plus clock_skew_s) are refused: GW-A016 while that point is
	// still ahead, GW-A003 after it. Revocations live in memory only, so
	// by default a restart forces a fresh sign-in. -1 = the time QuackOauthHost::Start runs; 0 = no
	// limit (only for a host that persists revocations and re-applies them before serving).
	int64_t min_iat_s = -1;
	// A connect whose token needs a JWKS fetch while one is already running for the same issuer waits
	// at most this long for it, then gets GW-A015.
	int64_t jwks_wait_ms = 5000;
	// Every issuer's jwks_uri must be https://, or http:// to a loopback host (127.0.0.0/8, ::1,
	// localhost); Start refuses any other. Off only for a deployment that terminates TLS elsewhere.
	bool jwks_require_https = true;
	// For a host that turns enable_external_access off, so that the SQL of its clients reaches no network and no file:
	// that setting also stops the requests for the issuers' signing keys, and without keys nobody can log in (GW-A015;
	// the audit detail, VerifyBearerToken and PrefetchJwks name this option). True: these requests are made all the
	// same. It covers a GET of the `jwks_uri` addresses above as they are when QuackOauthHost::Start is called, and
	// nothing else: redirects are not followed, no address comes from a token, and all other requests of the extension
	// stay refused. Only C++ can set it: there is no setting and no environment variable for it, so SQL cannot.
	bool allow_key_fetch_without_external_access = false;
	// Host-owned key for the audit HMAC of connection ids. Empty: a random per-process key.
	string audit_key;
	string audit_key_id = "k0";
	// Called synchronously on quack's request threads, the sweeper and the cleanup worker, never with a
	// host lock held. A call-out: it must not call back into the host (refused, see
	// QuackOauthHookReentry) and should not block for long, since a request or a sweep waits for it.
	std::function<void(const QuackOauthAuditRecord &)> audit_sink;
	// erpl-gateway G7: also audit every statement authorization lets through, as `authz_ok` (principal,
	// session HMAC, kind, object, sql_sha256), after the final re-check. Off: only refusals are audited,
	// as before. ATTACH's introspection statements keep their own `introspection_rewritten` record.
	bool audit_allowed = false;
	// The login command, CLI command name, and config file name the fix texts point at.
	string login_command = "erpl-gateway login <gateway>";
	string command_name = "erpl-gateway";
	string config_name = "gateway.yaml";
	QuackOauthPolicy policy;
};

// Per-database server-callback state. Owned by the host (shared_ptr); the extension keeps only a
// weak reference, so dropping it makes both callbacks fail closed.
class QuackOauthServerState;

// I4 positive marker: only host C++ inserts it, on the gateway's own connections. Mark only
// connections the host owns that never run client SQL or SQL built from client input: on a marked
// connection the I4 guards (parser walk, bound-plan guard, host-only functions) do not apply.
void MarkGatewayHostContext(ClientContext &context);

void RegisterQuackOauthServerCallbacks(ExtensionLoader &loader);

// B7: a host authorization hook. It runs on every statement that passed quack-oauth's own checks
// (registry, I4 deny by kind, §3 grammar and policy), for admins and non-admins, but not on the
// pinned ATTACH introspection (already rewritten). It can only narrow: allow, rewrite, or deny.
// Valid only for the duration of the hook call: `principal` and `sql` are references into the
// authorization callback's frame. A hook that keeps anything for later (async work, a cache) copies it.
//
// Review F3 (erpl-gateway G4): which kind of statement the hook sees. quack-oauth decides it before any
// hook runs, so a host switches on it instead of inferring it (from an empty pack, say). A non-admin
// statement has passed the closed §3 grammar (one statement; Reject never reaches a hook, it is denied
// with GW-A006 first); an admin's statements skip that grammar. Fail closed in a host: deny any kind
// your switch does not know, since a later quack-oauth may add one (for example a read-only DESCRIBE).
enum class QuackOauthStatementKind {
	// Non-admin, one tool call: `FROM <pack>.<tool>(...)` (also as `SELECT ... FROM`, with simple
	// filters) or `CALL <pack>.<tool>(...)`, literal arguments only. `pack` and `tool` are set, and the G4
	// policy (QuackOauthPolicy::tool) has already answered Allowed for them.
	ToolCall,
	// Non-admin, one transaction statement: BEGIN [TRANSACTION], COMMIT, ROLLBACK, ABORT. `pack` and
	// `tool` are empty; no policy was asked (it runs no tool).
	Transaction,
	// An admin (QuackOauthPolicy::is_admin, or the admin role): any SQL that passed I4 deny by kind,
	// possibly several statements in one request. `pack` and `tool` are empty: the grammar was not
	// applied, so a tool call by an admin is not recognised as one.
	Admin,
};

// Valid only for the duration of the hook call (see above).
struct QuackOauthAuthzContext {
	const QuackOauthPrincipal &principal;
	bool admin;        // the same as kind == QuackOauthStatementKind::Admin
	const string &sql; // the statement as it would run (after earlier hooks)
	string pack;       // ToolCall: the tool's schema and name, as written; empty otherwise
	string tool;
	QuackOauthStatementKind kind; // review F3: see QuackOauthStatementKind
};

struct QuackOauthAuthzDecision {
	enum class Kind { Allow, Rewrite, Deny };
	Kind kind = Kind::Allow;
	string sql;                                     // Rewrite: the statement to run instead
	quack_oauth::GwError error = quack_oauth::GwError::A005; // Deny: the GW id the client sees
	string what;                                    // Deny: replaces the catalogue's <what>; empty: keep it
	string detail;                                  // audit only, never shown to the client

	static QuackOauthAuthzDecision Allow() {
		return QuackOauthAuthzDecision();
	}
	static QuackOauthAuthzDecision Rewrite(string sql) {
		QuackOauthAuthzDecision d;
		d.kind = Kind::Rewrite;
		d.sql = std::move(sql);
		return d;
	}
	// `error` is shown to the client and written to the audit log. Use the authorization codes a
	// client can act on: GW-A005 (forbidden), GW-A006 (not a tool / not allowed SQL), GW-A007,
	// GW-A008 (session ended), GW-A011 (reserved function). Any other code (A010 server token, A020
	// not serving, A001-A004 token problems, ...) means something else to operators: it is replaced by
	// GW-A005, and the audit detail notes the hook's code.
	static QuackOauthAuthzDecision Deny(quack_oauth::GwError error, string what = string(), string detail = string()) {
		QuackOauthAuthzDecision d;
		d.kind = Kind::Deny;
		d.error = error;
		d.what = std::move(what);
		d.detail = std::move(detail);
		return d;
	}
};

// Called on quack's request threads, concurrently; must be thread-safe. A rewrite is checked again
// exactly like client SQL (I4 deny by kind; for non-admins one statement in the §3 grammar calling
// the same pack.tool); a rewrite that fails is refused with GW-A006, a hook that throws with GW-A005.
// A hook must not call back into the host (F8): QuackOauthHost::Stop, StopQuackServer, SweepNow and
// RegisterAuthorizationHook throw QuackOauthHookReentry when called from a hook on its thread, and
// the statement is refused with GW-A005 even if the hook swallows that error. A hook must not run SQL
// that reaches the callbacks either (that cannot be detected per thread).
//
// A hook must also not block on anything the gateway's own connection or the sweeper may hold.
using QuackOauthAuthorizationHook = std::function<QuackOauthAuthzDecision(const QuackOauthAuthzContext &)>;

// Thrown by the host methods a gateway call-out must not call (see above). Call-outs are the
// authorization hooks, the G4 policy functions (tool, visible_packs, is_admin), the audit sink and
// QuackOauthHostOptions::on_serving_stopped: they run on quack's request threads, the sweeper or the
// cleanup worker, and a call back into the host from there could deadlock or stop the server a
// request is running on.
class QuackOauthHookReentry : public std::runtime_error {
public:
	explicit QuackOauthHookReentry(const string &method)
	    : std::runtime_error("quack_oauth: " + method +
	                         " must not be called from a gateway call-out (hook, policy, audit sink)") {
	}
};

// Throws QuackOauthHookReentry (and marks the running call-out refused) when called from a call-out. Host methods
// call it first.
void QuackOauthRefuseFromHook(const char *method);

// Appends `hook`; hooks run in registration order, each on the previous one's rewrite. Safe while
// serving: a statement uses the hook list as it was when its authorization started. A host passes its
// hooks in QuackOauthHostOptions::authorization_hooks instead, so they are in force before quack serves.
void RegisterAuthorizationHook(QuackOauthServerState &state, QuackOauthAuthorizationHook hook);
// The number of hooks installed (tests).
idx_t QuackOauthAuthorizationHookCount(QuackOauthServerState &state);


} // namespace duckdb
