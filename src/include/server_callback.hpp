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
};

// Who is asking, as the registry bound it at authn (I5: from the server side only).
struct QuackOauthPrincipal {
	string principal; // iss#sub
	string issuer;
	string subject;
	vector<string> roles; // the token's roles and scopes, snapshot at authn
	int64_t exp_s = 0;
};

// G4's answer for one `<pack>.<tool>` (§3). NotATool: not a registered tool (GW-A006).
enum class QuackOauthToolDecision { NotATool, Allowed, Denied };

// The gateway's policy (G4), asked on every statement; nothing is cached here (I6).
struct QuackOauthPolicy {
	// Unset: nothing is a tool.
	std::function<QuackOauthToolDecision(const QuackOauthPrincipal &, const string &pack, const string &tool)> tool;
	// The pack schemas the principal may see in ATTACH introspection. Unset: none.
	std::function<vector<string>(const QuackOauthPrincipal &)> visible_packs;
	// Unset: the principal is an admin when its roles contain `admin_role`.
	std::function<bool(const QuackOauthPrincipal &)> is_admin;
	string admin_role = "gw-admin";
};

struct QuackOauthServerConfig {
	vector<QuackOauthIssuer> issuers;
	idx_t max_sessions = 256;
	idx_t max_sessions_per_principal = 8;
	int64_t idle_timeout_s = 3600;
	// nbf skew, capped at 60 s (I2). exp is enforced without skew.
	int64_t clock_skew_s = 60;
	int64_t sweep_interval_ms = 1000;
	// Longest token lifetime accepted (exp - iat), and how long a revocation is remembered: a token
	// issued before a revocation has expired once this horizon has passed (I2, I6).
	int64_t max_token_lifetime_s = 24 * 3600;
	// Revocations remembered at most; past it, authentication is refused (GW-A009) until old ones age
	// out. A revoke itself is never refused and never evicts.
	idx_t max_revocations = 4096;
	// Tokens issued before this Unix second are refused (GW-A003): revocations live in memory only, so
	// by default a restart forces a fresh sign-in. -1 = the time ConfigureQuackOauthServer runs; 0 = no
	// limit (only for a host that persists revocations and re-applies them before serving).
	int64_t min_iat_s = -1;
	// A connect whose token needs a JWKS fetch while one is already running for the same issuer waits
	// at most this long for it, then gets GW-A015.
	int64_t jwks_wait_ms = 5000;
	// Host-owned key for the audit HMAC of connection ids. Empty: a random per-process key.
	string audit_key;
	string audit_key_id = "k0";
	std::function<void(const QuackOauthAuditRecord &)> audit_sink;
	// The command the fix texts point at.
	string login_command = "erpl-gateway login <gateway>";
	QuackOauthPolicy policy;
};

// Per-database server-callback state. Owned by the host (shared_ptr); the extension keeps only a
// weak reference, so dropping it makes both callbacks fail closed.
class QuackOauthServerState;

// Install server-callback mode for `db`. `server_token` is the token the host hands to quack_serve;
// it is kept only in memory and scrubbed on destruction. Replaces any earlier state.
shared_ptr<QuackOauthServerState> ConfigureQuackOauthServer(DatabaseInstance &db, QuackOauthServerConfig config,
                                                            const string &server_token);
// Null when the mode is not configured (or the host dropped it).
shared_ptr<QuackOauthServerState> GetQuackOauthServer(DatabaseInstance &db);

quack_oauth::SessionRegistry &QuackOauthRegistry(QuackOauthServerState &state);
const QuackOauthServerConfig &QuackOauthConfig(QuackOauthServerState &state);
// Writes an audit record (fills ts, key id and the session HMAC from `connection_id` if given).
void QuackOauthAudit(QuackOauthServerState &state, QuackOauthAuditRecord record, const string &connection_id);
string QuackOauthSessionHmac(QuackOauthServerState &state, const string &connection_id);
// §8 instance sentinel (F3). Before it sends its own CONNECTION_REQUEST the host arms a one-time
// secret; the authentication callback admits exactly one connection presenting it (after the
// server-token check, so only quack's own callback gets there), records the id quack gave it and
// disarms. That connection never enters the registry: its statements get GW-A012.
void QuackOauthArmSentinel(QuackOauthServerState &state, const string &secret);
// The id the callback saw for the sentinel (empty if none arrived); disarms and scrubs the secret.
string QuackOauthTakeSentinelId(QuackOauthServerState &state);
// The sweeper's wake-up: authz/revoke ask for an early tick.
void QuackOauthSetWakeup(QuackOauthServerState &state, std::function<void()> wakeup);
void QuackOauthRequestSweep(QuackOauthServerState &state);

// I4 positive marker: only host C++ inserts it, on the gateway's own connections.
void MarkGatewayHostContext(ClientContext &context);
bool IsGatewayHostContext(ClientContext &context);
// True for a ClientContext quack created for a client session (it carries QuackSessionState).
bool HasQuackSession(ClientContext &context);

// Monotonic and wall clocks, in one place so the test host can pin them.
int64_t QuackOauthNowMs();
int64_t QuackOauthNowS();

void RegisterQuackOauthServerCallbacks(ExtensionLoader &loader);

// B7: a host authorization hook. It runs on every statement that passed quack-oauth's own checks
// (registry, I4 deny by kind, §3 grammar and policy), for admins and non-admins, but not on the
// pinned ATTACH introspection (already rewritten). It can only narrow: allow, rewrite, or deny.
struct QuackOauthAuthzContext {
	const QuackOauthPrincipal &principal;
	bool admin;
	const string &sql; // the statement as it would run (after earlier hooks)
	string pack;       // non-admin tool call: the tool's schema and name, as written; empty otherwise
	string tool;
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

// Thrown by the host methods a hook must not call (see above).
class QuackOauthHookReentry : public std::runtime_error {
public:
	explicit QuackOauthHookReentry(const string &method)
	    : std::runtime_error("quack_oauth: " + method + " must not be called from an authorization hook") {
	}
};

// True while an authorization hook runs on this thread. Host methods call RefuseFromHook first.
bool QuackOauthInAuthorizationHook();
// Throws QuackOauthHookReentry (and marks the running hook's statement refused) when called from a hook.
void QuackOauthRefuseFromHook(const char *method);

// Appends `hook`; hooks run in registration order, each on the previous one's rewrite. Safe while
// serving: a statement uses the hook list as it was when its authorization started.
void RegisterAuthorizationHook(QuackOauthServerState &state, QuackOauthAuthorizationHook hook);

// I4 primary barrier: in server-callback mode, quack-oauth's session and principal functions run only
// on a context the host marked (gw_host_context). Throws GW-A011 otherwise; a no-op when server-
// callback mode is not configured on this database.
void RequireGatewayHostContextIfServing(ClientContext &context);

#ifdef QUACK_OAUTH_TEST_HOOKS
// Test host only: whether `text` contains the server token, without ever revealing it (I1 test).
bool QuackOauthTestTokenAppearsIn(QuackOauthServerState &state, const string &text);
#endif

} // namespace duckdb
