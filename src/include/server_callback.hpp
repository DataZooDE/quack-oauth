#pragma once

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
};

// Per-database server-callback state. Owned by the host (shared_ptr); the extension keeps only a
// weak reference, so dropping it makes both callbacks fail closed.
class QuackOauthServerState;

// Install server-callback mode for `db`. `server_token` is the token the host hands to
// CreateServer; it is kept only in memory and scrubbed on destruction. Replaces any earlier state.
shared_ptr<QuackOauthServerState> ConfigureQuackOauthServer(DatabaseInstance &db, QuackOauthServerConfig config,
                                                            const string &server_token);
// Null when the mode is not configured (or the host dropped it).
shared_ptr<QuackOauthServerState> GetQuackOauthServer(DatabaseInstance &db);

quack_oauth::SessionRegistry &QuackOauthRegistry(QuackOauthServerState &state);
const QuackOauthServerConfig &QuackOauthConfig(QuackOauthServerState &state);
// Writes an audit record (fills ts, key id and the session HMAC from `connection_id` if given).
void QuackOauthAudit(QuackOauthServerState &state, QuackOauthAuditRecord record, const string &connection_id);
string QuackOauthSessionHmac(QuackOauthServerState &state, const string &connection_id);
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

#ifdef QUACK_OAUTH_TEST_HOOKS
// Test host only: whether `text` contains the server token, without ever revealing it (I1 test).
bool QuackOauthTestTokenAppearsIn(QuackOauthServerState &state, const string &text);
#endif

} // namespace duckdb
