#pragma once

// Host-internal part of server-callback mode (concurrency/API crew F6): used by quack_oauth_host.cpp,
// server_callback.cpp, the extension's I4 guard and tests, never by the gateway. The gateway uses
// QuackOauthHost (quack_oauth_host.hpp) only: the registry, the wake-up and the audit path are reached
// through methods that keep I6 (a session ends through the host's termination path, never by erasing
// a registry entry).

#include <chrono>
#include <set>

#include "duckdb/planner/planner_extension.hpp"

#include "server_callback.hpp"

namespace duckdb {

// Installs server-callback mode on `db` for one host, once (F3): refuses with GW-A020 while another
// host's state is alive on this database. `server_token` is the token the host hands to quack_serve;
// it is kept only in memory and scrubbed on destruction. `plan_guard` (the I4 bound-plan guard) is
// registered as a planner extension whose info anchors the state to this database: lookups need no
// process-wide lock (F7). The state lives as long as the host holds it.
shared_ptr<QuackOauthServerState> InstallQuackOauthServer(DatabaseInstance &db, QuackOauthServerConfig config,
                                                          const string &server_token, post_bind_function_t plan_guard);
// Null when the mode is not configured (or the host dropped it).
shared_ptr<QuackOauthServerState> GetQuackOauthServer(DatabaseInstance &db);
// The state a planner extension's info anchors (BoundPlanGuard), or null.
shared_ptr<QuackOauthServerState> QuackOauthServerFromPlannerInfo(optional_ptr<PlannerExtensionInfo> info);

quack_oauth::SessionRegistry &QuackOauthRegistry(QuackOauthServerState &state);
// QuackOauthHost::PrefetchJwks: every issuer's JWKS through the connect path's single flight, all bounded
// by `deadline`; `timeout_ms` only words the error.
vector<QuackOauthJwksPrefetchResult> QuackOauthPrefetchJwks(QuackOauthServerState &state,
                                                            std::chrono::steady_clock::time_point deadline,
                                                            int64_t timeout_ms);
// When the host stops: ends the running requests for signing keys and returns when none is left; later ones fail at
// once. Tokens whose key is cached are verified as before. Takes the issuer locks one after another.
void QuackOauthStopFetches(QuackOauthServerState &state);
const QuackOauthServerConfig &QuackOauthConfig(QuackOauthServerState &state);
// Writes an audit record now (fills ts, key id and the session HMAC from `connection_id` if given). The
// sink is a gateway call-out: never call this with a host lock held; collect into a
// QuackOauthAuditBuffer instead and emit after unlocking.
void QuackOauthAudit(QuackOauthServerState &state, QuackOauthAuditRecord record, const string &connection_id);
string QuackOauthSessionHmac(QuackOauthServerState &state, const string &connection_id);

// Audit records collected under a host lock, written once it is released (F2).
struct QuackOauthAuditBuffer {
	vector<std::pair<QuackOauthAuditRecord, string>> records;
	void Add(QuackOauthAuditRecord record, string connection_id = string()) {
		records.emplace_back(std::move(record), std::move(connection_id));
	}
	void EmitTo(QuackOauthServerState &state) {
		auto pending = std::move(records);
		records.clear();
		for (auto &r : pending) {
			QuackOauthAudit(state, std::move(r.first), r.second);
		}
	}
};

// Marks the current thread as running a gateway call-out (hook, policy, audit sink, serving-stopped
// notification) for the scope's lifetime: host methods refuse to run (QuackOauthHookReentry).
// Reentered() reports whether the call-out tried, even if it swallowed the error.
class QuackOauthCalloutScope {
public:
	QuackOauthCalloutScope();
	~QuackOauthCalloutScope();
	QuackOauthCalloutScope(const QuackOauthCalloutScope &) = delete;
	QuackOauthCalloutScope &operator=(const QuackOauthCalloutScope &) = delete;
	bool Reentered() const;

private:
	bool outer_reentered;
};

// §8 instance sentinel (F3). Before it sends its own CONNECTION_REQUEST the host arms a one-time
// secret; the authentication callback admits exactly one connection presenting it (after the
// server-token check, so only quack's own callback gets there), records the id quack gave it and
// disarms. That connection never enters the registry: its statements get GW-A012.
void QuackOauthArmSentinel(QuackOauthServerState &state, const string &secret);
// The id the callback saw for the sentinel (empty if none arrived); disarms and scrubs the secret.
string QuackOauthTakeSentinelId(QuackOauthServerState &state);
// The sweeper's wake-up: authz/revoke ask for an early tick. RequestSweep runs the wake-up while
// holding the state's wake lock, and SetWakeup takes that lock: once SetWakeup(nullptr) returns, no
// wake-up runs or can start (F1). The wake-up must not take wake_mu or call RequestSweep.
void QuackOauthSetWakeup(QuackOauthServerState &state, std::function<void()> wakeup);
void QuackOauthRequestSweep(QuackOauthServerState &state);

// Optional mesh peer-link hooks (default off). Installed by QuackOauthHost before quack_serve.
struct QuackOauthPeerHooks {
	std::function<bool(const string &connection_id, const string &token)> authenticator;
	std::function<bool(const string &connection_id, const string &sql)> authorizer;
	std::function<void(const string &connection_id)> on_disconnected;
	idx_t max_peer_sessions = 64;
};

void QuackOauthSetPeerHooks(QuackOauthServerState &state, QuackOauthPeerHooks hooks);
bool QuackOauthIsPeerSession(QuackOauthServerState &state, const string &connection_id);
// Sweeps peer_sessions_ against quack's live_ids: active peers go into active_out (excluded from
// orphan termination), peers absent past bind_grace_ms are erased and returned in reaped_out.
void QuackOauthSweepPeerSessions(QuackOauthServerState &state, const std::set<string> &live_ids, int64_t now_ms,
                                 int64_t bind_grace_ms, std::set<string> &active_out, vector<string> &reaped_out);
vector<string> QuackOauthTakeAllPeerSessions(QuackOauthServerState &state);
QuackOauthVerifyOutcome QuackOauthVerifyBearerToken(QuackOauthServerState &state, const string &bearer_token);

bool IsGatewayHostContext(ClientContext &context);
// True for a ClientContext quack created for a client session (it carries QuackSessionState).
bool HasQuackSession(ClientContext &context);

// Monotonic and wall clocks, in one place so the test host can pin them.
int64_t QuackOauthNowMs();
int64_t QuackOauthNowS();

// I4 primary barrier: in server-callback mode, quack-oauth's session and principal functions run only
// on a context the host marked (gw_host_context). Throws GW-A011 otherwise; a no-op when server-
// callback mode is not configured on this database.
void RequireGatewayHostContextIfServing(ClientContext &context);

#ifdef QUACK_OAUTH_TEST_HOOKS
// Test host only: whether `text` contains the server token, without ever revealing it (I1 test).
bool QuackOauthTestTokenAppearsIn(QuackOauthServerState &state, const string &text);
#endif

} // namespace duckdb
