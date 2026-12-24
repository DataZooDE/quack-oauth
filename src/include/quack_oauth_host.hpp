#pragma once

// The C++ host side of server-callback mode (IDENTITY-CONTRACT I0, I1, I6, I7, §8). Compiled only into
// hosts (the gateway, the test host): set QUACK_OAUTH_HOST_QUACK_DIR when building the extension.
//
// quack is a LOADed extension (owner decision P27: DuckDB's signed release file), so the host has no
// link-time dependency on any quack symbol; the Windows release DLL exports none of quack's C++ API.
// It uses quack 3bc63c0's headers for QuackSessionState only (inline, read through the ClientContext),
// and otherwise:
//   - quack's SQL on its own host-marked connections: quack_serve / quack_stop, quack_server_list(),
//     quack_active_connections(), quack_uri_parser();
//   - quack's own wire protocol to its own `/quack` (quack_oauth_wire.hpp): CANCEL_REQUEST then
//     DISCONNECT_MESSAGE for I6 termination, CONNECTION_REQUEST for the instance sentinel (F3).
// The quack build is pinned by the file's SHA-256 (the gateway's I9) and checked at Start against the
// commit this host was compiled for; the message encodings are pinned by test/host/quack_wire_test.cpp.

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <thread>

#include "duckdb/common/unique_ptr.hpp"
#include "duckdb/main/connection.hpp"

#include "server_callback.hpp"

namespace duckdb {

struct QuackOauthAuditBuffer;

// The client_id the host's instance sentinel (F3) sends. quack lists only an HMAC of it under its own
// per-server key, so it is no marker: count sessions with QuackOauthHost::QuackSessionCount().
constexpr const char *QUACK_OAUTH_HOST_SENTINEL_CLIENT = "quack-oauth-instance-sentinel";

struct QuackOauthHostOptions {
	// `quack:<host>:<port>`; port 0 binds any free port (see QuackOauthHost::ListenUri).
	string listen_uri = "quack:localhost:9494";
	// TLS: required unless the host is loopback (I8). Empty files use quack's self-signed pair. The
	// host's own messages then go over TLS too: the listener must show the first certificate of ssl_cert_file, for
	// whatever name it was made. The file is read once, at Start.
	bool tls = false;
	string ssl_cert_file;
	string ssl_key_file;
	// identity.max_sessions also sizes quack's HTTP worker pool (2 x max_sessions + 32, I7). Workers
	// are threads with their own stacks, and every call-out (JWKS wait, hooks, policy, audit sink)
	// runs on one: size max_sessions for the sessions you expect, not as a large safety margin.
	QuackOauthServerConfig identity;
	int64_t result_ttl_s = 60;
	// Sessions queued for the cleanup worker's termination messages; past it the sweeper sends them
	// itself (backpressure, never under tick_mu). 0: identity.max_sessions.
	idx_t teardown_queue_max = 0;
	// How long the host waits for quack to answer one of its own messages.
	int64_t self_message_timeout_s = 30;
	// Review F4 (owner decision 2026-12-11): when the termination messages of a session cannot be
	// delivered (quack's worker pool saturated, quack not answering), the host never stops serving over
	// it. The session stays TERMINATING (authz refuses its statements, I6 fail closed), every tick retries,
	// and each failed attempt is audited as `termination_undelivered`: severity "warning", "critical"
	// from this many failed attempts (ticks) on. See QuackOauthHost::Metrics.
	// Residual risk: quack 3bc63c0 authorizes PREPARE only, not FETCH, so until the CANCEL is delivered a
	// client can keep fetching a result it already holds (bounded by quack_result_ttl).
	idx_t termination_alert_after = 3;
	// Called once when the host stops serving without being asked to by Stop(): StopQuackServer,
	// callback drift, quack's server gone or replaced. `reason` is the audit detail. A call-out (see
	// QuackOauthHookReentry): runs with no host lock held, on the caller's thread or the sweeper, and
	// must not call back into the host. Its exceptions are ignored.
	std::function<void(const string &reason)> on_serving_stopped;
	// B7 authorization hooks (see QuackOauthAuthorizationHook), in order. Review F4 (erpl-gateway G4):
	// Start installs them before it sets quack's callbacks and before quack_serve opens the port, so
	// the very first statement a client sends is decided with them; there is no window in which quack
	// serves without them. Each must be callable, or Start fails before anything listens.
	vector<QuackOauthAuthorizationHook> authorization_hooks;
	// Optional mesh peer-link hooks (default off). When peer_authenticator is set, peer_authorizer
	// is required (else Start throws before anything listens). Admitted peer connections live in a
	// separate peer_sessions_ set (never SessionRegistry, never admin), strictly confined to a single
	// SELECT ... FROM mesh_exec('<string literal>'), and capped by max_peer_sessions.
	std::function<bool(const string &connection_id, const string &token)> peer_authenticator;
	std::function<bool(const string &connection_id, const string &sql)> peer_authorizer;
	std::function<void(const string &connection_id)> on_peer_disconnected;
	idx_t max_peer_sessions = 64;
};

// Counters for the gateway's metrics endpoint.
struct QuackOauthHostMetrics {
	// Failed termination deliveries (CANCEL/DISCONNECT not answered) since Start: one per attempt.
	uint64_t termination_undelivered_total = 0;
	// Sessions whose termination has failed at least once and is still being retried.
	idx_t sessions_undelivered = 0;
	// Since when the oldest of them has been failing, in ms (0 when none).
	int64_t oldest_undelivered_ms = 0;
};

struct QuackOauthSessionInfo {
	string session_hmac; // never the raw connection id (I8)
	string principal;
	string state;
	vector<string> roles;  // the token's `roles` claim
	vector<string> scopes; // its `scope` and `scp`
	int64_t exp_s = 0;
	int64_t age_ms = 0;
	int64_t idle_ms = 0;
};

// Locks (server-callback mode). A lock may only be taken while holding the ones above it in this
// table; "leaf" locks are never held while taking another lock, calling quack or calling out.
//
//   lock                                  taken by                                  held across
//   QuackOauthHost::tick_mu               Tick (sweeper, SweepNow), StopQuackServer,  quack SQL on the
//                                         Stop/StopInternal                           sweeper connection
//   quack's own locks                     inside quack_server_list(),                 (quack's)
//                                         quack_active_connections(), quack_stop()
//   SessionRegistry::mu_ (leaf)           authn/authz callbacks, Plan, Enter/Leave,   nothing
//                                         Revoke, Lookup, EraseIfDrained
//   QuackOauthHost::cleanup_mu (leaf)     Dispose, CleanupLoop                        nothing (released
//                                                                                     before Terminate)
//   QuackOauthHost::undelivered_mu (leaf) Terminate, Metrics                          nothing
//   QuackOauthServerState::wake_mu        RequestSweep (authz, RequireLiveQuackSession, the wake-up call,
//                                         Revoke), SetWakeup (Start, StopInternal)     which takes sweeper_mu
//   QuackOauthHost::sweeper_mu (leaf)     the wake-up, SweeperLoop's wait,            nothing (released
//                                         StopInternal                                before Tick)
//   IssuerRuntime::mu (leaf)              VerifyWithIssuer: cache lookups, the        not the network, not
//                                         single-flight state                         a cached-key verify
//   QuackOauthServerState::hooks_mu (leaf) RegisterAuthorizationHook, the hook        nothing (a snapshot
//                                         snapshot in Authorize                       is taken)
//   QuackOauthServerState::sentinel_mu (leaf) ArmSentinel/TakeSentinelId (Start),     nothing
//                                         the authn callback
//   QuackOauthServerState::peer_mu (leaf) peer_sessions_ lookups/admit/sweep/drain,   nothing
//                                         peer_hooks snapshot
//   install mutex (leaf, process-wide)    InstallQuackOauthServer, once per Start     nothing
//
// Orders that exist: tick_mu -> quack's locks -> (quack runs no quack-oauth code under them except
// the callbacks, which take only leaves); tick_mu -> registry mu_; wake_mu -> sweeper_mu. Nothing
// takes tick_mu while holding another lock. quack's callbacks run on quack's request threads and
// never take tick_mu, so quack holding statement.lock around a callback cannot deadlock with Terminate.
//
// Call-outs to gateway code (audit sink, G4 policy, authorization hooks, on_serving_stopped) run with
// no host lock held, inside a call-out scope: records made under tick_mu are buffered and written
// after it is released (F2). Stop, StopQuackServer, SweepNow and RegisterAuthorizationHook refuse a
// call from a call-out (QuackOauthHookReentry); a hook or policy call that tries fails its statement
// closed (GW-A005).
// No termination message is sent under tick_mu (F8): quack's CANCEL joins the statement's producer,
// which may sit in a long SAP call. Tick collects the sessions and hands them to the cleanup worker
// (or sends inline once its queue is full) after unlocking. quack_stop under tick_mu is cheap: quack
// closes the listener and destroys the server on a detached thread.
class QuackOauthHost {
public:
	// Requires quack to be LOADed already (the gateway LOADs its pinned file first) at the build this
	// host was compiled for. Generates a 32-byte server token (hex), writes and reads back the two
	// callback settings, pins quack_enable_reconnects/quack_result_ttl/quack_server_max_connections,
	// locks the configuration, starts quack with quack_serve on the host's own connection (token as a
	// bound parameter, never in the SQL text; profiling off), plants the instance sentinel and starts
	// the sweeper. Throws GW-A020 if anything is not ours.
	// One host per DatabaseInstance: a second Start while a host serves on the same database is
	// refused with GW-A020. A Start that fails stops whatever it started (quack's server included). The
	// configuration lock it sets stays: start a new DatabaseInstance for a new attempt.
	static unique_ptr<QuackOauthHost> Start(DatabaseInstance &db, QuackOauthHostOptions options);
	~QuackOauthHost();

	// Ends a running request for signing keys at once and returns when it has ended; VerifyBearerToken knows only
	// cached keys afterwards. No call on this host may still run when it is destroyed.
	void Stop();
	bool Serving() const;
	// The URI quack actually bound (after port 0 resolution), e.g. quack:localhost:41234.
	const string &ListenUri() const;
	// `identity revoke <principal>`: ends every session of the principal and refuses tokens issued
	// before now. Returns the number of sessions marked. `principal` must be `<issuer>#<subject>` for a
	// configured issuer; anything else throws InvalidInputException and revokes nothing.
	idx_t Revoke(const string &principal);
	vector<QuackOauthSessionInfo> Sessions();
	// Runs one sweeper tick now (admin and tests). The background sweeper keeps running.
	void SweepNow();
	// The only way to stop quack's server while the host runs (F4): quack_stop under the tick lock, so
	// it never races a sweeper tick. Stops serving, audits `reason` and calls on_serving_stopped.
	// Returns whether quack still had the server; false, and nothing is touched, when the host no longer
	// serves. quack_stop is denied to every session by I4.
	bool StopQuackServer(const string &reason);
	// Client sessions quack lists for this server (quack_active_connections() minus the sentinel).
	idx_t QuackSessionCount();
	// Termination delivery counters (review F4). Cheap; safe from any thread.
	QuackOauthHostMetrics Metrics();
	// Fetches every configured issuer's JWKS now and caches all its usable signing keys, so the first
	// connects need no fetch (the gateway calls it after Start and before announcing itself). Each fetch
	// goes through the connect path's single flight and is bounded by `timeout` as a whole: all issuers
	// share one deadline. One result per issuer, in configuration order; never throws for an issuer
	// that fails (unreachable, HTTP error, no JWKS document, no usable key): its `error` says why.
	// Refused from a gateway call-out (QuackOauthHookReentry).
	vector<QuackOauthJwksPrefetchResult> PrefetchJwks(std::chrono::milliseconds timeout);
	// B7: appends a host authorization hook (see server_callback.hpp) after the options' hooks. Safe
	// while serving, but statements authorized before it returns ran without it.
	// Deprecated (review F4): pass hooks in QuackOauthHostOptions::authorization_hooks, which are in force
	// from the first statement. Kept for compatibility.
	void RegisterAuthorizationHook(QuackOauthAuthorizationHook hook);
	// Statelessly verifies a bearer token (raw JWT or "Bearer <jwt>") against the configured issuers,
	// reusing cached JWKS (with single-flight refresh), AllowedAlgorithms(), max_token_lifetime_s,
	// clock_skew_s, min_iat_s, and revocations (widened by clock_skew_s). Allocates no session slot
	// and scrubs its copy of the token. Thread-safe.
	QuackOauthVerifyOutcome VerifyBearerToken(const string &bearer_token);
	// The gateway's own connection, marked as gw_host_context (I4).
	Connection &HostConnection();
#ifdef QUACK_OAUTH_TEST_HOOKS
	QuackOauthServerState &State();
#endif
	// The quack commit this host was compiled against; Start refuses any other loaded build.
	static const char *QuackCommit();

private:
	struct Termination {
		string connection_id;
		quack_oauth::TerminateReason reason;
	};

	QuackOauthHost(DatabaseInstance &db, QuackOauthHostOptions options);
	void StartInternal();
	void StopInternal();
	void SweeperLoop();
	void Tick();
	// Under tick_mu. Sessions to end go to `out`; their messages are sent after tick_mu (F8).
	// Audit records go to `audit` and are written after tick_mu (F2); `stopped_reason` is set when this
	// tick stopped serving; `disconnected_peers` receives reaped peer ids to notify after unlock.
	void TickLocked(vector<Termination> &out, QuackOauthAuditBuffer &audit, string &stopped_reason,
	                vector<string> &disconnected_peers);
	bool CallbacksAreOurs(string &which);
	bool RandomSourceIsOurs();
	void RequireLoadedQuack();
	void PlantSentinel();
	// Under tick_mu. quack_stop on our URI; true when quack had the server.
	bool QuackStopLocked();
	// Under tick_mu. Returns whether quack still had the server on our URI.
	bool StopServingLocked(const string &reason, QuackOauthAuditBuffer &audit, vector<string> &disconnected_peers);
	// No host lock held.
	void NotifyServingStopped(const string &reason);
	void NotifyPeerDisconnected(const string &connection_id);
	// Hands a session to the cleanup worker, or sends its messages on this thread when the queue is
	// full. A session already queued or in flight is skipped. Never called under tick_mu (F8).
	void Dispose(Termination termination);
	void CleanupLoop();
	// I6 steps 2-5 for one session: CANCEL_REQUEST, DISCONNECT_MESSAGE, then the registry erase once
	// quack no longer has it and its handlers drained, and the audit row.
	void Terminate(const Termination &termination);
	// POSTs one wire message to our own /quack; the decoded answer, or type 0 with `error` set.
	struct SelfAnswer {
		bool delivered = false;
		uint8_t type = 0;
		string error;
	};
	// Never throws. No host lock held: quack answers a CANCEL only when the statement has ended.
	SelfAnswer SendToSelf(const string &body);

	DatabaseInstance &db;
	QuackOauthHostOptions options;
	unique_ptr<Connection> host_connection;
	// The sweeper's own host-marked connection (a Connection is not thread-safe); used under tick_mu.
	unique_ptr<Connection> sweeper_connection;
	shared_ptr<QuackOauthServerState> state;
	string listen_uri;
	// Where the host reaches its own /quack.
	string self_host;
	int self_port = 0;
	string self_certificate; // PEM: with TLS and ssl_cert_file, what the listener must show
	// F3: quack's server_id for our server and the id of a connection only that instance holds (see
	// TickLocked). Both fixed at Start.
	string server_id;
	string sentinel_id;

	std::atomic<bool> serving {false};
	std::mutex tick_mu;
	std::mutex sweeper_mu;
	std::condition_variable sweeper_cv;
	bool sweeper_stop = false;
	bool sweeper_wake = false;
	std::thread sweeper;

	// Cleanup worker: joined by Stop; bounded by teardown_queue_max, past that the sweeper sends inline.
	std::mutex cleanup_mu;
	std::condition_variable cleanup_cv;
	std::deque<Termination> doomed;
	// Ids queued or being terminated, so a later tick does not send the messages twice.
	std::set<string> terminating;
	bool cleanup_stop = false;
	std::thread cleaner;

	// Review F4: sessions whose termination messages could not be delivered (leaf lock).
	struct Undelivered {
		int64_t first_failure_ms = 0;
		idx_t attempts = 0;
	};
	std::mutex undelivered_mu;
	std::map<string, Undelivered> undelivered;
	std::atomic<uint64_t> termination_undelivered_total {0};
};

// Execution-time guard (I5, I6): gw_invoke and every policy check hold one of these around each SAP
// call. A TERMINATING session is erased only once every guard on it is gone, and until then it counts
// toward max_sessions and max_sessions_per_principal: every SAP call made under a guard must have an
// RFC timeout (connect and receive), or one hung call keeps a slot taken for good. It reads the session id from the executing ClientContext's QuackSessionState (never from
// SQL arguments) and requires the registry entry to be BOUND and unexpired: GW-A008/GW-A003
// otherwise. While it lives, the sweeper keeps the entry (TERMINATING entries drain first).
class QuackOauthLiveSession {
public:
	QuackOauthLiveSession(shared_ptr<QuackOauthServerState> state, string connection_id,
	                      quack_oauth::SessionEntry entry);
	~QuackOauthLiveSession();
	QuackOauthLiveSession(const QuackOauthLiveSession &) = delete;
	QuackOauthLiveSession &operator=(const QuackOauthLiveSession &) = delete;

	const string &Principal() const {
		return entry.principal;
	}
	// The token's `roles` claim only.
	const std::vector<std::string> &Roles() const {
		return entry.roles;
	}
	// The token's `scope` (space-split) and `scp`, kept apart from Roles().
	const std::vector<std::string> &Scopes() const {
		return entry.scopes;
	}
	int64_t ExpS() const {
		return entry.exp_s;
	}

private:
	shared_ptr<QuackOauthServerState> state;
	string connection_id;
	quack_oauth::SessionEntry entry;
};

unique_ptr<QuackOauthLiveSession> RequireLiveQuackSession(ClientContext &context);

} // namespace duckdb
