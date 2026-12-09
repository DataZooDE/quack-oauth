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
#include <condition_variable>
#include <deque>
#include <mutex>
#include <set>
#include <thread>

#include "duckdb/common/unique_ptr.hpp"
#include "duckdb/main/connection.hpp"

#include "server_callback.hpp"

namespace duckdb {

// The client_id the host's instance sentinel (F3) sends. quack lists only an HMAC of it under its own
// per-server key, so it is no marker: count sessions with QuackOauthHost::QuackSessionCount().
constexpr const char *QUACK_OAUTH_HOST_SENTINEL_CLIENT = "quack-oauth-instance-sentinel";

struct QuackOauthHostOptions {
	// `quack:<host>:<port>`; port 0 binds any free port (see QuackOauthHost::ListenUri).
	string listen_uri = "quack:localhost:9494";
	// TLS: required unless the host is loopback (I8). Empty files use quack's self-signed pair. The
	// host's own termination messages then go over TLS too, verified against ssl_cert_file when given.
	bool tls = false;
	string ssl_cert_file;
	string ssl_key_file;
	QuackOauthServerConfig identity;
	int64_t result_ttl_s = 60;
	// Sessions queued for the cleanup worker's termination messages; past it the sweeper sends them
	// itself (backpressure, never under tick_mu). 0: identity.max_sessions.
	idx_t teardown_queue_max = 0;
	// How long the host waits for quack to answer one of its own messages.
	int64_t self_message_timeout_s = 30;
};

struct QuackOauthSessionInfo {
	string session_hmac; // never the raw connection id (I8)
	string principal;
	string state;
	int64_t exp_s = 0;
	int64_t age_ms = 0;
	int64_t idle_ms = 0;
};

// Lock order (server-callback mode; a lock may only be taken while holding the ones before it):
//   1. QuackOauthHost::tick_mu        sweeper tick, Stop, StopQuackServer. Held across a tick, which
//      runs quack's SQL (server list, active connections, quack_stop) on the sweeper's own connection.
//   2. quack's own locks, taken inside those SQL calls, one at a time.
//   3. leaves, never held while taking another lock or calling out: SessionRegistry::mu_,
//      IssuerRuntime::mu (released across the JWKS fetch), QuackOauthHost::cleanup_mu (released before
//      a termination message is sent), the audit sink's lock, the hooks snapshot lock, the per-database
//      state map lock.
// B7 hooks run on quack's request threads with no host lock held, and must not call back into the
// host: Stop, StopQuackServer, SweepNow and RegisterAuthorizationHook refuse a call from a hook
// (thread-local check, QuackOauthHookReentry) and the statement fails closed (GW-A005).
// No termination message is sent under tick_mu (F8): quack's CANCEL joins the statement's producer,
// which may sit in a long SAP call. Tick collects the sessions and hands them to the cleanup worker
// (or sends inline once its queue is full) after unlocking. quack_stop under tick_mu is cheap: quack
// closes the listener and destroys the server on a detached thread.
// Separately: QuackOauthServerState::wake_mu -> QuackOauthHost::sweeper_mu (the wake-up), never held
// with tick_mu; the sweeper takes sweeper_mu only to wait and releases it before Tick. The callbacks
// (authn/authz, on quack's request threads) never take tick_mu, so quack holding statement.lock
// around a callback cannot deadlock with Terminate.
class QuackOauthHost {
public:
	// Requires quack to be LOADed already (the gateway LOADs its pinned file first) at the build this
	// host was compiled for. Generates a 32-byte server token (hex), writes and reads back the two
	// callback settings, pins quack_enable_reconnects/quack_result_ttl/quack_server_max_connections,
	// locks the configuration, starts quack with quack_serve on the host's own connection (token as a
	// bound parameter, never in the SQL text; profiling off), plants the instance sentinel and starts
	// the sweeper. Throws GW-A020 if anything is not ours.
	static unique_ptr<QuackOauthHost> Start(DatabaseInstance &db, QuackOauthHostOptions options);
	~QuackOauthHost();

	void Stop();
	bool Serving() const;
	// The URI quack actually bound (after port 0 resolution), e.g. quack:localhost:41234.
	const string &ListenUri() const;
	// `identity revoke <principal>`: ends every session of the principal and refuses tokens issued
	// before now. Returns the number of sessions marked.
	idx_t Revoke(const string &principal);
	vector<QuackOauthSessionInfo> Sessions();
	// Runs one sweeper tick now (admin and tests). The background sweeper keeps running.
	void SweepNow();
	// The only way to stop quack's server while the host runs (F4): quack_stop under the tick lock, so
	// it never races a sweeper tick. Stops serving and audits `reason`. Returns whether quack still had
	// the server. quack_stop is denied to every session by I4.
	bool StopQuackServer(const string &reason);
	// Client sessions quack lists for this server (quack_active_connections() minus the sentinel).
	idx_t QuackSessionCount();
	// B7: adds a host authorization hook (see server_callback.hpp). Safe while serving.
	void RegisterAuthorizationHook(QuackOauthAuthorizationHook hook);
	// The gateway's own connection, marked as gw_host_context (I4).
	Connection &HostConnection();
	QuackOauthServerState &State();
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
	void TickLocked(vector<Termination> &out);
	bool CallbacksAreOurs(string &which);
	bool RandomSourceIsOurs();
	void RequireLoadedQuack();
	void PlantSentinel();
	// Under tick_mu. quack_stop on our URI; true when quack had the server.
	bool QuackStopLocked();
	// Under tick_mu.
	void StopServingLocked(const string &reason);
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
};

// Execution-time guard (I5, I6): gw_invoke and every policy check hold one of these around each SAP
// call. It reads the session id from the executing ClientContext's QuackSessionState (never from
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
	const std::vector<std::string> &Roles() const {
		return entry.roles;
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
