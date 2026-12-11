#pragma once

// The C++ host side of server-callback mode (IDENTITY-CONTRACT I0, I1, I6, I7). Compiled only into
// hosts that link quack statically (the gateway, the test host): set QUACK_OAUTH_HOST_QUACK_DIR when
// building the extension. It uses quack 3bc63c0's public headers; the termination path also uses
// members that are public but not an API (QuackConnection::statement, lease_lock), pinned by
// static_asserts in quack_oauth_host.cpp and by the streaming-cut test.

#include <atomic>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <thread>

#include "duckdb/common/unique_ptr.hpp"
#include "duckdb/main/connection.hpp"

#include "server_callback.hpp"

namespace duckdb {

class QuackServer;
class QuackConnection;

// client_id_hash of the host's instance sentinel (F3), a quack connection that is never a client
// session. It shows up in quack_active_connections(); tooling that counts sessions skips it.
constexpr const char *QUACK_OAUTH_HOST_SENTINEL_CLIENT = "quack-oauth-instance-sentinel";

struct QuackOauthHostOptions {
	// `quack:<host>:<port>`; port 0 binds any free port (see QuackOauthHost::ListenUri).
	string listen_uri = "quack:localhost:9494";
	// TLS: required unless the host is loopback (I8). Empty files use quack's self-signed pair.
	bool tls = false;
	string ssl_cert_file;
	string ssl_key_file;
	QuackOauthServerConfig identity;
	int64_t result_ttl_s = 60;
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
//   1. QuackOauthHost::tick_mu        sweeper tick, Stop, StopQuackServer. Held across a tick.
//   2. quack's own locks, one at a time and released before the next: the server list (ListServers,
//      GetActiveConnectionSnaps, StopServer), QuackConnection::lease_lock, QuackConnection::statement.lock.
//   3. leaves, never held while taking another lock or calling out: SessionRegistry::mu_,
//      IssuerRuntime::mu (released across the JWKS fetch), QuackOauthHost::cleanup_mu (released before a
//      connection is destroyed), the audit sink's lock, the hooks snapshot lock, the per-database
//      state map lock.
// B7 hooks run on quack's request threads with no host lock held, and must not call back into the
// host: Stop, StopQuackServer, SweepNow and RegisterAuthorizationHook refuse a call from a hook
// (thread-local check, QuackOauthHookReentry) and the statement fails closed (GW-A005).
// No QuackConnection is destroyed under tick_mu (F8): Tick collects them and releases them after
// unlocking. StopServer under tick_mu is cheap: quack closes the listener and destroys the server
// on a detached thread.
// Separately: QuackOauthServerState::wake_mu -> QuackOauthHost::sweeper_mu (the wake-up), never held
// with tick_mu; the sweeper takes sweeper_mu only to wait and releases it before Tick. The callbacks
// (authn/authz, on quack's request threads) never take tick_mu, so quack holding statement.lock
// around a callback cannot deadlock with Terminate.
class QuackOauthHost {
public:
	// Generates a 32-byte server token (hex), writes and reads back the two callback settings, pins
	// quack_enable_reconnects/quack_result_ttl/quack_server_max_connections, locks the configuration,
	// starts quack with CreateServer and starts the sweeper. Throws GW-A020 if anything is not ours.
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
	// The only way to stop quack's server while the host runs (F4): under the tick lock, so a sweeper
	// tick never uses a QuackServer* that was freed under it. Stops serving and audits `reason`.
	// Returns whether quack still had the server. Nothing else may call quack's StopServer (and
	// quack_stop is denied to every session by I4).
	bool StopQuackServer(const string &reason);
	// B7: adds a host authorization hook (see server_callback.hpp). Safe while serving.
	void RegisterAuthorizationHook(QuackOauthAuthorizationHook hook);
	// The gateway's own connection, marked as gw_host_context (I4).
	Connection &HostConnection();
	QuackOauthServerState &State();
	// The quack commit this host was compiled against.
	static const char *QuackCommit();

private:
	QuackOauthHost(DatabaseInstance &db, QuackOauthHostOptions options);
	void StartInternal();
	void StopInternal();
	void SweeperLoop();
	void Tick();
	// Under tick_mu. Connections to tear down go to `doomed_here`, released after tick_mu (F8).
	void TickLocked(vector<shared_ptr<QuackConnection>> &doomed_here);
	bool CallbacksAreOurs(string &which);
	bool RandomSourceIsOurs();
	// Under tick_mu.
	void StopServingLocked(const string &reason);
	// Hands a disconnected session to the cleanup worker (~QuackConnection joins its producer), or
	// destroys it on this thread when the queue is full. Never called under tick_mu (F8).
	void Dispose(shared_ptr<QuackConnection> connection);
	void CleanupLoop();
	void Terminate(QuackServer &server, const string &connection_id, quack_oauth::TerminateReason reason,
	               vector<shared_ptr<QuackConnection>> &doomed_out);

	DatabaseInstance &db;
	QuackOauthHostOptions options;
	unique_ptr<Connection> host_connection;
	shared_ptr<QuackOauthServerState> state;
	// Valid only while `serving`; re-checked against quack's server list on every tick.
	QuackServer *server = nullptr;
	string listen_uri;
	string canonical_uri;
	// F3: the id of a connection only our QuackServer instance holds (see TickLocked).
	string sentinel_id;

	std::atomic<bool> serving {false};
	std::mutex tick_mu;
	std::mutex sweeper_mu;
	std::condition_variable sweeper_cv;
	bool sweeper_stop = false;
	bool sweeper_wake = false;
	std::thread sweeper;

	// Cleanup worker: joined by Stop; bounded by max_sessions, past that the sweeper disposes inline.
	std::mutex cleanup_mu;
	std::condition_variable cleanup_cv;
	std::deque<shared_ptr<QuackConnection>> doomed;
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
