#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace quack_oauth {

// Server-callback mode session registry (IDENTITY-CONTRACT I3, I6, I7). Pure logic: no DuckDB, no
// quack, no clock. The host passes the time in, so every transition is testable.
//
// Keys are quack connection ids. They are bearer credentials (I8): the registry never logs them and
// nothing outside the host ever sees them.
enum class SessionState { Pending, Bound, Terminating };

const char *SessionStateName(SessionState s);

enum class TerminateReason { None, Expired, Revoked, LeaseDead, Idle, Orphan };

const char *TerminateReasonName(TerminateReason r);

struct SessionEntry {
	// iss + "#" + sub. The raw bearer is never stored.
	std::string principal;
	std::string issuer;
	std::string subject;
	std::vector<std::string> roles;
	int64_t exp_s = 0;
	int64_t created_ms = 0;
	int64_t bound_ms = 0;
	int64_t last_activity_ms = 0;
	SessionState state = SessionState::Pending;
	TerminateReason reason = TerminateReason::None;
	// Statement-time handlers (gw_invoke, policy checks) inside a SAP call. A TERMINATING entry is
	// kept until this drains to zero.
	int in_flight = 0;
};

struct RegistryLimits {
	std::size_t max_sessions = 256;
	std::size_t max_per_principal = 8;
};

enum class ReserveStatus { Ok, GlobalCap, PrincipalCap, Duplicate };
enum class BindStatus { Ok, Missing };
enum class LookupStatus { Ok, Missing, NotBound, Terminating, Expired };

struct SweepInput {
	int64_t now_s = 0;
	int64_t now_ms = 0;
	// Ids quack currently serves (GetActiveConnectionSnaps).
	std::set<std::string> live_ids;
	// Live ids whose heartbeat lease ran out.
	std::set<std::string> lease_dead_ids;
	int64_t idle_timeout_ms = 0; // 0 = no idle limit
	int64_t interval_ms = 5000;
};

struct SweepPlan {
	// Entries in TERMINATING that quack still serves: the host runs termination steps 2-4.
	std::vector<std::pair<std::string, TerminateReason>> terminate;
	// TERMINATING entries quack no longer serves: the host erases each once it has drained.
	std::vector<std::string> finish;
	// Ids quack serves with no registry entry at all: the host disconnects them.
	std::vector<std::string> orphans;
	// Entries removed by this plan (stale PENDING, BOUND ids quack no longer serves).
	std::vector<std::pair<std::string, SessionEntry>> reaped;
};

class SessionRegistry {
public:
	explicit SessionRegistry(RegistryLimits limits);

	// Check-and-reserve under one mutex (I7). PENDING entries count toward both caps, as do BOUND and
	// TERMINATING ones; nothing is evicted.
	ReserveStatus Reserve(const std::string &id, const std::string &principal, int64_t now_ms);
	// PENDING -> BOUND, first write wins (I3). Missing when a sweep reaped the reservation meanwhile.
	BindStatus Bind(const std::string &id, const SessionEntry &verified, int64_t now_ms);
	void Remove(const std::string &id);
	// Drops a reservation that never got bound (a failed authentication).
	void RemoveIfPending(const std::string &id);

	// Authz on every statement: BOUND and not expired, then records activity. An expired entry is
	// marked TERMINATING with reason Expired.
	LookupStatus Touch(const std::string &id, int64_t now_s, int64_t now_ms, SessionEntry *out);
	// Execution-time guard before a SAP call. On Ok the caller MUST call Leave(id).
	LookupStatus Enter(const std::string &id, int64_t now_s, SessionEntry *out);
	void Leave(const std::string &id);

	// Marks every BOUND/PENDING entry of `principal` TERMINATING and remembers the revocation, so a
	// token issued at or before `now_s` is refused at the next authentication.
	std::vector<std::string> Revoke(const std::string &principal, int64_t now_s);
	// Unix seconds of the principal's last revocation, 0 if never.
	int64_t RevokedAt(const std::string &principal) const;

	// One sweeper tick (I6, I7). Marks expired, lease-dead and idle BOUND entries TERMINATING and
	// reaps stale ones; see SweepPlan.
	SweepPlan Plan(const SweepInput &in);
	// Erases a TERMINATING entry once no handler is in flight. Returns true when it was erased.
	bool EraseIfDrained(const std::string &id);

	std::vector<std::pair<std::string, SessionEntry>> Snapshot() const;
	std::size_t Size() const;

private:
	std::size_t CountPrincipalLocked(const std::string &principal) const;

	RegistryLimits limits_;
	mutable std::mutex mu_;
	std::unordered_map<std::string, SessionEntry> entries_;
	std::unordered_map<std::string, int64_t> revoked_at_;
};

} // namespace quack_oauth
