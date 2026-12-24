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
enum class SessionState { Bound, Terminating };

const char *SessionStateName(SessionState s);

// Gone: quack no longer lists a BOUND session while a guarded call on it is still running (review F2).
enum class TerminateReason { None, Expired, Revoked, LeaseDead, Idle, Orphan, Gone };

const char *TerminateReasonName(TerminateReason r);

struct SessionEntry {
	// iss + "#" + sub. The raw bearer is never stored.
	std::string principal;
	std::string issuer;
	std::string subject;
	std::vector<std::string> roles;  // the token's `roles` claim only
	std::vector<std::string> scopes; // `scope` (space-split), then `scp`; never merged into roles
	int64_t iat_s = 0;
	int64_t exp_s = 0;
	int64_t created_ms = 0;
	int64_t bound_ms = 0;
	int64_t last_activity_ms = 0;
	SessionState state = SessionState::Bound;
	TerminateReason reason = TerminateReason::None;
	bool listed = false; // a sweep has seen it in quack's list
	// Statement-time handlers (gw_invoke, policy checks) inside a SAP call. A TERMINATING entry is
	// kept until this drains to zero.
	int in_flight = 0;
};

struct RegistryLimits {
	std::size_t max_sessions = 256;
	std::size_t max_per_principal = 8;
	// How long a revocation is remembered: the longest token lifetime the host accepts (exp - iat).
	int64_t revocation_horizon_s = 24 * 3600;
	// Past this many remembered revocations, admission is refused (never evicted).
	std::size_t max_revocations = 4096;
	// The forward iat skew authn accepts (<= 60 s). A token's iat may run up to this far ahead of the
	// gateway clock, so every "issued before" comparison widens by it (security crew F4).
	int64_t clock_skew_s = 0;
	// Tokens issued before this (unix s, widened by clock_skew_s) are refused: revocations live in
	// memory only, so one from before the process start could be revoked. 0: no floor.
	int64_t min_iat_s = 0;
};

enum class AdmitStatus { Ok, GlobalCap, PrincipalCap, Duplicate, Revoked, Expired, RevocationsFull, BeforeStart };
enum class LookupStatus { Ok, Missing, Terminating, Expired };

struct SweepInput {
	int64_t now_s = 0;
	int64_t now_ms = 0;
	// Ids quack currently serves (GetActiveConnectionSnaps).
	std::set<std::string> live_ids;
	// Live ids whose heartbeat lease ran out.
	std::set<std::string> lease_dead_ids;
	int64_t idle_timeout_ms = 0; // 0 = no idle limit
	int64_t interval_ms = 5000;
	// How long an entry quack does not list yet is kept: authn binds before quack inserts the
	// session, and a slow audit sink or a busy scheduler can stretch that past a sweep interval. Also
	// a TERMINATING one, revoked meanwhile: without it the session's statements get GW-A012, not A008.
	// 0 = max(2 * interval_ms, 5000).
	int64_t bind_grace_ms = 0;
};

struct SweepPlan {
	// Entries in TERMINATING that quack still serves: the host runs termination steps 2-4.
	std::vector<std::pair<std::string, TerminateReason>> terminate;
	// TERMINATING entries quack no longer serves (or has not listed within the bind grace): the host erases each once
	// it has drained.
	std::vector<std::string> finish;
	// Ids quack serves with no registry entry at all: the host disconnects them.
	std::vector<std::string> orphans;
	// Entries removed by this plan (BOUND ids quack never served or no longer serves, with nothing in
	// flight). One with a guarded call in flight becomes TERMINATING (Gone) and goes to `finish`.
	std::vector<std::pair<std::string, SessionEntry>> reaped;
};

class SessionRegistry {
public:
	explicit SessionRegistry(RegistryLimits limits);

	// Admits a verified session in one step under the registry mutex (I3, I6, I7): refuses a token
	// issued before min_iat_s or at or before its principal's last revocation (verified iat, both
	// widened by clock_skew_s), one that has expired by now,
	// a duplicate id (first write wins), a full revocation list, and the global and per-principal caps
	// (BOUND and TERMINATING entries count; nothing is evicted). Only verified tokens get here, so an
	// unauthenticated peer can never hold a slot.
	AdmitStatus ReserveAndBind(const std::string &id, const SessionEntry &verified, int64_t now_s, int64_t now_ms);
	void Remove(const std::string &id);

	// Authz on every statement: BOUND and not expired, then records activity. An expired entry is
	// marked TERMINATING with reason Expired.
	LookupStatus Touch(const std::string &id, int64_t now_s, int64_t now_ms, SessionEntry *out);
	// Execution-time guard before a SAP call. On Ok the caller MUST call Leave(id).
	LookupStatus Enter(const std::string &id, int64_t now_s, SessionEntry *out);
	void Leave(const std::string &id);

	// Marks every BOUND entry of `principal` TERMINATING and remembers the revocation for the revocation
	// horizon, so a token issued at or before `now_s` is refused at the next authentication. Never
	// refused and never evicts; forgets only revocations older than the horizon.
	std::vector<std::string> Revoke(const std::string &principal, int64_t now_s);
	// Unix seconds of the principal's last revocation, 0 if never.
	int64_t RevokedAt(const std::string &principal) const;

	// One sweeper tick (I6, I7). Marks expired, lease-dead and idle BOUND entries TERMINATING and
	// reaps stale ones; see SweepPlan.
	SweepPlan Plan(const SweepInput &in);
	// Erases a TERMINATING entry once no handler is in flight. Returns true when it was erased.
	bool EraseIfDrained(const std::string &id);

	// One entry, copied out under the lock; false if there is none.
	bool Lookup(const std::string &id, SessionEntry *out) const;
	std::vector<std::pair<std::string, SessionEntry>> Snapshot() const;
	std::size_t Size() const;

private:
	std::size_t CountPrincipalLocked(const std::string &principal) const;
	void PruneRevocationsLocked(int64_t now_s);

	RegistryLimits limits_;
	mutable std::mutex mu_;
	std::unordered_map<std::string, SessionEntry> entries_;
	std::unordered_map<std::string, int64_t> revoked_at_;
};

} // namespace quack_oauth
