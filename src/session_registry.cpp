#include "session_registry.hpp"

#include <algorithm>

namespace quack_oauth {

const char *SessionStateName(SessionState s) {
	switch (s) {
	case SessionState::Bound:
		return "BOUND";
	case SessionState::Terminating:
		return "TERMINATING";
	}
	return "UNKNOWN";
}

const char *TerminateReasonName(TerminateReason r) {
	switch (r) {
	case TerminateReason::None:
		return "";
	case TerminateReason::Expired:
		return "expired";
	case TerminateReason::Revoked:
		return "revoked";
	case TerminateReason::LeaseDead:
		return "lease_dead";
	case TerminateReason::Idle:
		return "idle";
	case TerminateReason::Orphan:
		return "orphan";
	case TerminateReason::Gone:
		return "gone";
	}
	return "unknown";
}

SessionRegistry::SessionRegistry(RegistryLimits limits) : limits_(limits) {
}

std::size_t SessionRegistry::CountPrincipalLocked(const std::string &principal) const {
	std::size_t n = 0;
	for (const auto &kv : entries_) {
		if (kv.second.principal == principal) {
			n++;
		}
	}
	return n;
}

void SessionRegistry::PruneRevocationsLocked(int64_t now_s) {
	// A token issued at or before a revocation has exp <= iat + horizon <= revoked_at + skew + horizon
	// (its iat may run up to the skew ahead of our clock), so it has expired once horizon + skew has
	// passed: forgetting the revocation then is safe (F4).
	for (auto it = revoked_at_.begin(); it != revoked_at_.end();) {
		if (now_s - it->second > limits_.revocation_horizon_s + limits_.clock_skew_s) {
			it = revoked_at_.erase(it);
		} else {
			++it;
		}
	}
}

AdmitStatus SessionRegistry::ReserveAndBind(const std::string &id, const SessionEntry &verified, int64_t now_s,
                                            int64_t now_ms) {
	std::lock_guard<std::mutex> guard(mu_);
	if (revoked_at_.size() > limits_.max_revocations) {
		PruneRevocationsLocked(now_s);
		if (revoked_at_.size() > limits_.max_revocations) {
			return AdmitStatus::RevocationsFull;
		}
	}
	// Every "issued before" comparison widens by the skew authn accepts on iat (F4): a token from an IdP
	// clock running up to clock_skew_s ahead carries an iat up to that much past its real issue time.
	if (limits_.min_iat_s > 0 && verified.iat_s < limits_.min_iat_s + limits_.clock_skew_s) {
		return AdmitStatus::BeforeStart;
	}
	auto revoked = revoked_at_.find(verified.principal);
	if (revoked != revoked_at_.end() && verified.iat_s <= revoked->second + limits_.clock_skew_s) {
		return AdmitStatus::Revoked;
	}
	if (verified.exp_s <= now_s) {
		return AdmitStatus::Expired;
	}
	if (entries_.count(id) != 0) {
		return AdmitStatus::Duplicate;
	}
	if (entries_.size() >= limits_.max_sessions) {
		return AdmitStatus::GlobalCap;
	}
	if (CountPrincipalLocked(verified.principal) >= limits_.max_per_principal) {
		return AdmitStatus::PrincipalCap;
	}
	SessionEntry entry = verified;
	entry.created_ms = now_ms;
	entry.bound_ms = now_ms;
	entry.last_activity_ms = now_ms;
	entry.state = SessionState::Bound;
	entry.reason = TerminateReason::None;
	entry.listed = false;
	entry.in_flight = 0;
	entries_.emplace(id, std::move(entry));
	return AdmitStatus::Ok;
}

void SessionRegistry::Remove(const std::string &id) {
	std::lock_guard<std::mutex> guard(mu_);
	entries_.erase(id);
}

LookupStatus SessionRegistry::Touch(const std::string &id, int64_t now_s, int64_t now_ms, SessionEntry *out) {
	std::lock_guard<std::mutex> guard(mu_);
	auto it = entries_.find(id);
	if (it == entries_.end()) {
		return LookupStatus::Missing;
	}
	auto &entry = it->second;
	if (entry.state == SessionState::Terminating) {
		return LookupStatus::Terminating;
	}
	if (now_s >= entry.exp_s) {
		entry.state = SessionState::Terminating;
		entry.reason = TerminateReason::Expired;
		return LookupStatus::Expired;
	}
	entry.last_activity_ms = now_ms;
	if (out) {
		*out = entry;
	}
	return LookupStatus::Ok;
}

LookupStatus SessionRegistry::Enter(const std::string &id, int64_t now_s, SessionEntry *out) {
	std::lock_guard<std::mutex> guard(mu_);
	auto it = entries_.find(id);
	if (it == entries_.end()) {
		return LookupStatus::Missing;
	}
	auto &entry = it->second;
	if (entry.state == SessionState::Terminating) {
		return LookupStatus::Terminating;
	}
	if (now_s >= entry.exp_s) {
		entry.state = SessionState::Terminating;
		entry.reason = TerminateReason::Expired;
		return LookupStatus::Expired;
	}
	entry.in_flight++;
	if (out) {
		*out = entry;
	}
	return LookupStatus::Ok;
}

void SessionRegistry::Leave(const std::string &id) {
	std::lock_guard<std::mutex> guard(mu_);
	auto it = entries_.find(id);
	if (it != entries_.end() && it->second.in_flight > 0) {
		it->second.in_flight--;
	}
}

std::vector<std::string> SessionRegistry::Revoke(const std::string &principal, int64_t now_s) {
	std::lock_guard<std::mutex> guard(mu_);
	std::vector<std::string> ids;
	for (auto &kv : entries_) {
		if (kv.second.principal != principal || kv.second.state == SessionState::Terminating) {
			continue;
		}
		kv.second.state = SessionState::Terminating;
		kv.second.reason = TerminateReason::Revoked;
		ids.push_back(kv.first);
	}
	PruneRevocationsLocked(now_s);
	auto &at = revoked_at_[principal];
	at = std::max(at, now_s);
	return ids;
}

int64_t SessionRegistry::RevokedAt(const std::string &principal) const {
	std::lock_guard<std::mutex> guard(mu_);
	auto it = revoked_at_.find(principal);
	return it == revoked_at_.end() ? 0 : it->second;
}

SweepPlan SessionRegistry::Plan(const SweepInput &in) {
	std::lock_guard<std::mutex> guard(mu_);
	SweepPlan plan;
	const int64_t bind_grace_ms =
	    in.bind_grace_ms > 0 ? in.bind_grace_ms : std::max<int64_t>(2 * in.interval_ms, 5000);
	for (auto it = entries_.begin(); it != entries_.end();) {
		auto &id = it->first;
		auto &entry = it->second;
		const bool live = in.live_ids.count(id) != 0;
		entry.listed = entry.listed || live;
		// authn binds before quack inserts the session, so a fresh entry may not be live yet
		const bool in_grace = in.now_ms - entry.bound_ms <= bind_grace_ms;
		if (entry.state == SessionState::Bound) {
			if (!live) {
				if (!in_grace) {
					if (entry.in_flight == 0) {
						plan.reaped.emplace_back(id, entry);
						it = entries_.erase(it);
						continue;
					}
					// review F2: a guarded SAP call still runs on it, so the slot stays taken (I6/I7)
					// until EraseIfDrained finds it drained.
					entry.state = SessionState::Terminating;
					entry.reason = TerminateReason::Gone;
				}
			} else if (in.now_s >= entry.exp_s) {
				entry.state = SessionState::Terminating;
				entry.reason = TerminateReason::Expired;
			} else if (in.lease_dead_ids.count(id) != 0) {
				entry.state = SessionState::Terminating;
				entry.reason = TerminateReason::LeaseDead;
			} else if (in.idle_timeout_ms > 0 && in.now_ms - entry.last_activity_ms > in.idle_timeout_ms) {
				entry.state = SessionState::Terminating;
				entry.reason = TerminateReason::Idle;
			}
		}
		if (entry.state == SessionState::Terminating) {
			if (live) {
				plan.terminate.emplace_back(id, entry.reason);
			} else if (entry.listed || !in_grace) {
				plan.finish.push_back(id);
			}
		}
		++it;
	}
	for (const auto &id : in.live_ids) {
		if (entries_.count(id) == 0) {
			plan.orphans.push_back(id);
		}
	}
	return plan;
}

bool SessionRegistry::EraseIfDrained(const std::string &id) {
	std::lock_guard<std::mutex> guard(mu_);
	auto it = entries_.find(id);
	if (it == entries_.end()) {
		return true;
	}
	if (it->second.state != SessionState::Terminating || it->second.in_flight > 0) {
		return false;
	}
	entries_.erase(it);
	return true;
}

bool SessionRegistry::Lookup(const std::string &id, SessionEntry *out) const {
	std::lock_guard<std::mutex> guard(mu_);
	auto it = entries_.find(id);
	if (it == entries_.end()) {
		return false;
	}
	if (out) {
		*out = it->second;
	}
	return true;
}

std::vector<std::pair<std::string, SessionEntry>> SessionRegistry::Snapshot() const {
	std::lock_guard<std::mutex> guard(mu_);
	return std::vector<std::pair<std::string, SessionEntry>>(entries_.begin(), entries_.end());
}

std::size_t SessionRegistry::Size() const {
	std::lock_guard<std::mutex> guard(mu_);
	return entries_.size();
}

} // namespace quack_oauth
