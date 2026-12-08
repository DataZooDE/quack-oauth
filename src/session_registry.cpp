#include "session_registry.hpp"

#include <algorithm>

namespace quack_oauth {

namespace {
// Revocations older than this are dropped: no token the gateway accepts lives that long.
constexpr int64_t kRevocationMemoryS = 24 * 3600;
constexpr std::size_t kMaxRevocations = 4096;
} // namespace

const char *SessionStateName(SessionState s) {
	switch (s) {
	case SessionState::Pending:
		return "PENDING";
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

ReserveStatus SessionRegistry::Reserve(const std::string &id, const std::string &principal, int64_t now_ms) {
	std::lock_guard<std::mutex> guard(mu_);
	if (entries_.count(id) != 0) {
		return ReserveStatus::Duplicate;
	}
	if (entries_.size() >= limits_.max_sessions) {
		return ReserveStatus::GlobalCap;
	}
	if (CountPrincipalLocked(principal) >= limits_.max_per_principal) {
		return ReserveStatus::PrincipalCap;
	}
	SessionEntry entry;
	entry.principal = principal;
	entry.created_ms = now_ms;
	entry.state = SessionState::Pending;
	entries_.emplace(id, std::move(entry));
	return ReserveStatus::Ok;
}

BindStatus SessionRegistry::Bind(const std::string &id, const SessionEntry &verified, int64_t now_ms) {
	std::lock_guard<std::mutex> guard(mu_);
	auto it = entries_.find(id);
	if (it == entries_.end() || it->second.state != SessionState::Pending ||
	    it->second.principal != verified.principal) {
		return BindStatus::Missing;
	}
	auto &entry = it->second;
	entry.issuer = verified.issuer;
	entry.subject = verified.subject;
	entry.roles = verified.roles;
	entry.exp_s = verified.exp_s;
	entry.bound_ms = now_ms;
	entry.last_activity_ms = now_ms;
	entry.state = SessionState::Bound;
	return BindStatus::Ok;
}

void SessionRegistry::Remove(const std::string &id) {
	std::lock_guard<std::mutex> guard(mu_);
	entries_.erase(id);
}

void SessionRegistry::RemoveIfPending(const std::string &id) {
	std::lock_guard<std::mutex> guard(mu_);
	auto it = entries_.find(id);
	if (it != entries_.end() && it->second.state == SessionState::Pending) {
		entries_.erase(it);
	}
}

LookupStatus SessionRegistry::Touch(const std::string &id, int64_t now_s, int64_t now_ms, SessionEntry *out) {
	std::lock_guard<std::mutex> guard(mu_);
	auto it = entries_.find(id);
	if (it == entries_.end()) {
		return LookupStatus::Missing;
	}
	auto &entry = it->second;
	if (entry.state == SessionState::Pending) {
		return LookupStatus::NotBound;
	}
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
	if (entry.state == SessionState::Pending) {
		return LookupStatus::NotBound;
	}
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
	// Forget stale revocations first, so the map stays bounded.
	for (auto it = revoked_at_.begin(); it != revoked_at_.end();) {
		if (now_s - it->second > kRevocationMemoryS) {
			it = revoked_at_.erase(it);
		} else {
			++it;
		}
	}
	if (revoked_at_.size() >= kMaxRevocations && revoked_at_.count(principal) == 0) {
		auto oldest = std::min_element(revoked_at_.begin(), revoked_at_.end(),
		                               [](const auto &a, const auto &b) { return a.second < b.second; });
		revoked_at_.erase(oldest);
	}
	revoked_at_[principal] = now_s;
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
	for (auto it = entries_.begin(); it != entries_.end();) {
		auto &id = it->first;
		auto &entry = it->second;
		const bool live = in.live_ids.count(id) != 0;
		if (entry.state == SessionState::Pending) {
			// authn is still running; a reservation older than one interval is abandoned
			if (in.now_ms - entry.created_ms > in.interval_ms) {
				plan.reaped.emplace_back(id, entry);
				it = entries_.erase(it);
				continue;
			}
		} else if (entry.state == SessionState::Bound) {
			if (!live) {
				// authn binds before quack inserts the session, so a fresh BOUND entry may not be live yet
				if (in.now_ms - entry.bound_ms > in.interval_ms) {
					plan.reaped.emplace_back(id, entry);
					it = entries_.erase(it);
					continue;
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
			} else {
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

std::vector<std::pair<std::string, SessionEntry>> SessionRegistry::Snapshot() const {
	std::lock_guard<std::mutex> guard(mu_);
	return std::vector<std::pair<std::string, SessionEntry>>(entries_.begin(), entries_.end());
}

std::size_t SessionRegistry::Size() const {
	std::lock_guard<std::mutex> guard(mu_);
	return entries_.size();
}

} // namespace quack_oauth
