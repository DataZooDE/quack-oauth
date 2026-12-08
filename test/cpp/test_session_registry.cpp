#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <map>
#include <set>
#include <thread>
#include <vector>

#include "gw_errors.hpp"
#include "session_registry.hpp"

using quack_oauth::BindStatus;
using quack_oauth::GwError;
using quack_oauth::LookupStatus;
using quack_oauth::RegistryLimits;
using quack_oauth::ReserveStatus;
using quack_oauth::SessionEntry;
using quack_oauth::SessionRegistry;
using quack_oauth::SessionState;
using quack_oauth::SweepInput;
using quack_oauth::TerminateReason;

namespace {

SessionEntry Verified(const std::string &principal, int64_t exp_s) {
	SessionEntry e;
	e.principal = principal;
	e.issuer = "iss";
	e.subject = principal;
	e.exp_s = exp_s;
	return e;
}

SweepInput Input(int64_t now_s, int64_t now_ms, std::set<std::string> live) {
	SweepInput in;
	in.now_s = now_s;
	in.now_ms = now_ms;
	in.live_ids = std::move(live);
	in.interval_ms = 5000;
	return in;
}

} // namespace

TEST_CASE("gw error texts follow the catalogue format", "[gw_errors]") {
	CHECK(quack_oauth::GwErrorText(GwError::A002) ==
	      "GW-A002 unauthenticated: the token signature, issuer, algorithm or format is invalid - The token is not "
	      "from an identity provider this gateway trusts. Run `erpl-gateway login <gateway>` again.");
	CHECK(std::string(quack_oauth::GwErrorCode(GwError::A009)) == "unavailable");
	CHECK(std::string(quack_oauth::GwErrorCode(GwError::A011)) == "forbidden");
	// ASCII separator only: an em dash garbles in cp437/cp1252 consoles.
	for (int i = 0; i <= static_cast<int>(GwError::A020); i++) {
		auto text = quack_oauth::GwErrorText(static_cast<GwError>(i));
		for (unsigned char ch : text) {
			CHECK(ch < 0x80);
		}
	}
}

TEST_CASE("reserve and bind: first write wins (I3)", "[registry]") {
	SessionRegistry reg(RegistryLimits {});
	REQUIRE(reg.Reserve("id1", "p", 0) == ReserveStatus::Ok);
	CHECK(reg.Reserve("id1", "p", 0) == ReserveStatus::Duplicate);
	REQUIRE(reg.Bind("id1", Verified("p", 100), 1) == BindStatus::Ok);
	// a second bind of a live id fails: the entry is no longer PENDING
	CHECK(reg.Bind("id1", Verified("p", 100), 2) == BindStatus::Missing);
	// a bind for another principal than the reservation's fails
	REQUIRE(reg.Reserve("id2", "p", 0) == ReserveStatus::Ok);
	CHECK(reg.Bind("id2", Verified("q", 100), 1) == BindStatus::Missing);
	// a bind after the reservation was dropped fails
	CHECK(reg.Bind("nope", Verified("p", 100), 1) == BindStatus::Missing);
}

TEST_CASE("caps count PENDING, BOUND and TERMINATING; nothing is evicted (I7)", "[registry]") {
	SessionRegistry reg(RegistryLimits {3, 2});
	CHECK(reg.Reserve("a1", "a", 0) == ReserveStatus::Ok);
	CHECK(reg.Reserve("a2", "a", 0) == ReserveStatus::Ok);
	CHECK(reg.Reserve("a3", "a", 0) == ReserveStatus::PrincipalCap);
	CHECK(reg.Reserve("b1", "b", 0) == ReserveStatus::Ok);
	CHECK(reg.Reserve("c1", "c", 0) == ReserveStatus::GlobalCap);
	reg.Revoke("a", 10); // TERMINATING still counts until erased
	CHECK(reg.Reserve("c1", "c", 0) == ReserveStatus::GlobalCap);
	CHECK(reg.Size() == 3);
}

TEST_CASE("concurrent reservations at the last slot admit exactly one (I7)", "[registry]") {
	for (int round = 0; round < 50; round++) {
		SessionRegistry reg(RegistryLimits {8, 8});
		for (int i = 0; i < 7; i++) {
			REQUIRE(reg.Reserve("x" + std::to_string(i), "p" + std::to_string(i), 0) == ReserveStatus::Ok);
		}
		std::atomic<int> ok {0};
		std::vector<std::thread> threads;
		for (int t = 0; t < 8; t++) {
			threads.emplace_back([&, t] {
				if (reg.Reserve("y" + std::to_string(t), "q" + std::to_string(t), 0) == ReserveStatus::Ok) {
					ok++;
				}
			});
		}
		for (auto &t : threads) {
			t.join();
		}
		CHECK(ok == 1);
	}
}

TEST_CASE("authz touch: missing, pending, expired, terminating (I6)", "[registry]") {
	SessionRegistry reg(RegistryLimits {});
	CHECK(reg.Touch("x", 0, 0, nullptr) == LookupStatus::Missing);
	reg.Reserve("x", "p", 0);
	CHECK(reg.Touch("x", 0, 0, nullptr) == LookupStatus::NotBound);
	reg.Bind("x", Verified("p", 100), 0);
	SessionEntry out;
	CHECK(reg.Touch("x", 99, 50, &out) == LookupStatus::Ok);
	CHECK(out.last_activity_ms == 50);
	CHECK(reg.Touch("x", 100, 60, nullptr) == LookupStatus::Expired);
	CHECK(reg.Touch("x", 50, 60, nullptr) == LookupStatus::Terminating);
}

TEST_CASE("execution guard keeps TERMINATING entries until handlers drain (I6)", "[registry]") {
	SessionRegistry reg(RegistryLimits {});
	reg.Reserve("x", "p", 0);
	reg.Bind("x", Verified("p", 100), 0);
	REQUIRE(reg.Enter("x", 10, nullptr) == LookupStatus::Ok);
	reg.Revoke("p", 11);
	CHECK(reg.Enter("x", 12, nullptr) == LookupStatus::Terminating);
	CHECK_FALSE(reg.EraseIfDrained("x"));
	reg.Leave("x");
	CHECK(reg.EraseIfDrained("x"));
	CHECK(reg.Size() == 0);
}

TEST_CASE("revocation refuses tokens issued before it", "[registry]") {
	SessionRegistry reg(RegistryLimits {});
	CHECK(reg.RevokedAt("p") == 0);
	reg.Revoke("p", 1000);
	CHECK(reg.RevokedAt("p") == 1000);
	// stale revocations are forgotten after a day, on the next revoke
	reg.Revoke("q", 1000 + 2 * 24 * 3600);
	CHECK(reg.RevokedAt("p") == 0);
}

TEST_CASE("sweep plan: expiry, idle, lease, stale and orphan handling (I6, I7)", "[registry]") {
	SessionRegistry reg(RegistryLimits {});
	reg.Reserve("expired", "a", 0);
	reg.Bind("expired", Verified("a", 100), 0);
	reg.Reserve("idle", "b", 0);
	reg.Bind("idle", Verified("b", 10000), 0);
	reg.Reserve("lease", "c", 0);
	reg.Bind("lease", Verified("c", 10000), 0);
	reg.Reserve("fresh", "d", 0);
	reg.Bind("fresh", Verified("d", 10000), 9000); // bound, not yet inserted by quack
	reg.Reserve("stale-bound", "e", 0);
	reg.Bind("stale-bound", Verified("e", 10000), 0); // bound, quack never inserted (or dropped) it
	reg.Reserve("pending-old", "f", 0);
	reg.Reserve("pending-new", "g", 9500);
	reg.Reserve("ok", "h", 0);
	reg.Bind("ok", Verified("h", 10000), 0);
	reg.Touch("ok", 0, 9000, nullptr);

	auto in = Input(200, 10000, {"expired", "idle", "lease", "ok", "orphan"});
	in.lease_dead_ids = {"lease"};
	in.idle_timeout_ms = 5000;
	auto plan = reg.Plan(in);

	std::map<std::string, TerminateReason> term(plan.terminate.begin(), plan.terminate.end());
	CHECK(term.size() == 3);
	CHECK(term["expired"] == TerminateReason::Expired);
	CHECK(term["idle"] == TerminateReason::Idle);
	CHECK(term["lease"] == TerminateReason::LeaseDead);
	CHECK(plan.orphans == std::vector<std::string> {"orphan"});
	std::set<std::string> reaped;
	for (auto &r : plan.reaped) {
		reaped.insert(r.first);
	}
	CHECK(reaped == std::set<std::string> {"stale-bound", "pending-old"});
	CHECK(reg.Size() == 6); // 8 entries, the 2 stale reservations reaped

	// next tick: quack no longer serves the terminated ones, they finish and are erased
	auto plan2 = reg.Plan(Input(200, 11000, {"ok"}));
	CHECK(plan2.finish.size() == 3);
	for (auto &id : plan2.finish) {
		CHECK(reg.EraseIfDrained(id));
	}
	auto ids = reg.Snapshot();
	std::set<std::string> left;
	for (auto &kv : ids) {
		left.insert(kv.first);
	}
	CHECK(left == std::set<std::string> {"ok", "fresh", "pending-new"});
}
