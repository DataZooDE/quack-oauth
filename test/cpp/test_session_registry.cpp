#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <map>
#include <set>
#include <thread>
#include <vector>

#include "gw_errors.hpp"
#include "session_registry.hpp"

using quack_oauth::AdmitStatus;
using quack_oauth::GwError;
using quack_oauth::LookupStatus;
using quack_oauth::RegistryLimits;
using quack_oauth::SessionEntry;
using quack_oauth::SessionRegistry;
using quack_oauth::SessionState;
using quack_oauth::SweepInput;
using quack_oauth::TerminateReason;

namespace {

SessionEntry Verified(const std::string &principal, int64_t exp_s, int64_t iat_s = 0) {
	SessionEntry e;
	e.iat_s = iat_s;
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
	in.interval_ms = 2000; // bind grace: max(2 * interval, 5000) = 5000 ms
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

TEST_CASE("gw error texts support configurable command and config names", "[gw_errors]") {
	struct NameGuard {
		~NameGuard() {
			quack_oauth::SetGwCommandName("");
			quack_oauth::SetGwConfigName("");
			quack_oauth::SetGwLoginCommand("erpl-gateway login <gateway>");
		}
	} guard;

	// Default rendering stays byte-for-byte compatible with erpl-gateway.
	CHECK(quack_oauth::GwErrorText(GwError::A005) ==
	      "GW-A005 forbidden: the policy does not allow this tool for this principal - Ask a gateway admin to grant "
	      "the tool: `policies.grants` in gateway.yaml, then `erpl-gateway policies reload`.");
	CHECK(quack_oauth::GwErrorText(GwError::A015) ==
	      "GW-A015 unavailable: the identity provider's signing keys could not be fetched - Try again in a minute. "
	      "If it persists, ask the gateway admin to run `erpl-gateway doctor`.");

	// Customized command & config names expand in GW-A005 and GW-A015.
	quack_oauth::SetGwCommandName("erpl-outpost");
	quack_oauth::SetGwConfigName("outpost.yaml");
	CHECK(quack_oauth::GwErrorText(GwError::A005) ==
	      "GW-A005 forbidden: the policy does not allow this tool for this principal - Ask a gateway admin to grant "
	      "the tool: `policies.grants` in outpost.yaml, then `erpl-outpost policies reload`.");
	CHECK(quack_oauth::GwErrorText(GwError::A015) ==
	      "GW-A015 unavailable: the identity provider's signing keys could not be fetched - Try again in a minute. "
	      "If it persists, ask the gateway admin to run `erpl-outpost doctor`.");

	// Every occurrence of %CLI%, %CONFIG%, and %LOGIN% is expanded in a loop.
	quack_oauth::SetGwLoginCommand("erpl-outpost login");
	CHECK(quack_oauth::GwErrorText(GwError::A015, "detail",
	                               "%CLI% a %CLI% %CONFIG% b %CONFIG% %LOGIN% c %LOGIN%") ==
	      "GW-A015 unavailable: detail - erpl-outpost a erpl-outpost outpost.yaml b outpost.yaml "
	      "erpl-outpost login c erpl-outpost login");

	// Empty values reset to defaults.
	quack_oauth::SetGwCommandName("");
	quack_oauth::SetGwConfigName("");
	CHECK(quack_oauth::GwErrorText(GwError::A005).find("`policies.grants` in gateway.yaml, then "
	                                                   "`erpl-gateway policies reload`.") != std::string::npos);
	CHECK(quack_oauth::GwErrorText(GwError::A015).find("run `erpl-gateway doctor`.") != std::string::npos);
}

TEST_CASE("admission: verified entries only, first write wins (I3)", "[registry]") {
	SessionRegistry reg(RegistryLimits {});
	REQUIRE(reg.ReserveAndBind("id1", Verified("p", 100), 10, 1) == AdmitStatus::Ok);
	CHECK(reg.ReserveAndBind("id1", Verified("q", 100), 10, 2) == AdmitStatus::Duplicate);
	SessionEntry out;
	REQUIRE(reg.Touch("id1", 10, 3, &out) == LookupStatus::Ok);
	CHECK(out.principal == "p");
	CHECK(out.state == SessionState::Bound);
}

TEST_CASE("admission re-checks exp under the registry lock", "[registry]") {
	SessionRegistry reg(RegistryLimits {});
	CHECK(reg.ReserveAndBind("x", Verified("p", 100), 100, 0) == AdmitStatus::Expired);
	CHECK(reg.ReserveAndBind("x", Verified("p", 100), 101, 0) == AdmitStatus::Expired);
	CHECK(reg.Size() == 0);
}

TEST_CASE("caps count BOUND and TERMINATING; nothing is evicted (I7)", "[registry]") {
	SessionRegistry reg(RegistryLimits {2, 3, 3600, 16});
	CHECK(reg.ReserveAndBind("a1", Verified("a", 100), 0, 0) == AdmitStatus::Ok);
	CHECK(reg.ReserveAndBind("b1", Verified("b", 100), 0, 0) == AdmitStatus::Ok);
	CHECK(reg.ReserveAndBind("c1", Verified("c", 100), 0, 0) == AdmitStatus::GlobalCap);
	reg.Revoke("a", 10); // TERMINATING still counts until erased
	CHECK(reg.ReserveAndBind("c1", Verified("c", 100), 0, 0) == AdmitStatus::GlobalCap);
	SessionRegistry per(RegistryLimits {10, 2, 3600, 16});
	CHECK(per.ReserveAndBind("a1", Verified("a", 100), 0, 0) == AdmitStatus::Ok);
	CHECK(per.ReserveAndBind("a2", Verified("a", 100), 0, 0) == AdmitStatus::Ok);
	CHECK(per.ReserveAndBind("a3", Verified("a", 100), 0, 0) == AdmitStatus::PrincipalCap);
}

TEST_CASE("concurrent admissions at the last slot admit exactly one (I7)", "[registry]") {
	for (int round = 0; round < 50; round++) {
		SessionRegistry reg(RegistryLimits {4, 8, 3600, 16});
		for (int i = 0; i < 3; i++) {
			REQUIRE(reg.ReserveAndBind("x" + std::to_string(i), Verified("p" + std::to_string(i), 100), 0, 0) ==
			        AdmitStatus::Ok);
		}
		std::atomic<int> ok {0};
		std::vector<std::thread> threads;
		for (int t = 0; t < 8; t++) {
			threads.emplace_back([&, t] {
				if (reg.ReserveAndBind("y" + std::to_string(t), Verified("q" + std::to_string(t), 100), 0, 0) ==
				    AdmitStatus::Ok) {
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

TEST_CASE("a revocation refuses tokens issued at or before it, atomically with admission", "[registry]") {
	SessionRegistry reg(RegistryLimits {});
	reg.Revoke("p", 1000);
	CHECK(reg.ReserveAndBind("old", Verified("p", 5000, 999), 1001, 0) == AdmitStatus::Revoked);
	CHECK(reg.ReserveAndBind("same", Verified("p", 5000, 1000), 1001, 0) == AdmitStatus::Revoked);
	CHECK(reg.ReserveAndBind("new", Verified("p", 5000, 1001), 1001, 0) == AdmitStatus::Ok);
	CHECK(reg.ReserveAndBind("other", Verified("q", 5000, 1), 1001, 0) == AdmitStatus::Ok);
}

TEST_CASE("revocations are kept for the whole token-lifetime horizon, not a fixed day", "[registry]") {
	const int64_t horizon = 3 * 24 * 3600; // tokens may live up to 3 days
	SessionRegistry reg(RegistryLimits {256, 8, horizon, 16});
	reg.Revoke("p", 1000);
	// two days later, an old token (iat before the revocation, exp still ahead) comes back
	const int64_t later = 1000 + 2 * 24 * 3600;
	reg.Revoke("q", later); // prunes only what is older than the horizon
	CHECK(reg.RevokedAt("p") == 1000);
	CHECK(reg.ReserveAndBind("old", Verified("p", 1000 + horizon - 10, 900), later, 0) == AdmitStatus::Revoked);
	// past the horizon every token issued before the revocation has expired, so forgetting it is safe
	reg.Revoke("r", 1000 + horizon + 1);
	CHECK(reg.RevokedAt("p") == 0);
}

TEST_CASE("clock skew widens a revocation: a token from an IdP clock running ahead is refused (F4)", "[registry]") {
	RegistryLimits limits;
	limits.clock_skew_s = 30;
	SessionRegistry reg(limits);
	reg.Revoke("p", 1000);
	// issued before the revoke by an IdP 30 s ahead: iat 1030 on our clock
	CHECK(reg.ReserveAndBind("ahead", Verified("p", 5000, 1030), 1001, 0) == AdmitStatus::Revoked);
	CHECK(reg.ReserveAndBind("after", Verified("p", 5000, 1031), 1031, 0) == AdmitStatus::Ok);
}

TEST_CASE("clock skew delays forgetting a revocation (F4)", "[registry]") {
	RegistryLimits limits;
	limits.revocation_horizon_s = 100;
	limits.max_revocations = 16;
	limits.clock_skew_s = 30;
	SessionRegistry reg(limits);
	reg.Revoke("p", 1000);
	reg.Revoke("q", 1110); // past the horizon, not past horizon + skew: a skewed token can still live
	CHECK(reg.RevokedAt("p") == 1000);
	CHECK(reg.ReserveAndBind("old", Verified("p", 1125, 1025), 1110, 0) == AdmitStatus::Revoked);
	reg.Revoke("r", 1131);
	CHECK(reg.RevokedAt("p") == 0);
}

TEST_CASE("tokens issued before the gateway started are refused, widened by the skew (F4)", "[registry]") {
	RegistryLimits limits;
	limits.min_iat_s = 1000;
	limits.clock_skew_s = 30;
	SessionRegistry reg(limits);
	CHECK(reg.ReserveAndBind("a", Verified("p", 5000, 999), 1040, 0) == AdmitStatus::BeforeStart);
	CHECK(reg.ReserveAndBind("b", Verified("p", 5000, 1029), 1040, 0) == AdmitStatus::BeforeStart);
	CHECK(reg.ReserveAndBind("c", Verified("p", 5000, 1030), 1040, 0) == AdmitStatus::Ok);

	RegistryLimits exact;
	exact.min_iat_s = 1000;
	SessionRegistry reg0(exact);
	CHECK(reg0.ReserveAndBind("a", Verified("p", 5000, 999), 1001, 0) == AdmitStatus::BeforeStart);
	CHECK(reg0.ReserveAndBind("b", Verified("p", 5000, 1000), 1001, 0) == AdmitStatus::Ok);

	SessionRegistry none(RegistryLimits {}); // min_iat_s 0: no floor
	CHECK(none.ReserveAndBind("a", Verified("p", 5000, 1), 2, 0) == AdmitStatus::Ok);
}

TEST_CASE("a full revocation list refuses authentication instead of evicting", "[registry]") {
	SessionRegistry reg(RegistryLimits {256, 8, 3600, 2});
	reg.Revoke("a", 100);
	reg.Revoke("b", 100);
	CHECK(reg.ReserveAndBind("x", Verified("z", 1000, 200), 200, 0) == AdmitStatus::Ok);
	reg.Revoke("c", 100); // an admin's revoke is never refused, and nothing is evicted
	CHECK(reg.RevokedAt("a") == 100);
	CHECK(reg.ReserveAndBind("y", Verified("z", 1000, 200), 200, 0) == AdmitStatus::RevocationsFull);
	// once the oldest age out past the horizon, authentication works again
	CHECK(reg.ReserveAndBind("y", Verified("z", 5000, 4000), 4000, 0) == AdmitStatus::Ok);
}

TEST_CASE("authz touch: missing, expired, terminating (I6)", "[registry]") {
	SessionRegistry reg(RegistryLimits {});
	CHECK(reg.Touch("x", 0, 0, nullptr) == LookupStatus::Missing);
	reg.ReserveAndBind("x", Verified("p", 100), 0, 0);
	SessionEntry out;
	CHECK(reg.Touch("x", 99, 50, &out) == LookupStatus::Ok);
	CHECK(out.last_activity_ms == 50);
	CHECK(reg.Touch("x", 100, 60, nullptr) == LookupStatus::Expired);
	CHECK(reg.Touch("x", 50, 60, nullptr) == LookupStatus::Terminating);
}

TEST_CASE("execution guard keeps TERMINATING entries until handlers drain (I6)", "[registry]") {
	SessionRegistry reg(RegistryLimits {});
	reg.ReserveAndBind("x", Verified("p", 100), 0, 0);
	REQUIRE(reg.Enter("x", 10, nullptr) == LookupStatus::Ok);
	reg.Revoke("p", 11);
	CHECK(reg.Enter("x", 12, nullptr) == LookupStatus::Terminating);
	CHECK_FALSE(reg.EraseIfDrained("x"));
	reg.Leave("x");
	CHECK(reg.EraseIfDrained("x"));
	CHECK(reg.Size() == 0);
}

TEST_CASE("sweep plan: expiry, idle, lease, stale and orphan handling (I6, I7)", "[registry]") {
	SessionRegistry reg(RegistryLimits {});
	reg.ReserveAndBind("expired", Verified("a", 100), 0, 0);
	reg.ReserveAndBind("idle", Verified("b", 10000), 0, 0);
	reg.ReserveAndBind("lease", Verified("c", 10000), 0, 0);
	reg.ReserveAndBind("fresh", Verified("d", 10000), 0, 9000); // bound, not yet inserted by quack
	reg.ReserveAndBind("stale-bound", Verified("e", 10000), 0, 0); // bound, quack never inserted (or dropped) it
	reg.ReserveAndBind("ok", Verified("h", 10000), 0, 0);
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
	CHECK(reaped == std::set<std::string> {"stale-bound"});
	CHECK(reg.Size() == 5);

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
	CHECK(left == std::set<std::string> {"ok", "fresh"});
}

TEST_CASE("a BOUND session quack has not listed yet survives a slow authn for the bind grace (crew F4)", "[registry]") {
	SessionRegistry reg(RegistryLimits {});
	reg.ReserveAndBind("slow", Verified("a", 10000), 0, 1000);
	SweepInput in;
	in.now_s = 10;
	in.interval_ms = 1000; // the default sweep interval
	in.now_ms = 1000 + 1500; // an audit sink or a busy scheduler held authn 1.5 s past the bind
	CHECK(reg.Plan(in).reaped.empty());
	in.now_ms = 1000 + 4999; // grace = max(2 * interval, 5000)
	CHECK(reg.Plan(in).reaped.empty());
	in.now_ms = 1000 + 5001;
	auto plan = reg.Plan(in);
	REQUIRE(plan.reaped.size() == 1);
	CHECK(plan.reaped[0].first == "slow");

	SessionRegistry slow_sweeps(RegistryLimits {});
	slow_sweeps.ReserveAndBind("x", Verified("a", 10000), 0, 0);
	in.interval_ms = 4000; // a long interval widens the grace to two intervals
	in.now_ms = 7000;
	CHECK(slow_sweeps.Plan(in).reaped.empty());
	in.now_ms = 8001;
	CHECK(slow_sweeps.Plan(in).reaped.size() == 1);
}

TEST_CASE("Lookup reads one entry without copying the registry (crew F7)", "[registry]") {
	SessionRegistry reg(RegistryLimits {});
	reg.ReserveAndBind("id-1", Verified("alice", 10000), 0, 0);
	SessionEntry out;
	CHECK(reg.Lookup("id-1", &out));
	CHECK(out.principal == "alice");
	CHECK_FALSE(reg.Lookup("id-2", &out));
}

TEST_CASE("a BOUND session quack dropped mid SAP call keeps its slot until the call drains (review F2)",
          "[registry]") {
	RegistryLimits limits;
	limits.max_per_principal = 1;
	SessionRegistry reg(limits);
	REQUIRE(reg.ReserveAndBind("x", Verified("alice", 10000), 0, 0) == AdmitStatus::Ok);
	REQUIRE(reg.Enter("x", 1, nullptr) == LookupStatus::Ok); // a guarded SAP call is running
	// quack dropped the connection (client DISCONNECT, lease loss) while the call runs
	auto plan = reg.Plan(Input(10, 10000, {}));
	CHECK(plan.reaped.empty());
	CHECK(plan.finish == std::vector<std::string> {"x"});
	for (auto &id : plan.finish) {
		CHECK_FALSE(reg.EraseIfDrained(id)); // still in flight
	}
	SessionEntry entry;
	REQUIRE(reg.Lookup("x", &entry));
	CHECK(entry.state == SessionState::Terminating);
	CHECK(std::string(quack_oauth::TerminateReasonName(entry.reason)) == "gone");
	// the slot still counts (I7): the principal cannot open another session meanwhile
	CHECK(reg.ReserveAndBind("y", Verified("alice", 10000), 10, 10000) == AdmitStatus::PrincipalCap);
	reg.Leave("x");
	auto plan2 = reg.Plan(Input(10, 11000, {}));
	CHECK(plan2.finish == std::vector<std::string> {"x"});
	for (auto &id : plan2.finish) {
		CHECK(reg.EraseIfDrained(id));
	}
	CHECK(reg.ReserveAndBind("y", Verified("alice", 10000), 10, 11000) == AdmitStatus::Ok);
}

TEST_CASE("a BOUND session quack dropped with nothing in flight is still reaped at once", "[registry]") {
	SessionRegistry reg(RegistryLimits {});
	reg.ReserveAndBind("x", Verified("alice", 10000), 0, 0);
	auto plan = reg.Plan(Input(10, 10000, {}));
	REQUIRE(plan.reaped.size() == 1);
	CHECK(plan.reaped[0].first == "x");
	CHECK(reg.Size() == 0);
}

TEST_CASE("a session revoked before quack lists it stays TERMINATING for the bind grace", "[registry]") {
	SessionRegistry reg(RegistryLimits {});
	REQUIRE(reg.ReserveAndBind("x", Verified("alice", 10000), 0, 0) == AdmitStatus::Ok);
	reg.Revoke("alice", 0);
	// authn has not returned: quack will insert the connection after this sweep
	CHECK(reg.Plan(Input(0, 100, {})).finish.empty());
	CHECK(reg.Touch("x", 0, 101, nullptr) == LookupStatus::Terminating);
	auto plan = reg.Plan(Input(0, 200, {"x"}));
	REQUIRE(plan.terminate.size() == 1);
	CHECK(plan.terminate[0].second == TerminateReason::Revoked);
	CHECK(plan.orphans.empty());
	// listed once, so quack has dropped it now
	CHECK(reg.Plan(Input(0, 300, {})).finish == std::vector<std::string> {"x"});

	REQUIRE(reg.ReserveAndBind("never", Verified("bob", 10000), 0, 0) == AdmitStatus::Ok);
	reg.Revoke("bob", 0);
	CHECK(reg.Plan(Input(0, 5001, {})).finish.size() == 2); // "x" and the one quack never listed
}
