// QuackOauthHost API additions from the concurrency/API crew (F8). Test-only.

#include "catch.hpp"

#include <atomic>
#include <mutex>

#include "duckdb.hpp"
#include "quack_oauth_host.hpp"
#include "quack_release.hpp"

using namespace duckdb;

TEST_CASE("F8: the gateway is told when the host stops serving, outside the host's locks", "[host][F8]") {
	DBConfig config;
	config.SetOptionByName("autoload_known_extensions", Value::BOOLEAN(false));
	DuckDB db(nullptr, &config);
	{
		Connection loader(db);
		quack_oauth_test::LoadPinnedQuack(loader, quack_oauth_test::DefaultQuackPath());
	}
	QuackOauthHostOptions options;
	options.listen_uri = "quack:localhost:0";
	options.identity.issuers = {{"https://issuer.invalid", "erpl-gateway", "http://127.0.0.1:9/jwks"}};
	options.identity.sweep_interval_ms = 600000;
	std::mutex mu;
	vector<string> reasons;
	std::atomic<QuackOauthHost *> self {nullptr};
	std::atomic<int> refused {0};
	options.on_serving_stopped = [&](const string &reason) {
		std::lock_guard<std::mutex> guard(mu);
		reasons.push_back(reason);
		CHECK_FALSE(self.load()->Serving());
		try {
			self.load()->SweepNow();
		} catch (QuackOauthHookReentry &) {
			refused++;
		}
	};
	auto host = QuackOauthHost::Start(*db.instance, options);
	self = host.get();
	CHECK(host->StopQuackServer("operator stop (test)"));
	CHECK(reasons == vector<string> {"operator stop (test)"});
	CHECK(refused.load() == 1);
	CHECK_FALSE(host->StopQuackServer("again (test)")); // not serving: nothing to stop, no second call
	CHECK(reasons.size() == 1);
}

TEST_CASE("F6: the GW-A005 fix names gateway.yaml and the reload command", "[host][F6]") {
	// erpl-gateway G4 mirrors this text byte for byte in src/core/error_codes.inc (a gateway test compares
	// the two copies). Change both together.
	CHECK(quack_oauth::GwErrorText(quack_oauth::GwError::A005) ==
	      "GW-A005 forbidden: the policy does not allow this tool for this principal - Ask a gateway admin to "
	      "grant the tool: `policies.grants` in gateway.yaml, then `erpl-gateway policies reload`.");
}

TEST_CASE("G4: a tool call-out returning the bare QuackOauthToolDecision still works", "[host][G4]") {
	QuackOauthPolicy policy;
	// the gateway's shape before QuackOauthToolAnswer: the lambda returns the enum
	policy.tool = [](const QuackOauthPrincipal &, const string &, const string &tool) {
		return tool == "orders" ? QuackOauthToolDecision::Allowed : QuackOauthToolDecision::Denied;
	};
	QuackOauthPrincipal who;
	auto allowed = policy.tool(who, "demo", "orders");
	CHECK(allowed == QuackOauthToolDecision::Allowed);
	auto denied = policy.tool(who, "demo", "secret");
	CHECK(denied == QuackOauthToolDecision::Denied);
	CHECK(denied.error == quack_oauth::GwError::A005); // a bare Denied: catalogue code and text
	CHECK(denied.what.empty());
	CHECK(denied.detail.empty());
	auto custom = QuackOauthToolAnswer::Deny(quack_oauth::GwError::A005, "needs sap-analyst", "audit");
	CHECK(custom == QuackOauthToolDecision::Denied);
	CHECK(custom.what == "needs sap-analyst");
	CHECK(custom.detail == "audit");
}
