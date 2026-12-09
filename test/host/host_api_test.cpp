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
