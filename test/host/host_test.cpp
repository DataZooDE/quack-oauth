// QuackOauthHost lifecycle and concurrency (concurrency/API crew on B5-B7, F1-F9). Test-only.
//
// Real processes, no mocks: each test opens its own DuckDB, LOADs the pinned quack release file and
// starts a real host on a loopback port. No identity provider is needed: nothing here authenticates a
// client (the E2E suites in test/server_callback do). Races are made deterministic with the test
// host's pause and fail points (QUACK_OAUTH_TEST_HOOKS).

#define CATCH_CONFIG_MAIN
#include "catch.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <future>
#include <thread>

#include "duckdb.hpp"
#include "quack_oauth_host.hpp"
#include "quack_release.hpp"
#include "server_callback_internal.hpp"
#include "test_hooks.hpp"

using namespace duckdb;
namespace hooks = quack_oauth::test_hooks;

namespace {

unique_ptr<DuckDB> OpenDb() {
	DBConfig config;
	config.SetOptionByName("autoinstall_known_extensions", Value::BOOLEAN(false));
	config.SetOptionByName("autoload_known_extensions", Value::BOOLEAN(false));
	auto db = make_uniq<DuckDB>(nullptr, &config);
	Connection loader(*db);
	quack_oauth_test::LoadPinnedQuack(loader, quack_oauth_test::DefaultQuackPath());
	return db;
}

QuackOauthHostOptions Options() {
	QuackOauthHostOptions options;
	options.listen_uri = "quack:localhost:0";
	// Never contacted: no client authenticates in these tests.
	options.identity.issuers = {{"https://issuer.invalid", "erpl-gateway", "http://127.0.0.1:9/jwks"}};
	options.identity.sweep_interval_ms = 50;
	return options;
}

// Runs `fn` on its own thread; a deadlock fails the test and ends the process (it cannot be undone).
void FinishesWithin(int ms, const char *what, std::function<void()> fn) {
	std::packaged_task<void()> task(std::move(fn));
	auto done = task.get_future();
	std::thread(std::move(task)).detach();
	if (done.wait_for(std::chrono::milliseconds(ms)) != std::future_status::ready) {
		std::fprintf(stderr, "DEADLOCK: %s did not finish within %d ms\n", what, ms);
		std::fflush(stderr);
		std::_Exit(3);
	}
	done.get();
}

idx_t QuackServers(DuckDB &db) {
	Connection con(db);
	MarkGatewayHostContext(*con.context);
	auto r = con.Query("SELECT count(*) FROM quack_server_list()");
	REQUIRE_FALSE(r->HasError());
	auto chunk = r->Fetch();
	REQUIRE(chunk);
	return chunk->GetValue(0, 0).GetValue<idx_t>();
}

} // namespace

TEST_CASE("F1: destroying the host waits for a sweep wake-up already in flight", "[host][F1]") {
	auto db = OpenDb();
	auto host = QuackOauthHost::Start(*db->instance, Options());
	auto state = GetQuackOauthServer(*db->instance);
	REQUIRE(state);

	hooks::Arm("sweep.wakeup", 0);
	std::thread requester([&] { QuackOauthRequestSweep(*state); }); // an authz thread asking for a sweep
	REQUIRE(hooks::WaitParked("sweep.wakeup", 1, 10000));
	std::atomic<bool> destroyed {false};
	std::thread destroyer([&] {
		host.reset();
		destroyed = true;
	});
	std::this_thread::sleep_for(std::chrono::milliseconds(300));
	// The wake-up captures the host: the host must not be gone while it can still run.
	CHECK_FALSE(destroyed.load());
	hooks::Release("sweep.wakeup");
	requester.join();
	destroyer.join();
	CHECK(destroyed.load());
}

TEST_CASE("F1: destroying the host while authz threads keep requesting sweeps (stress)", "[host][F1]") {
	for (int round = 0; round < 10; round++) {
		auto db = OpenDb();
		auto host = QuackOauthHost::Start(*db->instance, Options());
		auto state = GetQuackOauthServer(*db->instance);
		std::atomic<bool> stop {false};
		std::vector<std::thread> requesters;
		for (int i = 0; i < 4; i++) {
			requesters.emplace_back([&] {
				while (!stop) {
					QuackOauthRequestSweep(*state);
				}
			});
		}
		std::this_thread::sleep_for(std::chrono::milliseconds(20));
		host.reset(); // under ASan, a wake-up on the freed host is a heap-use-after-free
		std::this_thread::sleep_for(std::chrono::milliseconds(5));
		stop = true;
		for (auto &t : requesters) {
			t.join();
		}
	}
	SUCCEED();
}

TEST_CASE("F2: an audit sink that calls back into the host neither deadlocks nor runs under the tick lock",
          "[host][F2]") {
	auto db = OpenDb();
	std::atomic<QuackOauthHost *> self {nullptr};
	std::atomic<int> refused {0}, ran {0};
	auto options = Options();
	options.identity.sweep_interval_ms = 600000;
	options.identity.audit_sink = [&](const QuackOauthAuditRecord &record) {
		if (record.event != "serving_stopped" || !self.load()) {
			return;
		}
		try {
			self.load()->SweepNow();
			ran++;
		} catch (QuackOauthHookReentry &) {
			refused++;
		}
	};
	auto host = QuackOauthHost::Start(*db->instance, options);
	self = host.get();
	FinishesWithin(10000, "StopQuackServer with a re-entering audit sink",
	               [&] { CHECK(host->StopQuackServer("operator stop (test)")); });
	CHECK(refused.load() == 1); // the sink is a call-out: host methods refuse it like they refuse a hook
	CHECK(ran.load() == 0);
	CHECK_FALSE(host->Serving());
	self = nullptr;
}

TEST_CASE("F3: a second Start on the same database is refused and the first host keeps serving", "[host][F3]") {
	auto db = OpenDb();
	auto first = QuackOauthHost::Start(*db->instance, Options());
	REQUIRE(first->Serving());
	try {
		QuackOauthHost::Start(*db->instance, Options());
		FAIL("a second Start was accepted");
	} catch (std::exception &ex) {
		CHECK(string(ex.what()).find("GW-A020") != string::npos);
	}
	// the first host's state is still the one quack's callbacks see
	auto state = GetQuackOauthServer(*db->instance);
	REQUIRE(state);
	CHECK(state.get() == &first->State());
	first->SweepNow();
	CHECK(first->Serving());
	CHECK(QuackServers(*db) == 1);
}

TEST_CASE("F3: a Start that fails after quack began serving leaves no listener behind", "[host][F3]") {
	auto db = OpenDb();
	hooks::ArmFailure("start.after_serve");
	CHECK_THROWS(QuackOauthHost::Start(*db->instance, Options()));
	CHECK(QuackServers(*db) == 0);
	CHECK_FALSE(GetQuackOauthServer(*db->instance));
}

TEST_CASE("F9: StopQuackServer after Stop touches nothing the host no longer owns", "[host][F9]") {
	auto db = OpenDb();
	auto host = QuackOauthHost::Start(*db->instance, Options());
	auto uri = host->ListenUri();
	host->Stop();
	CHECK(QuackServers(*db) == 0);
	// someone else serves on that URI now
	Connection other(*db);
	MarkGatewayHostContext(*other.context);
	auto r = other.Query("SELECT listen_uri FROM quack_serve('" + uri +
	                     "', token = 'another-server-token-0123456789abcdef', disable_ssl = true)");
	REQUIRE_FALSE(r->HasError());
	CHECK_FALSE(host->StopQuackServer("late stop (test)"));
	CHECK(QuackServers(*db) == 1);
	other.Query("SELECT * FROM quack_stop('" + uri + "')");
}

TEST_CASE("F7: planning on the database takes no process-wide lock", "[host][F7]") {
	auto db = OpenDb();
	auto host = QuackOauthHost::Start(*db->instance, Options());
	Connection con(*db);
	auto before = hooks::Counted("states_lock");
	for (int i = 0; i < 50; i++) {
		REQUIRE_FALSE(con.Query("SELECT 42")->HasError());
	}
	CHECK(hooks::Counted("states_lock") == before);
	// the guard still runs on every plan: a reserved function is still refused
	auto r = con.Query("SELECT * FROM quack_active_connections()");
	REQUIRE(r->HasError());
	CHECK(r->GetError().find("GW-A011") != string::npos);
}

// erpl-gateway G4 review F4: a host used to register its authorization hook after Start returned, so
// quack served for a moment without it. Hooks given in QuackOauthHostOptions are in the state before
// quack_serve opens the port: the test parks Start right after quack_serve returned (quack listens) and
// looks at the hook list from another thread.
TEST_CASE("F4: hooks given in the options are in force before quack opens the port", "[host][F4]") {
	auto db = OpenDb();
	auto options = Options();
	std::atomic<int> consulted {0};
	options.authorization_hooks.push_back([&](const QuackOauthAuthzContext &) {
		consulted++;
		return QuackOauthAuthzDecision::Allow();
	});
	options.authorization_hooks.push_back(
	    [](const QuackOauthAuthzContext &) { return QuackOauthAuthzDecision::Deny(quack_oauth::GwError::A005); });
	hooks::Arm("start.after_serve", 0);
	unique_ptr<QuackOauthHost> host;
	std::thread starter([&] { host = QuackOauthHost::Start(*db->instance, options); });
	REQUIRE(hooks::WaitParked("start.after_serve", 1, 30000));
	CHECK(QuackServers(*db) == 1); // quack listens now
	auto state = GetQuackOauthServer(*db->instance);
	REQUIRE(state);
	CHECK(QuackOauthAuthorizationHookCount(*state) == 2); // and the hooks are already there
	hooks::Release("start.after_serve");
	starter.join();
	REQUIRE(host);
	CHECK(QuackOauthAuthorizationHookCount(host->State()) == 2);
	// the compatibility path still appends after the options' hooks
	host->RegisterAuthorizationHook([](const QuackOauthAuthzContext &) { return QuackOauthAuthzDecision::Allow(); });
	CHECK(QuackOauthAuthorizationHookCount(host->State()) == 3);
	CHECK(consulted.load() == 0); // no client: nothing was authorized
}

TEST_CASE("F4: an empty hook in the options fails Start before anything listens", "[host][F4]") {
	auto db = OpenDb();
	auto options = Options();
	options.authorization_hooks.push_back(QuackOauthAuthorizationHook());
	CHECK_THROWS_WITH(QuackOauthHost::Start(*db->instance, options), Catch::Contains("must be callable"));
	CHECK(QuackServers(*db) == 0);
	CHECK_FALSE(GetQuackOauthServer(*db->instance));
}
