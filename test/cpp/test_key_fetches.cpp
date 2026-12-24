// One fetch of signing keys for many sessions.
#include <catch2/catch_test_macros.hpp>

#include <future>
#include <stdexcept>

#include "key_fetches.hpp"

using quack_oauth::IHttpClient;
using quack_oauth::KeyFetches;
using Answer = IHttpClient::Answer;

namespace {

const std::string kUrl = "https://idp.test/keys";

KeyFetches::TimePoint In(int ms) {
	return std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
}

void Nothing() {
}

struct Fixture {
	std::mutex lock;
	int kept = 0; // guarded by lock
	std::atomic<int> sent {0};
	std::promise<void> answer;
	std::shared_future<void> answered {answer.get_future()};
	KeyFetches fetches {lock};

	// Answers when `answer` is set.
	KeyFetches::Fetch Slow(int status = 200) {
		return [this, status](const std::atomic<bool> &stop) -> Answer {
			sent++;
			while (answered.wait_for(std::chrono::milliseconds(1)) != std::future_status::ready) {
				if (stop) {
					return Answer::None("stopped");
				}
			}
			return IHttpClient::Response {status, "keys"};
		};
	}
	KeyFetches::Keep Keep() {
		return [this](const Answer &) {
			kept++;
		};
	}
	void WaitForStart() {
		while (sent == 0) {
			std::this_thread::sleep_for(std::chrono::milliseconds(1));
		}
	}
	std::future<bool> Waiter(int ms = 10000, KeyFetches::Check check = Nothing) {
		return std::async(std::launch::async, [this, ms, check] {
			std::unique_lock<std::mutex> held(lock);
			return fetches.Wait(held, kUrl, In(ms), check);
		});
	}
};

} // namespace

TEST_CASE("KeyFetches: the starter gets the answer, and who waits learns that the keys are there", "[key-fetches]") {
	Fixture f;
	auto starter = std::async(std::launch::async, [&] {
		std::unique_lock<std::mutex> held(f.lock);
		const auto answer = f.fetches.Get(held, kUrl, f.Slow(), f.Keep(), In(10000), Nothing);
		std::this_thread::sleep_for(std::chrono::milliseconds(50));
		f.kept++; // still under the lock: nobody who waited may go on before
		return answer->body;
	});
	f.WaitForStart();
	auto waiter = std::async(std::launch::async, [&] {
		std::unique_lock<std::mutex> held(f.lock);
		return f.fetches.Running(kUrl) && !f.fetches.Running("https://idp.test/other") &&
		       f.fetches.Wait(held, kUrl, In(10000), Nothing) && f.kept == 1;
	});
	std::this_thread::sleep_for(std::chrono::milliseconds(30));
	{
		std::unique_lock<std::mutex> held(f.lock, std::defer_lock); // neither holds the lock while it waits
		REQUIRE(held.try_lock());
	}
	f.answer.set_value();
	CHECK(starter.get() == "keys");
	CHECK(waiter.get());
	std::unique_lock<std::mutex> held(f.lock);
	CHECK_FALSE(f.fetches.Running(kUrl));
	CHECK(f.fetches.Wait(held, kUrl, In(0), Nothing));
}

TEST_CASE("KeyFetches: a fetch goes on without its starter", "[key-fetches]") {
	for (const bool interrupted : {true, false}) {
		Fixture f;
		std::atomic<bool> interrupt {false};
		auto starter = std::async(std::launch::async, [&] {
			std::unique_lock<std::mutex> held(f.lock);
			return f.fetches.Get(held, kUrl, f.Slow(), f.Keep(), In(interrupted ? 10000 : 50), [&] {
				if (interrupt) {
					throw std::runtime_error("interrupted");
				}
			});
		});
		f.WaitForStart();
		auto waiter = f.Waiter();
		if (interrupted) {
			interrupt = true;
			CHECK_THROWS_AS(starter.get(), std::runtime_error);
		} else {
			CHECK(starter.get().Reason() == "no answer in time");
		}
		CHECK(waiter.wait_for(std::chrono::milliseconds(50)) == std::future_status::timeout);
		f.answer.set_value();
		CHECK(waiter.get());
		std::unique_lock<std::mutex> held(f.lock);
		CHECK(f.kept == 1);
		CHECK_FALSE(f.fetches.Running(kUrl));
	}
}

TEST_CASE("KeyFetches: who waits learns that the fetch failed", "[key-fetches]") {
	for (const int status : {500, 0}) { // 0: it throws
		Fixture f;
		auto starter = std::async(std::launch::async, [&] {
			std::unique_lock<std::mutex> held(f.lock);
			return f.fetches.Get(
			    held, kUrl,
			    [&, fetch = f.Slow(status)](const std::atomic<bool> &stop) {
				    auto answer = fetch(stop);
				    if (status == 0) {
					    throw std::logic_error("broken");
				    }
				    return answer;
			    },
			    f.Keep(), In(10000), Nothing);
		});
		f.WaitForStart();
		auto waiter = f.Waiter();
		std::this_thread::sleep_for(std::chrono::milliseconds(20));
		f.answer.set_value();
		if (status == 0) {
			CHECK_THROWS_AS(starter.get(), std::logic_error);
		} else {
			CHECK(starter.get()->status_code == 500);
		}
		CHECK_FALSE(waiter.get());
		std::unique_lock<std::mutex> held(f.lock);
		CHECK_FALSE(f.fetches.Running(kUrl));
		CHECK(f.kept == 0);
	}
}

TEST_CASE("KeyFetches: who waits leaves at its own deadline or interrupt", "[key-fetches]") {
	Fixture f;
	auto starter = std::async(std::launch::async, [&] {
		std::unique_lock<std::mutex> held(f.lock);
		return f.fetches.Get(held, kUrl, f.Slow(), f.Keep(), In(10000), Nothing).has_value();
	});
	f.WaitForStart();
	CHECK_FALSE(f.Waiter(30).get());
	CHECK_THROWS_AS(f.Waiter(10000, [] { throw std::runtime_error("interrupted"); }).get(), std::runtime_error);
	f.answer.set_value();
	CHECK(starter.get());
}

TEST_CASE("KeyFetches: its end stops a fetch that nobody waits for", "[key-fetches]") {
	Fixture f;
	const auto started = std::chrono::steady_clock::now();
	{
		KeyFetches fetches(f.lock);
		std::unique_lock<std::mutex> held(f.lock);
		CHECK_FALSE(fetches.Get(held, kUrl, f.Slow(), f.Keep(), In(20), Nothing));
		held.unlock();
	}
	CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(5));
	CHECK(f.kept == 0);
}

TEST_CASE("KeyFetches: many fetches, one after the other and at the same time", "[key-fetches]") {
	Fixture f;
	f.answer.set_value();
	std::atomic<int> failed {0}; // Catch2 counts on one thread only
	std::vector<std::future<void>> sessions;
	for (int i = 0; i < 8; i++) {
		sessions.push_back(std::async(std::launch::async, [&, i] {
			for (int round = 0; round < 50; round++) {
				const auto url = kUrl + std::to_string((i + round) % 3);
				std::unique_lock<std::mutex> held(f.lock);
				const bool good = f.fetches.Running(url)
				                      ? f.fetches.Wait(held, url, In(10000), Nothing)
				                      : f.fetches.Get(held, url, f.Slow(), f.Keep(), In(10000), Nothing).has_value();
				failed += !good;
			}
		}));
	}
	for (auto &session : sessions) {
		session.get();
	}
	CHECK(failed == 0);
}
