#pragma once

// One request for the signing keys of an address at a time: who needs the same keys meanwhile waits for it. Without
// DuckDB, so that Catch2 tests it; native builds only.

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <exception>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "http_client.hpp"

namespace quack_oauth {

// `lock` guards this and the keys. Every method is called with it held, and gives it up while it waits. A fetch runs on
// a thread of its own, so it goes on for the others when the session that started it leaves.
class KeyFetches {
public:
	using Answer = IHttpClient::Answer;
	using TimePoint = std::chrono::steady_clock::time_point;
	// Sends the request, without the lock. Must end soon after `stop` becomes true.
	using Fetch = std::function<Answer(const std::atomic<bool> &stop)>;
	// Keeps the keys of an answer with status 200 whose starter has left. With the lock held.
	using Keep = std::function<void(const Answer &answer)>;
	// Asked every few milliseconds by who waits; what it throws ends the waiting.
	using Check = std::function<void()>;

	explicit KeyFetches(std::mutex &lock);
	// Stops what still runs and waits for it. The lock must not be held.
	~KeyFetches();

	bool Running(const std::string &url) const;
	// Starts a fetch; none may be running for `url`. The caller keeps the keys of the answer before it gives up the
	// lock. Throws what `fetch` threw.
	Answer Get(std::unique_lock<std::mutex> &held, const std::string &url, Fetch fetch, Keep keep, TimePoint deadline,
	           const Check &check);
	// Waits for the running fetch. True: it had an answer with status 200, whose keys are kept by now.
	bool Wait(std::unique_lock<std::mutex> &held, const std::string &url, TimePoint deadline, const Check &check);

private:
	struct Flight {
		Answer answer;
		std::exception_ptr error;
		bool answered = false;
		bool left = false;    // by its starter
		bool settled = false; // answered, and the keys are kept
		bool over = false;    // the thread needs the lock no more
		std::thread thread;
	};
	bool WaitUntil(std::unique_lock<std::mutex> &held, const bool &done, TimePoint deadline, const Check &check);
	void Run(Flight &flight, const std::string &url, const Fetch &fetch, const Keep &keep);
	void Settle(Flight &flight, const std::string &url);

	std::mutex &lock;
	std::condition_variable changed;
	std::atomic<bool> stop {false};
	std::map<std::string, std::shared_ptr<Flight>> running;
	std::vector<std::shared_ptr<Flight>> flights; // with a thread that was not joined yet
};

} // namespace quack_oauth
