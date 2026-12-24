#include "key_fetches.hpp"

#include <algorithm>
#include <system_error>

#include "datazoo/http/worker.hpp"

namespace quack_oauth {

static bool HasKeys(const IHttpClient::Answer &answer) {
	return answer.has_value() && answer->status_code == 200;
}

KeyFetches::KeyFetches(std::mutex &lock_p) : lock(lock_p) {
}

KeyFetches::~KeyFetches() {
	stop = true;
	for (auto &flight : flights) { // nobody else can use this any more
		flight->thread.join();
	}
}

bool KeyFetches::Running(const std::string &url) const {
	return running.count(url) > 0;
}

// False: the time was over first.
bool KeyFetches::WaitUntil(std::unique_lock<std::mutex> &held, const bool &done, TimePoint deadline,
                           const Check &check) {
	while (!done) {
		check();
		if (std::chrono::steady_clock::now() >= deadline) {
			return false;
		}
		changed.wait_for(held, std::chrono::milliseconds(10));
	}
	return true;
}

void KeyFetches::Settle(Flight &flight, const std::string &url) {
	flight.settled = true;
	running.erase(url);
	changed.notify_all();
}

void KeyFetches::Run(Flight &flight, const std::string &url, const Fetch &fetch, const Keep &keep) {
	Answer answer;
	std::exception_ptr error;
	try {
		answer = fetch(stop);
	} catch (...) {
		error = std::current_exception();
	}
	std::lock_guard<std::mutex> guard(lock);
	flight.answer = std::move(answer);
	flight.error = error;
	flight.answered = true;
	if (flight.left) {
		try {
			if (HasKeys(flight.answer)) {
				keep(flight.answer);
			}
		} catch (...) { // then the next one who needs the keys asks again
			flight.answer = Answer();
		}
		Settle(flight, url);
	}
	flight.over = true;
	changed.notify_all();
}

IHttpClient::Answer KeyFetches::Get(std::unique_lock<std::mutex> &held, const std::string &url, Fetch fetch, Keep keep,
                                    TimePoint deadline, const Check &check) {
	flights.erase(std::remove_if(flights.begin(), flights.end(),
	                             [](const std::shared_ptr<Flight> &flight) {
		                             if (flight->over) {
			                             flight->thread.join(); // it is at its end
		                             }
		                             return flight->over;
	                             }),
	              flights.end());

	const auto flight = std::make_shared<Flight>();
	running[url] = flight;
	flights.push_back(flight);
	try {
		flight->thread = datazoo::http::StartWorker(
		    [this, flight, url, fetch = std::move(fetch), keep = std::move(keep)] { Run(*flight, url, fetch, keep); });
	} catch (const std::system_error &) {
		flights.pop_back();
		Settle(*flight, url);
		return Answer::None("no thread could be started for the request");
	}

	try {
		if (!WaitUntil(held, flight->answered, deadline, check)) {
			flight->left = true;
			return Answer::None("no answer in time");
		}
	} catch (...) {
		flight->left = true; // with the lock held since `answered` was seen to be false
		throw;
	}
	Settle(*flight, url);
	if (flight->error) {
		std::rethrow_exception(flight->error);
	}
	return flight->answer;
}

bool KeyFetches::Wait(std::unique_lock<std::mutex> &held, const std::string &url, TimePoint deadline,
                      const Check &check) {
	const auto found = running.find(url);
	if (found == running.end()) {
		return true;
	}
	const auto flight = found->second;
	return WaitUntil(held, flight->settled, deadline, check) && HasKeys(flight->answer);
}

} // namespace quack_oauth
