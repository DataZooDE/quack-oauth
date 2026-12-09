#include "test_hooks.hpp"

#ifdef QUACK_OAUTH_TEST_HOOKS

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <map>
#include <mutex>

namespace quack_oauth {
namespace test_hooks {

namespace {

struct Point {
	bool armed = false;
	int barrier = 0;
	int parked = 0;
	uint64_t generation = 0;
};

std::mutex &Mu() {
	static std::mutex mu;
	return mu;
}

std::condition_variable &Cv() {
	static std::condition_variable cv;
	return cv;
}

std::map<std::string, Point> &Points() {
	static std::map<std::string, Point> points;
	return points;
}

} // namespace

void Pause(const char *name) {
	std::unique_lock<std::mutex> lock(Mu());
	auto &point = Points()[name];
	if (!point.armed) {
		return;
	}
	auto generation = point.generation;
	point.parked++;
	if (point.barrier > 0 && point.parked >= point.barrier) {
		point.armed = false;
		point.parked = 0;
		point.generation++;
	}
	Cv().notify_all();
	Cv().wait(lock, [&] { return Points()[name].generation != generation; });
}

void Arm(const std::string &name, int barrier) {
	std::lock_guard<std::mutex> lock(Mu());
	auto &point = Points()[name];
	point.armed = true;
	point.barrier = barrier;
	point.parked = 0;
}

void Release(const std::string &name) {
	std::lock_guard<std::mutex> lock(Mu());
	auto &point = Points()[name];
	point.armed = false;
	point.parked = 0;
	point.generation++;
	Cv().notify_all();
}

bool WaitParked(const std::string &name, int count, int timeout_ms) {
	std::unique_lock<std::mutex> lock(Mu());
	return Cv().wait_for(lock, std::chrono::milliseconds(timeout_ms),
	                     [&] { return Points()[name].parked >= count; });
}

namespace {
std::atomic<bool> parser_walk_disabled {false};
} // namespace

void DisableParserWalk() {
	parser_walk_disabled = true;
}

bool ParserWalkDisabled() {
	return parser_walk_disabled;
}

} // namespace test_hooks
} // namespace quack_oauth

#endif
