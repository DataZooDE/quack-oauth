#pragma once

// Pause points for deterministic race tests (revoke vs PREPARE, sweep during authn, concurrent
// connects at the cap). They exist only when QUACK_OAUTH_TEST_HOOKS is defined, which only the
// test host build does (test/host/CMakeLists.txt). Shipped artifacts compile every
// QUACK_OAUTH_PAUSE to nothing.

#ifdef QUACK_OAUTH_TEST_HOOKS

#include <string>

namespace quack_oauth {
namespace test_hooks {

// Blocks the calling thread while `name` is armed.
void Pause(const char *name);
// Arms `name`. With barrier > 0 the point releases itself once that many threads are parked.
void Arm(const std::string &name, int barrier);
// Releases every thread parked at `name` and disarms it.
void Release(const std::string &name);
// Waits until at least `count` threads are parked at `name`. False on timeout.
bool WaitParked(const std::string &name, int count, int timeout_ms);
// Fail points: once armed, the next FailPoint(name) throws std::runtime_error("test fail point: <name>")
// and disarms (start exception-safety tests).
void ArmFailure(const std::string &name);
void FailPoint(const char *name);
// Event counters (e.g. how often a lock is taken on a hot path).
void Count(const char *name);
long long Counted(const std::string &name);
// Test-only: switches the I4 parser walk off, so a test can prove the bound-plan guard alone refuses.
void DisableParserWalk();
bool ParserWalkDisabled();

} // namespace test_hooks
} // namespace quack_oauth

#define QUACK_OAUTH_PAUSE(name)      ::quack_oauth::test_hooks::Pause(name)
#define QUACK_OAUTH_FAIL_POINT(name) ::quack_oauth::test_hooks::FailPoint(name)
#define QUACK_OAUTH_COUNT(name)      ::quack_oauth::test_hooks::Count(name)

#else

#define QUACK_OAUTH_PAUSE(name)      ((void)0)
#define QUACK_OAUTH_FAIL_POINT(name) ((void)0)
#define QUACK_OAUTH_COUNT(name)      ((void)0)

#endif
