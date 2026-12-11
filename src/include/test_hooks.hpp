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
// Test-only: switches the I4 parser walk off, so a test can prove the bound-plan guard alone refuses.
void DisableParserWalk();
bool ParserWalkDisabled();

} // namespace test_hooks
} // namespace quack_oauth

#define QUACK_OAUTH_PAUSE(name) ::quack_oauth::test_hooks::Pause(name)

#else

#define QUACK_OAUTH_PAUSE(name) ((void)0)

#endif
