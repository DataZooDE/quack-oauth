// HoldSigpipe: a write to a closed connection must neither end the process nor leave the thread changed.
#include <catch2/catch_test_macros.hpp>

#include "sigpipe_guard.hpp"

#ifndef _WIN32
#include <sys/socket.h>
#include <unistd.h>

namespace {

bool Blocked() {
	sigset_t mask;
	sigemptyset(&mask);
	pthread_sigmask(SIG_BLOCK, nullptr, &mask);
	return sigismember(&mask, SIGPIPE) == 1;
}

bool Pending() {
	sigset_t waiting;
	sigemptyset(&waiting);
	sigpending(&waiting);
	return sigismember(&waiting, SIGPIPE) == 1;
}

// A plain write to a socket whose other end is gone: what OpenSSL does.
void WriteToClosedSocket() {
	int ends[2];
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, ends) == 0);
	close(ends[1]);
	CHECK(write(ends[0], "x", 1) == -1);
	close(ends[0]);
}

} // namespace

TEST_CASE("HoldSigpipe takes its own SIGPIPE out again and restores the mask", "[sigpipe]") {
	REQUIRE_FALSE(Blocked());
	{
		duckdb::HoldSigpipe hold;
		WriteToClosedSocket(); // would end the test run without the guard
	}
	CHECK_FALSE(Blocked());
	CHECK_FALSE(Pending());
}

TEST_CASE("HoldSigpipe leaves a SIGPIPE that was already waiting, and a blocked mask", "[sigpipe]") {
	sigset_t sigpipe, before;
	sigemptyset(&sigpipe);
	sigaddset(&sigpipe, SIGPIPE);
	pthread_sigmask(SIG_BLOCK, &sigpipe, &before);
	pthread_kill(pthread_self(), SIGPIPE);
	{
		duckdb::HoldSigpipe hold;
		WriteToClosedSocket();
	}
	CHECK(Blocked());
	CHECK(Pending());

	int which = 0;
	sigwait(&sigpipe, &which);
	pthread_sigmask(SIG_SETMASK, &before, nullptr);
}
#endif
