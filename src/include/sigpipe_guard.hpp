#pragma once

// A server that drops a TLS connection must not end DuckDB. OpenSSL writes without MSG_NOSIGNAL, so a write to a
// closed connection raises SIGPIPE, which ends every program that does not ignore it: the DuckDB CLI, for one.
// Include after httplib.hpp.

#ifndef _WIN32
#include <cerrno>
#include <csignal>
#include <pthread.h>
#include <sys/socket.h>
#endif

namespace duckdb {

// Holds SIGPIPE back in this thread for as long as it lives: declare it before the client it protects, so that it
// also covers the client's destruction. The thread's signal mask is afterwards as it was; a SIGPIPE that was
// already waiting stays; the process's own handling is not touched. macOS sends the signal to the whole process:
// there NoSigpipe tells the sockets to raise none.
class HoldSigpipe {
public:
#ifdef _WIN32
	HoldSigpipe() = default;
#else
	HoldSigpipe() {
		sigset_t waiting;
		sigemptyset(&waiting);
		sigpending(&waiting);
		was_waiting = sigismember(&waiting, SIGPIPE) == 1;
		sigemptyset(&sigpipe);
		sigaddset(&sigpipe, SIGPIPE);
		pthread_sigmask(SIG_BLOCK, &sigpipe, &before);
	}
	~HoldSigpipe() {
		const auto saved_errno = errno;
		sigset_t waiting;
		sigemptyset(&waiting);
		sigpending(&waiting);
		if (!was_waiting && sigismember(&waiting, SIGPIPE) == 1) {
			int which;
			sigwait(&sigpipe, &which); // ours: taken out before the mask is as it was
		}
		pthread_sigmask(SIG_SETMASK, &before, nullptr);
		errno = saved_errno;
	}

private:
	sigset_t sigpipe, before;
	bool was_waiting;
#endif
	HoldSigpipe(const HoldSigpipe &) = delete;
	HoldSigpipe &operator=(const HoldSigpipe &) = delete;
};

// Call before the client connects. A template: it serves Client and SSLClient alike.
template <class Client>
void NoSigpipe(Client &client) {
#ifdef SO_NOSIGPIPE
	client.set_socket_options([](int sock) {
		int on = 1;
		::setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
	});
#else
	(void)client;
#endif
}

} // namespace duckdb
