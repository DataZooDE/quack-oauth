#pragma once

// The one place that sends a request (docs/design/datazoo-http-move.md): when it is repeated, when it stops, whether it
// is allowed and where it is logged. Native builds only.

#include <atomic>
#include <chrono>
#include <memory>
#include <string>
#include <vector>

#include "duckdb/common/string.hpp"

#include "datazoo/http/exchange.hpp"
#include "datazoo/http/httplib_transport.hpp"
#include "datazoo/http/redactor.hpp"

#include "http_client.hpp"

namespace duckdb {

class ClientContext;
class DatabaseInstance;

// What a whole call may take, with its repeats and pauses.
static constexpr std::chrono::seconds REQUEST_TIME_LIMIT {20};

// For whom a request is sent.
class Caller {
public:
	virtual ~Caller() = default;
	// Throws a PermissionException that begins with `who` if this caller may not send.
	virtual void RequireAccess(const string &who) const = 0;
	// For one request that begins now.
	virtual datazoo::http::Canceller Stops() const = 0;
	// Asked after a request ended because of Stops().stopped: throws if that is an error of the caller's own.
	virtual void ThrowIfStopped() const = 0;
	virtual void Log(const datazoo::http::Redactor &redactor, const datazoo::http::Request &request,
	                 const datazoo::http::Attempt &attempt) const = 0;
	bool MayAccess() const;
};

// A running query, on its own thread: ends with Ctrl-C and max_execution_time, which are an InterruptException.
class QueryCaller : public Caller {
public:
	explicit QueryCaller(ClientContext &context, std::chrono::milliseconds limit = REQUEST_TIME_LIMIT);
	void RequireAccess(const string &who) const override;
	datazoo::http::Canceller Stops() const override;
	void ThrowIfStopped() const override;
	void Log(const datazoo::http::Redactor &redactor, const datazoo::http::Request &request,
	         const datazoo::http::Attempt &attempt) const override;

private:
	ClientContext &context;
	std::chrono::milliseconds limit;
};

// What enable_external_access = false means for a HostCaller.
enum class HostAccess {
	BY_SETTING,     // refused
	ALLOWED_BY_HOST // allowed: the C++ host fixed the address before it began to serve, SQL cannot choose it
};

// Code without a query: a thread of the host program, or a request that serves several sessions. Has no ClientContext
// and must never get one. The database must stay open as long as this is used.
class HostCaller : public Caller {
public:
	// `stop`: may be null; a request that it ends has no answer.
	HostCaller(DatabaseInstance &db, datazoo::http::TimePoint deadline, HostAccess access,
	           const std::atomic<bool> *stop = nullptr);
	void RequireAccess(const string &who) const override;
	datazoo::http::Canceller Stops() const override;
	void ThrowIfStopped() const override;
	void Log(const datazoo::http::Redactor &redactor, const datazoo::http::Request &request,
	         const datazoo::http::Attempt &attempt) const override;

private:
	DatabaseInstance &db;
	datazoo::http::TimePoint deadline;
	HostAccess access;
	const std::atomic<bool> *stop;
};

// How a request is sent. The defaults are those of a check: it reads, and one repeat may follow after a second.
struct SendOptions {
	SendOptions();
	datazoo::http::Repeat repeat = datazoo::http::Repeat::SAFE;
	int max_retries = 1;
	std::chrono::milliseconds first_delay {1000};
	// Time-outs, a pinned certificate and so on. User agent and trusted certificates are filled in, if they are empty.
	datazoo::http::TransportConfig transport;
};

// What an exchange with one site needs; also for the token requests of datazoo::oauth2 (TokenAccess).
struct Way {
	std::shared_ptr<datazoo::http::Transport> transport;
	std::shared_ptr<datazoo::http::ConnectionPool> pool;
	datazoo::http::SharedGovernor *governor = nullptr;
	datazoo::http::Policy policy;
	datazoo::http::Canceller canceller;

	datazoo::http::ExchangeParts Parts() const;
};

// Checks that the caller may send. `caller` and `redactor` must outlive the way. Throws std::invalid_argument for
// certificates that cannot be used.
Way OpenWay(const Caller &caller, const datazoo::http::Origin &origin, const SendOptions &options,
            const datazoo::http::Redactor &redactor);

// The address of a request; throws an InvalidInputException, without the address, if there is no sending to it.
datazoo::http::Url ParseAddress(std::string_view url);

// Throws what Send() would throw before it sends.
void RequireRequest(const Caller &caller, std::string_view url);

// Sends a GET (`request.url` only) or a POST. Any status is an answer. Without an answer the reason is free of secrets.
// Throws a PermissionException if the caller may not send, an InvalidInputException for an address that cannot be used,
// and what Caller::ThrowIfStopped throws. No lock may be held that others need.
quack_oauth::IHttpClient::Answer Send(const Caller &caller, const string &method,
                                      const quack_oauth::IHttpClient::PostRequest &request,
                                      const SendOptions &options = SendOptions());

// Send() for the validators.
class CallerHttpClient : public quack_oauth::IHttpClient {
public:
	explicit CallerHttpClient(const Caller &caller, SendOptions options = SendOptions());
	Answer Get(std::string_view url) override;
	Answer Post(const PostRequest &request) override;
	Ready ReadyFor(std::string_view url) override;

private:
	const Caller &caller;
	SendOptions options;
};

} // namespace duckdb
