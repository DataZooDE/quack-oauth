#include "http_send.hpp"

#include <cstdlib>
#include <map>
#include <mutex>
#include <stdexcept>
#ifndef _WIN32
#include <pthread.h>
#endif

#include <openssl/bio.h>
#include <openssl/err.h>

#include "duckdb/common/exception.hpp"
#include "duckdb/logging/logger.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/database.hpp"

#include "datazoo/http_duckdb/query.hpp"
#include "datazoo/oauth2/provider.hpp"

#include "quack_oauth_banner.hpp"

namespace duckdb {

namespace http = datazoo::http;

namespace {

constexpr size_t MAX_ANSWER_BYTES = size_t(1) << 20;
constexpr std::chrono::minutes TRANSPORT_AGE {5}; // a changed system trust store is noticed then
constexpr size_t MAX_TRANSPORTS = 16;

// What the requests of this process share: transports with their open connections.
class Wire {
public:
	// Never destroyed: OpenSSL may be gone before static destructors run. A forked child gets its own, because it must
	// neither use the parent's connections nor wait for a lock that another thread held at that moment.
	static Wire &Get() {
		static std::atomic<Wire *> wire {nullptr};
		static std::once_flag once;
		std::call_once(once, [] {
			wire = new Wire();
#ifndef _WIN32
			pthread_atfork(nullptr, nullptr, [] { wire = new Wire(); });
#endif
		});
		return *wire.load();
	}

	http::SharedGovernor governor; // nobody asks it: every request is at_once

	// A pool of its own for each: a connection keeps the time-outs it was opened with.
	void TransportOf(const http::TransportConfig &config, Way &way) {
		string key;
		for (const auto &part : {std::to_string(config.connect_timeout.count()),
		                         std::to_string(config.read_timeout.count()), std::to_string(config.verify_server),
		                         config.user_agent, config.pinned_cert_pem.value_or(""), config.ca_pem}) {
			key += std::to_string(part.size()) + ":" + part;
		}
		const auto now = std::chrono::steady_clock::now();
		std::lock_guard<std::mutex> guard(lock);
		auto oldest = transports.end();
		for (auto it = transports.begin(); it != transports.end();) {
			if (now - it->second.made > TRANSPORT_AGE) {
				it = transports.erase(it);
				continue;
			}
			if (oldest == transports.end() || it->second.made < oldest->second.made) {
				oldest = it;
			}
			++it;
		}
		auto found = transports.find(key);
		if (found == transports.end()) {
			http::ConnectionPool::Limits limits;
			limits.idle_time = std::chrono::minutes(3);
			Entry entry {std::make_shared<http::HttplibTransport>(config),
			             std::make_shared<http::ConnectionPool>(limits), now};
			if (transports.size() >= MAX_TRANSPORTS) {
				transports.erase(oldest);
			}
			found = transports.emplace(key, std::move(entry)).first;
		}
		way.transport = found->second.transport;
		way.pool = found->second.pool;
	}

private:
	struct Entry {
		std::shared_ptr<http::Transport> transport;
		std::shared_ptr<http::ConnectionPool> pool;
		http::TimePoint made;
	};
	std::mutex lock;
	std::map<string, Entry> transports;
};

// The certificates of SSL_CERT_FILE, or empty for the system's. Not on Windows, where the system's store is used.
string TrustedCertificates() {
	string pem;
#ifndef _WIN32
	const auto *path = std::getenv("SSL_CERT_FILE");
	if (!path || !*path) {
		return pem;
	}
	std::unique_ptr<BIO, decltype(&BIO_free)> file(BIO_new_file(path, "rb"), BIO_free);
	char buffer[16384];
	for (int n; file && (n = BIO_read(file.get(), buffer, sizeof(buffer))) > 0;) {
		pem.append(buffer, static_cast<size_t>(n));
	}
	ERR_clear_error();
	if (pem.empty()) {
		throw std::invalid_argument("the file that SSL_CERT_FILE names cannot be read");
	}
#endif
	return pem;
}

// Any 5xx may have a better answer a moment later; a 429 always has.
http::Judgement Judge(const http::Attempt &answered) {
	const auto status = answered.response.status;
	return {status == 429                    ? http::Verdict::REFUSED
	        : status >= 500 && status <= 599 ? http::Verdict::FAILED
	                                         : http::Verdict::FINAL,
	        false};
}

// HTTP Basic, for one origin only.
class BasicLogin : public http::Authenticator {
public:
	BasicLogin(http::Origin origin_p, string pair_p) : origin(std::move(origin_p)), pair(std::move(pair_p)) {
	}
	const http::Origin &For() const override {
		return origin;
	}
	std::string Authorization(const std::string &, const http::Canceller &) override {
		return "Basic " + pair;
	}
	std::string Identity() const override {
		datazoo::oauth2::LoginParts parts;
		parts.provider = "basic";
		parts.login = pair;
		return LoginIdentity(parts);
	}

private:
	http::Origin origin;
	string pair; // base64
};

} // namespace

// ----------------------------------------------------------------------

bool Caller::MayAccess() const {
	try {
		RequireAccess("");
	} catch (...) { // by type a loadable extension on macOS cannot catch it
		return false;
	}
	return true;
}

QueryCaller::QueryCaller(ClientContext &context_p, std::chrono::milliseconds limit_p)
    : context(context_p), limit(limit_p) {
}

void QueryCaller::RequireAccess(const string &who) const {
	http::RequireExternalAccess(context, who);
}

http::Canceller QueryCaller::Stops() const {
	auto canceller = http::QueryCanceller(context).Get();
	canceller.deadline = std::chrono::steady_clock::now() + limit;
	return canceller;
}

void QueryCaller::ThrowIfStopped() const {
	http::QueryCanceller(context).Check();
	throw InterruptException(); // it was stopped, whatever the context says by now
}

void QueryCaller::Log(const http::Redactor &redactor, const http::Request &request,
                      const http::Attempt &attempt) const {
	http::LogAttempt(Logger::Get(context), &redactor, request, attempt);
}

HostCaller::HostCaller(DatabaseInstance &db_p, http::TimePoint deadline_p, HostAccess access_p,
                       const std::atomic<bool> *stop_p)
    : db(db_p), deadline(deadline_p), access(access_p), stop(stop_p) {
}

void HostCaller::RequireAccess(const string &who) const {
	if (access == HostAccess::BY_SETTING) {
		http::RequireExternalAccess(db, who);
	}
}

http::Canceller HostCaller::Stops() const {
	http::Canceller canceller;
	canceller.deadline = deadline;
	if (stop) {
		canceller.stopped = [flag = stop] {
			return flag->load();
		};
	}
	return canceller;
}

void HostCaller::ThrowIfStopped() const {
}

void HostCaller::Log(const http::Redactor &redactor, const http::Request &request, const http::Attempt &attempt) const {
	http::LogAttempt(db, &redactor, request, attempt);
}

// ----------------------------------------------------------------------

SendOptions::SendOptions() {
	transport.connect_timeout = std::chrono::seconds(5);
	transport.read_timeout = std::chrono::seconds(10);
	transport.user_agent.clear();
}

http::ExchangeParts Way::Parts() const {
	return {*transport, *pool, *governor, http::Clock::System()};
}

static void RequireAccessTo(const Caller &caller, const http::Origin &origin) {
	caller.RequireAccess("quack_oauth: " + origin.host + " cannot be reached");
}

Way OpenWay(const Caller &caller, const http::Origin &origin, const SendOptions &options,
            const http::Redactor &redactor) {
	RequireAccessTo(caller, origin);
	auto config = options.transport;
	if (config.user_agent.empty()) {
		config.user_agent = string("quack-oauth/") + QUACK_OAUTH_BANNER.version;
	}
	if (origin.Secure() && config.ca_pem.empty() && !config.pinned_cert_pem) {
		config.ca_pem = TrustedCertificates();
	}
	Way way;
	Wire::Get().TransportOf(config, way);
	way.governor = &Wire::Get().governor;
	way.policy.max_retries = options.max_retries;
	way.policy.first_delay = options.first_delay;
	way.policy.longest_retry_after = std::chrono::hours(24); // not cut: one after the deadline is a failure at once
	way.policy.at_once = true; // a client with bad tokens must not delay the logins of the others
	way.policy.judge = Judge;
	way.policy.observe = [&caller, &redactor](const http::Request &request, const http::Attempt &attempt) {
		caller.Log(redactor, request, attempt);
	};
	way.canceller = caller.Stops();
	return way;
}

http::Url ParseAddress(std::string_view url) {
	try {
		return http::ParseUrl(string(url));
	} catch (const std::invalid_argument &error) {
		throw InvalidInputException("quack_oauth: a configured address cannot be used: %s", error.what());
	}
}

void RequireRequest(const Caller &caller, std::string_view url) {
	RequireAccessTo(caller, ParseAddress(url).origin);
}

quack_oauth::IHttpClient::Answer Send(const Caller &caller, const string &method,
                                      const quack_oauth::IHttpClient::PostRequest &request,
                                      const SendOptions &options) {
	using Answer = quack_oauth::IHttpClient::Answer;
	const auto url = ParseAddress(request.url);

	http::Redactor redactor; // of this request only: tokens of users are not kept
	for (const auto &secret : request.secrets) {
		redactor.Add(secret);
	}
	const auto pair = http::Base64Encode(request.basic_user + ":" + request.basic_pass);
	redactor.Add(request.basic_pass);
	redactor.Add(pair);

	auto message = http::Request::Make(method, url);
	message.headers = {{"Accept", "*/*"}, {"Accept-Encoding", "identity"}};
	message.body = request.body;
	message.content_type = request.content_type;
	message.repeat = options.repeat;
	message.max_body_bytes = MAX_ANSWER_BYTES;

	Way way;
	try {
		way = OpenWay(caller, url.origin, options, redactor);
	} catch (const std::invalid_argument &error) {
		return Answer::None(redactor.Redact(error.what()));
	}
	BasicLogin login(url.origin, pair);
	http::Outcome outcome;
	try {
		outcome = http::Exchange(way.Parts(), std::move(message), way.canceller, way.policy,
		                         request.basic_user.empty() ? nullptr : &login)
		              .Run();
	} catch (const std::invalid_argument &error) {
		throw InvalidInputException("quack_oauth: a configured address cannot be used: %s",
		                            redactor.Redact(error.what()));
	}
	auto &attempt = outcome.attempt;
	if (attempt.failure == http::Failure::CANCELLED) {
		caller.ThrowIfStopped();
	}
	if (!attempt.Answered()) {
		return Answer::None(redactor.Redact(attempt.error));
	}
	return quack_oauth::IHttpClient::Response {attempt.response.status, std::move(attempt.response.body)};
}

// ----------------------------------------------------------------------

CallerHttpClient::CallerHttpClient(const Caller &caller_p, SendOptions options_p)
    : caller(caller_p), options(std::move(options_p)) {
}

quack_oauth::IHttpClient::Answer CallerHttpClient::Get(std::string_view url) {
	PostRequest request;
	request.url = string(url);
	return Send(caller, "GET", request, options);
}

quack_oauth::IHttpClient::Answer CallerHttpClient::Post(const PostRequest &request) {
	return Send(caller, "POST", request, options);
}

quack_oauth::IHttpClient::Ready CallerHttpClient::ReadyFor(std::string_view) {
	return caller.MayAccess() ? Ready::YES : Ready::REFUSED;
}

} // namespace duckdb
