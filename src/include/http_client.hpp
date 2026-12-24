#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace quack_oauth {

// The requests of the validators. An interface, so that they stay pure code that Catch2 tests with fakes; the
// one that sends is CallerHttpClient (http_send.hpp).
class IHttpClient {
public:
	struct Response {
		int status_code = 0;
		std::string body;
	};

	// A response, or the reason why there is none. A response with any status counts as one: callers decide what to
	// do with it. What is no answer about the token at all (the query was interrupted, requests are not allowed) is
	// an exception instead.
	class Answer {
	public:
		Answer() = default;
		Answer(std::nullopt_t) { // NOLINT: allow implicit conversion
		}
		Answer(Response response_p) : response(std::move(response_p)) { // NOLINT: allow implicit conversion
		}
		Answer(std::optional<Response> response_p) : response(std::move(response_p)) { // NOLINT: as above
		}
		static Answer None(std::string reason) {
			Answer out;
			out.reason = std::move(reason);
			return out;
		}
		bool has_value() const { // NOLINT: like std::optional
			return response.has_value();
		}
		explicit operator bool() const {
			return has_value();
		}
		const Response &operator*() const {
			return *response;
		}
		const Response *operator->() const {
			return &*response;
		}
		// For a text; without secrets. Empty with a response, or if nobody knows.
		const std::string &Reason() const {
			return reason;
		}

	private:
		std::optional<Response> response;
		std::string reason;
	};

	// Request shape for `Post`. We keep this struct-based rather than a
	// param-explosion so adding optional headers later doesn't break callers.
	struct PostRequest {
		std::string url;
		std::string body;
		std::string content_type;
		// HTTP Basic credentials. Both empty = no Authorization header.
		// RFC 7662 confidential clients authenticate to the introspection
		// endpoint with `client_id:client_secret` in HTTP Basic.
		std::string basic_user;
		std::string basic_pass;
		// What else must not appear in a log entry or a reason: the token that is checked. basic_pass is known.
		std::vector<std::string> secrets;
	};

	virtual ~IHttpClient() = default;

	virtual Answer Get(std::string_view url) = 0;

	// The default answers nothing, for clients that only read.
	virtual Answer Post(const PostRequest &) {
		return {};
	}

	// Would a Get of this address send a request now? Asked before a caller notes one down, so that its throttles
	// count only what is sent.
	enum class Ready {
		YES,
		RUNNING, // the same request is on its way for somebody else
		REFUSED  // requests are not allowed: Get throws and says why
	};
	virtual Ready ReadyFor(std::string_view) {
		return Ready::YES;
	}
};

// The address for a log entry or a text: the names of its query parameters stay, their values go.
std::string AddressForText(std::string_view url);

} // namespace quack_oauth
