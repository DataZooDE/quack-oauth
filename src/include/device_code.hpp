#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "http_client.hpp"

namespace quack_oauth {

// RFC 8628 §3.2 device authorization response.
struct DeviceAuthorizationResponse {
	std::string device_code;
	std::string user_code;
	std::string verification_uri;
	std::string verification_uri_complete; // optional per RFC; many IdPs include
	std::int64_t expires_in = 0;
	std::int64_t interval = 5; // default per RFC 8628 §3.2
};

// Parse the JSON body of a device-authorization response (RFC 8628 §3.2).
// Returns nullopt on malformed input or missing required fields
// (`device_code`, `user_code`, `verification_uri`).
std::optional<DeviceAuthorizationResponse> ParseDeviceAuthorizationResponse(std::string_view json);

// The request for a device code.
IHttpClient::PostRequest DeviceAuthorizationRequest(const std::string &endpoint, const std::string &client_id,
                                                    const std::string &client_secret, const std::string &scope);

// How long to wait before the next poll, in seconds: what the site asks for, at most 60.
class PollPauses {
public:
	explicit PollPauses(std::int64_t interval);
	std::int64_t Next() const;
	void SlowDown(); // RFC 8628 §3.5: five seconds more, from now on
	void NoAnswer(); // the same paragraph: wait longer after each one, for instance twice as long
	void Answered();

private:
	std::int64_t interval;
	std::int64_t extra = 1; // factor
};

// How long to poll, in seconds: `expires_in`, or ten minutes if the site did not say.
std::int64_t PollingTime(std::int64_t expires_in);

// Text of a site for the terminal, without control characters: they could change what the user sees.
std::string TerminalText(const std::string &text);

} // namespace quack_oauth
