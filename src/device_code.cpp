#include "device_code.hpp"

#include <algorithm>
#include <sstream>
#include <string>

#ifndef PICOJSON_USE_INT64
#define PICOJSON_USE_INT64
#endif
#include <picojson/picojson.h>

namespace quack_oauth {

static std::string UrlEncode(std::string_view in) {
	std::ostringstream out;
	for (unsigned char c : in) {
		if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
		    c == '.' || c == '~') {
			out << static_cast<char>(c);
		} else {
			out << '%';
			static constexpr char kHex[] = "0123456789ABCDEF";
			out << kHex[(c >> 4) & 0x0F];
			out << kHex[c & 0x0F];
		}
	}
	return out.str();
}

static const std::string *AsString(const picojson::object &obj, const std::string &key) {
	const auto it = obj.find(key);
	if (it == obj.end() || !it->second.is<std::string>()) {
		return nullptr;
	}
	return &it->second.get<std::string>();
}

static std::int64_t AsInt(const picojson::object &obj, const std::string &key, std::int64_t fallback) {
	const auto it = obj.find(key);
	if (it == obj.end())
		return fallback;
	if (it->second.is<std::int64_t>())
		return it->second.get<std::int64_t>();
	if (it->second.is<double>())
		return static_cast<std::int64_t>(it->second.get<double>());
	return fallback;
}

std::optional<DeviceAuthorizationResponse> ParseDeviceAuthorizationResponse(std::string_view json) {
	if (json.empty())
		return std::nullopt;
	picojson::value root;
	std::string err;
	picojson::parse(root, json.begin(), json.end(), &err);
	if (!err.empty() || !root.is<picojson::object>())
		return std::nullopt;
	const auto &obj = root.get<picojson::object>();

	const auto *device_code = AsString(obj, "device_code");
	const auto *user_code = AsString(obj, "user_code");
	const auto *verification_uri = AsString(obj, "verification_uri");
	if (!device_code || !user_code || !verification_uri) {
		return std::nullopt;
	}

	DeviceAuthorizationResponse out;
	out.device_code = *device_code;
	out.user_code = *user_code;
	out.verification_uri = *verification_uri;
	if (const auto *s = AsString(obj, "verification_uri_complete")) {
		out.verification_uri_complete = *s;
	}
	out.expires_in = AsInt(obj, "expires_in", 0);
	out.interval = AsInt(obj, "interval", 5);
	return out;
}

IHttpClient::PostRequest DeviceAuthorizationRequest(const std::string &endpoint, const std::string &client_id,
                                                    const std::string &client_secret, const std::string &scope) {
	IHttpClient::PostRequest request;
	request.url = endpoint;
	request.content_type = "application/x-www-form-urlencoded";
	request.body = "client_id=" + UrlEncode(client_id);
	if (!scope.empty()) {
		request.body += "&scope=" + UrlEncode(scope);
	}
	if (!client_secret.empty()) {
		request.basic_user = client_id;
		request.basic_pass = client_secret;
	}
	return request;
}

static constexpr std::int64_t MAX_PAUSE = 60;

PollPauses::PollPauses(std::int64_t interval_p) : interval(interval_p > 0 ? std::min(interval_p, MAX_PAUSE) : 5) {
}

std::int64_t PollPauses::Next() const {
	return std::min(interval * extra, MAX_PAUSE);
}

void PollPauses::SlowDown() {
	Answered();
	interval = std::min(interval + 5, MAX_PAUSE);
}

void PollPauses::NoAnswer() {
	extra = std::min(extra * 2, MAX_PAUSE);
}

void PollPauses::Answered() {
	extra = 1;
}

std::int64_t PollingTime(std::int64_t expires_in) {
	return expires_in > 0 ? std::min<std::int64_t>(expires_in, 86400) : 600;
}

std::string TerminalText(const std::string &text) {
	std::string out;
	for (std::size_t i = 0; i < text.size(); i++) {
		const auto c = static_cast<unsigned char>(text[i]);
		const auto next = i + 1 < text.size() ? static_cast<unsigned char>(text[i + 1]) : 0;
		if (c == 0xC2 && next >= 0x80 && next < 0xA0) { // C1 controls in UTF-8
			i++;
		} else if (c >= 0x20 && c != 0x7F) {
			out += text[i];
		}
	}
	return out;
}

} // namespace quack_oauth
