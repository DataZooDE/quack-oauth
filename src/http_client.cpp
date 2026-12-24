#include "http_client.hpp"

namespace quack_oauth {

std::string AddressForText(std::string_view url) {
	url = url.substr(0, url.find('#'));
	const auto query = url.find('?');
	std::string out(url.substr(0, query));
	const auto scheme = out.find("://");
	if (scheme != std::string::npos) {
		const auto host = scheme + 3;
		const auto at = out.substr(0, out.find('/', host)).rfind('@');
		if (at != std::string::npos && at >= host) {
			out.replace(host, at - host, "redacted");
		}
	}
	for (auto at = query; at != std::string_view::npos;) {
		const auto end = url.find('&', at + 1);
		const auto part = url.substr(at, end == std::string_view::npos ? end : end - at); // with its separator
		const auto equals = part.find('=');
		out += part.substr(0, equals == std::string_view::npos ? 1 : equals + 1);
		out += "redacted";
		at = end;
	}
	return out;
}

} // namespace quack_oauth
