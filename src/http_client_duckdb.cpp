#include "http_client_duckdb.hpp"

#include <chrono>
#include <string>

#define CPPHTTPLIB_OPENSSL_SUPPORT
#include "httplib.hpp"
#include "sigpipe_guard.hpp"

namespace duckdb {

// Minimal URL splitter: scheme, host, port, path-and-query. We don't need a
// full RFC 3986 parser -- JWKS / introspection URLs are well-known shapes.
struct UrlParts {
	string scheme;
	string host;
	int port = -1;
	string path; // includes the leading '/' and any query string
};

static bool ParseUrl(std::string_view url, UrlParts &out) {
	const auto scheme_end = url.find("://");
	if (scheme_end == std::string_view::npos) {
		return false;
	}
	out.scheme = string(url.substr(0, scheme_end));
	const auto rest_off = scheme_end + 3;
	const auto path_off = url.find('/', rest_off);

	const auto host_part =
	    (path_off == std::string_view::npos) ? url.substr(rest_off) : url.substr(rest_off, path_off - rest_off);
	out.path = (path_off == std::string_view::npos) ? string("/") : string(url.substr(path_off));

	const auto colon = host_part.rfind(':');
	if (colon == std::string_view::npos) {
		out.host = string(host_part);
		out.port = (out.scheme == "https") ? 443 : 80;
	} else {
		out.host = string(host_part.substr(0, colon));
		try {
			out.port = std::stoi(string(host_part.substr(colon + 1)));
		} catch (...) {
			return false;
		}
	}
	return !out.host.empty();
}

// httplib's total request timeout (set_max_timeout) exists from cpp-httplib 0.16 on (DuckDB 1.5+); an
// older bundled httplib has none, and only the per-operation timeouts apply there.
template <typename Client>
static auto SetMaxTimeout(Client &client, std::chrono::milliseconds total, int)
    -> decltype(client.set_max_timeout(total), void()) {
	client.set_max_timeout(total);
}
template <typename Client>
static void SetMaxTimeout(Client &, std::chrono::milliseconds, long) {
}

template <typename Client>
static std::optional<quack_oauth::IHttpClient::Response> DoGet(Client &client, const string &path,
                                                               std::chrono::milliseconds connect_timeout,
                                                               std::chrono::milliseconds read_timeout,
                                                               std::chrono::milliseconds total_timeout) {
	client.set_connection_timeout(connect_timeout);
	client.set_read_timeout(read_timeout);
	client.set_write_timeout(read_timeout);
	if (total_timeout.count() > 0) {
		SetMaxTimeout(client, total_timeout, 0);
	}
	auto result = client.Get(path.c_str());
	if (!result) {
		return std::nullopt;
	}
	quack_oauth::IHttpClient::Response out;
	out.status_code = result->status;
	out.body = std::move(result->body);
	return out;
}

template <typename Client>
static std::optional<quack_oauth::IHttpClient::Response> DoPost(Client &client, const string &path,
                                                                const quack_oauth::IHttpClient::PostRequest &req,
                                                                std::chrono::milliseconds connect_timeout,
                                                                std::chrono::milliseconds read_timeout) {
	client.set_connection_timeout(connect_timeout);
	client.set_read_timeout(read_timeout);
	client.set_write_timeout(read_timeout);
	if (!req.basic_user.empty()) {
		client.set_basic_auth(req.basic_user, req.basic_pass);
	}
	auto result = client.Post(path.c_str(), req.body, req.content_type.c_str());
	if (!result) {
		return std::nullopt;
	}
	quack_oauth::IHttpClient::Response out;
	out.status_code = result->status;
	out.body = std::move(result->body);
	return out;
}

std::optional<quack_oauth::IHttpClient::Response> DuckdbHttpClient::Get(std::string_view url) {
	UrlParts u;
	if (!ParseUrl(url, u)) {
		return std::nullopt;
	}
	HoldSigpipe hold; // before the client, so that it outlives it
	if (u.scheme == "https") {
		duckdb_httplib_openssl::SSLClient client(u.host, u.port);
		client.enable_server_certificate_verification(true);
		NoSigpipe(client);
		return DoGet(client, u.path, connect_timeout, read_timeout, total_timeout);
	}
	if (u.scheme == "http") {
		duckdb_httplib_openssl::Client client(u.host, u.port);
		NoSigpipe(client);
		return DoGet(client, u.path, connect_timeout, read_timeout, total_timeout);
	}
	return std::nullopt;
}

std::optional<quack_oauth::IHttpClient::Response>
DuckdbHttpClient::Post(const quack_oauth::IHttpClient::PostRequest &req) {
	UrlParts u;
	if (!ParseUrl(req.url, u)) {
		return std::nullopt;
	}
	HoldSigpipe hold; // before the client, so that it outlives it
	if (u.scheme == "https") {
		duckdb_httplib_openssl::SSLClient client(u.host, u.port);
		client.enable_server_certificate_verification(true);
		NoSigpipe(client);
		return DoPost(client, u.path, req, connect_timeout, read_timeout);
	}
	if (u.scheme == "http") {
		duckdb_httplib_openssl::Client client(u.host, u.port);
		NoSigpipe(client);
		return DoPost(client, u.path, req, connect_timeout, read_timeout);
	}
	return std::nullopt;
}

} // namespace duckdb
