#pragma once

#include <chrono>

#include "http_client.hpp"

namespace duckdb {

// Concrete `IHttpClient` for the native extension target, backed by
// `duckdb/third_party/httplib` (the `duckdb_httplib_openssl` namespace).
//
// This class is intentionally NOT part of `PURE_SOURCES` -- it has DuckDB
// and OpenSSL transitive includes, so it is not compiled into the Catch2
// unit-test binary. The Catch2 layer exercises `Validator` via the
// `FakeHttpClient` test double in `test/cpp/test_validator.cpp`.
class DuckdbHttpClient : public quack_oauth::IHttpClient {
public:
	DuckdbHttpClient() = default;
	// Connect and read timeouts (also the write timeout); the defaults are 5 s and 10 s.
	// `total_timeout` (0: none) bounds the whole request (httplib's max timeout), not each socket
	// operation: an endpoint that trickles bytes cannot hold it longer.
	DuckdbHttpClient(std::chrono::milliseconds connect_timeout_p, std::chrono::milliseconds read_timeout_p,
	                 std::chrono::milliseconds total_timeout_p = std::chrono::milliseconds(0))
	    : connect_timeout(connect_timeout_p), read_timeout(read_timeout_p), total_timeout(total_timeout_p) {
	}
	~DuckdbHttpClient() override = default;

	std::optional<Response> Get(std::string_view url) override;
	std::optional<Response> Post(const PostRequest &req) override;

private:
	std::chrono::milliseconds connect_timeout {5000};
	std::chrono::milliseconds read_timeout {10000};
	std::chrono::milliseconds total_timeout {0};
};

} // namespace duckdb
