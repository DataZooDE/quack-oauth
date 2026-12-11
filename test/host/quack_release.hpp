#pragma once

// quack as erpl-gateway runs it (owner decision P27): DuckDB's signed v2.0.1 release file, LOADed into
// a host that does not link quack. The file must match the SHA-256 compiled in from
// test/host/quack_release.lock (generated quack_release_pins.hpp); DuckDB then checks its signature
// (allow_unsigned_extensions stays off). Test-only; the gateway has its own pin table (I9).

#include <cstdlib>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "duckdb.hpp"
#include "mbedtls_wrapper.hpp"
#include "quack_release_pins.hpp"

namespace quack_oauth_test {

inline std::string Sha256File(const std::string &path) {
	std::ifstream in(path, std::ios::binary);
	if (!in) {
		throw std::runtime_error("cannot read the quack release file '" + path + "'" +
		                         (std::getenv("QUACK_OAUTH_QUACK_EXTENSION") ? std::string()
		                                                                     : " (QUACK_OAUTH_QUACK_EXTENSION is not set)") +
		                         ": run `make quack_release` (scripts/fetch_quack_release.py) or set "
		                         "QUACK_OAUTH_QUACK_EXTENSION to the file");
	}
	duckdb_mbedtls::MbedTlsWrapper::SHA256State state;
	std::vector<char> buf(1 << 20);
	while (in) {
		in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
		auto n = in.gcount();
		if (n > 0) {
			state.AddBytes(reinterpret_cast<duckdb::const_data_ptr_t>(buf.data()), static_cast<duckdb::idx_t>(n));
		}
	}
	static const char *digits = "0123456789abcdef";
	std::string out;
	for (unsigned char c : state.Finalize()) {
		out.push_back(digits[c >> 4]);
		out.push_back(digits[c & 0xF]);
	}
	return out;
}

inline const char *QuackPin(const std::string &platform) {
	for (auto &pin : QUACK_RELEASE_PINS) {
		if (platform == pin.platform) {
			return pin.sha256;
		}
	}
	return nullptr;
}

#ifndef QUACK_OAUTH_SOURCE_ROOT
#define QUACK_OAUTH_SOURCE_ROOT "."
#endif

// The path from --quack-extension, else $QUACK_OAUTH_QUACK_EXTENSION, else where
// scripts/fetch_quack_release.py puts the file for this platform:
// <repo>/build/quack_release/<DuckDB::Platform()>/quack.duckdb_extension.
inline std::string DefaultQuackPath() {
	auto env = std::getenv("QUACK_OAUTH_QUACK_EXTENSION");
	if (env && *env) {
		return std::string(env);
	}
	return std::string(QUACK_OAUTH_SOURCE_ROOT) + "/build/quack_release/" + duckdb::DuckDB::Platform() +
	       "/quack.duckdb_extension";
}

// Verifies the file against its pin, then LOADs it. Throws on any mismatch or LOAD error.
inline void LoadPinnedQuack(duckdb::Connection &con, const std::string &path) {
	auto platform = duckdb::DuckDB::Platform();
	auto pin = QuackPin(platform);
	if (!pin) {
		throw std::runtime_error("no quack release pin for platform " + platform);
	}
	auto got = Sha256File(path);
	if (got != pin) {
		throw std::runtime_error("quack release file " + path + " does not match its pin (sha256 " + got + ")");
	}
	auto escaped = path;
	for (size_t pos = 0; (pos = escaped.find('\'', pos)) != std::string::npos; pos += 2) {
		escaped.insert(pos, "'");
	}
	auto result = con.Query("LOAD '" + escaped + "'");
	if (result->HasError()) {
		throw std::runtime_error("LOAD quack failed: " + result->GetError());
	}
}

} // namespace quack_oauth_test
