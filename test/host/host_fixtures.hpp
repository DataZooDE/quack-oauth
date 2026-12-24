#pragma once

// What the tests of a real host share: a database with the pinned quack, an identity provider on loopback with real
// RSA-2048 JWTs, and messages to quack's own port. Test-only. Needs CPPHTTPLIB_OPENSSL_SUPPORT.

#include "catch.hpp"

#include <atomic>
#include <chrono>
#include <functional>
#include <string>
#include <thread>
#include <vector>

#include <jwt-cpp/traits/kazuho-picojson/defaults.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include "duckdb.hpp"
#include "httplib.hpp"

#include "quack_oauth_host.hpp"
#include "quack_oauth_wire.hpp"
#include "quack_release.hpp"

namespace quack_oauth_test {

using namespace duckdb;
namespace host_http = duckdb_httplib_openssl;

using TraitsT = jwt::traits::kazuho_picojson;

inline unique_ptr<DuckDB> OpenDb() {
	DBConfig config;
	config.SetOptionByName("autoinstall_known_extensions", Value::BOOLEAN(false));
	config.SetOptionByName("autoload_known_extensions", Value::BOOLEAN(false));
	auto db = make_uniq<DuckDB>(nullptr, &config);
	Connection loader(*db);
	LoadPinnedQuack(loader, DefaultQuackPath());
	return db;
}

inline idx_t QuackServers(DuckDB &db) {
	Connection con(db);
	MarkGatewayHostContext(*con.context);
	auto r = con.Query("SELECT count(*) FROM quack_server_list()");
	REQUIRE_FALSE(r->HasError());
	auto chunk = r->Fetch();
	REQUIRE(chunk);
	return chunk->GetValue(0, 0).GetValue<idx_t>();
}

inline std::pair<string, int> ParseHostPort(const string &listen_uri) {
	// quack:localhost:12345 or quack://localhost:12345
	auto first = listen_uri.find(':');
	auto last = listen_uri.rfind(':');
	REQUIRE(first != string::npos);
	REQUIRE(last > first);
	string host = listen_uri.substr(first + 1, last - first - 1);
	if (host.rfind("//", 0) == 0) {
		host = host.substr(2);
	}
	if (host == "0.0.0.0") {
		host = "127.0.0.1";
	}
	int port = std::stoi(listen_uri.substr(last + 1));
	return {host, port};
}

inline quack_oauth::wire::Response PostWire(const string &listen_uri, const string &body, bool tls = false) {
	auto hp = ParseHostPort(listen_uri);
	host_http::Client client((tls ? "https://" : "http://") + hp.first + ":" + std::to_string(hp.second));
	client.enable_server_certificate_verification(false);
	client.set_connection_timeout(5, 0);
	client.set_read_timeout(10, 0);
	auto res = client.Post("/quack", body.data(), body.size(), "application/vnd.duckdb");
	INFO("listen_uri=" << listen_uri << " host=" << hp.first << " port=" << hp.second
	                   << " err=" << (res ? "none" : host_http::to_string(res.error())));
	REQUIRE(res);
	REQUIRE(res->status == 200);
	return quack_oauth::wire::DecodeResponse(res->body);
}

// What a quack client sends first, with `token` as its login.
inline quack_oauth::wire::Response Connect(const string &listen_uri, const string &token, bool tls = false) {
	return PostWire(listen_uri,
	                quack_oauth::wire::EncodeConnectionRequest(token, DuckDB::LibraryVersion(), DuckDB::Platform(),
	                                                           "test-client", 60),
	                tls);
}

inline string B64UrlNoPad(const string &raw) {
	auto s = jwt::base::encode<jwt::alphabet::base64url>(raw);
	while (s.size() >= 3 && s.substr(s.size() - 3) == "%3d") {
		s.resize(s.size() - 3);
	}
	while (!s.empty() && s.back() == '=') {
		s.pop_back();
	}
	return s;
}

struct RsaTestKey {
	string priv_pem;
	string kid = "mesh-m2-key-1";
	string jwks_json;
};

inline const RsaTestKey &TestRsaKey() {
	static const RsaTestKey k = [] {
		EVP_PKEY *pkey = EVP_RSA_gen(2048);
		REQUIRE(pkey != nullptr);
		BIO *bio = BIO_new(BIO_s_mem());
		PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
		char *data = nullptr;
		long len = BIO_get_mem_data(bio, &data);
		RsaTestKey key;
		key.priv_pem.assign(data, static_cast<size_t>(len));
		BIO_free(bio);

		BIGNUM *n_bn = nullptr;
		BIGNUM *e_bn = nullptr;
		EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &n_bn);
		EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &e_bn);
		auto bn_b64 = [](const BIGNUM *bn) {
			std::vector<unsigned char> buf(static_cast<size_t>(BN_num_bytes(bn)));
			BN_bn2bin(bn, buf.data());
			return B64UrlNoPad(string(buf.begin(), buf.end()));
		};
		key.jwks_json = R"({"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":")" + key.kid + R"(","n":")" +
		                bn_b64(n_bn) + R"(","e":")" + bn_b64(e_bn) + R"("}]})";
		BN_free(n_bn);
		BN_free(e_bn);
		EVP_PKEY_free(pkey);
		return key;
	}();
	return k;
}

inline string SignJwt(const string &iss, const string &sub, const string &aud, int64_t iat_s, int64_t exp_s,
                      const vector<string> &roles = {}, const string &scope = "") {
	auto &k = TestRsaKey();
	auto b = jwt::create<TraitsT>()
	             .set_type("JWT")
	             .set_key_id(k.kid)
	             .set_issuer(iss)
	             .set_subject(sub)
	             .set_audience(aud)
	             .set_issued_at(std::chrono::system_clock::from_time_t(static_cast<time_t>(iat_s)))
	             .set_expires_at(std::chrono::system_clock::from_time_t(static_cast<time_t>(exp_s)));
	if (!roles.empty()) {
		picojson::array arr;
		for (auto &r : roles) {
			arr.emplace_back(r);
		}
		b.set_payload_claim("roles", jwt::claim(picojson::value(arr)));
	}
	if (!scope.empty()) {
		b.set_payload_claim("scope", jwt::claim(scope));
	}
	return b.sign(jwt::algorithm::rs256("", k.priv_pem, "", ""));
}

// Answers GET /jwks with the test key, or as `answer` says. An answer that waits must look at `over`.
struct LoopbackJwksServer {
	using Answer = std::function<void(LoopbackJwksServer &site, host_http::Response &response)>;

	host_http::Server server;
	std::thread thread;
	int port = 0;
	std::atomic<int> hits {0};
	std::atomic<bool> over {false};

	explicit LoopbackJwksServer(Answer answer = Good) {
		server.Get("/jwks", [this, answer](const host_http::Request &, host_http::Response &res) {
			hits++;
			answer(*this, res);
		});
		port = server.bind_to_any_port("127.0.0.1");
		REQUIRE(port > 0);
		thread = std::thread([this] { server.listen_after_bind(); });
		server.wait_until_ready();
	}
	~LoopbackJwksServer() {
		over = true;
		server.stop();
		if (thread.joinable()) {
			thread.join();
		}
	}
	string Uri() const {
		return "http://127.0.0.1:" + std::to_string(port) + "/jwks";
	}
	void WaitForHits(int count) const {
		for (int i = 0; i < 1000 && hits < count; i++) {
			std::this_thread::sleep_for(std::chrono::milliseconds(10));
		}
		REQUIRE(hits >= count);
	}

	static void Good(LoopbackJwksServer &, host_http::Response &response) {
		response.set_content(TestRsaKey().jwks_json, "application/json");
	}
	static void Silent(LoopbackJwksServer &site, host_http::Response &) {
		while (!site.over) {
			std::this_thread::sleep_for(std::chrono::milliseconds(5));
		}
	}
};

inline QuackOauthHostOptions BaseOptions(const string &jwks_uri = "http://127.0.0.1:9/jwks") {
	QuackOauthHostOptions options;
	options.listen_uri = "quack:localhost:0";
	options.identity.issuers = {{"https://issuer.test", "erpl-gateway", jwks_uri}};
	options.identity.sweep_interval_ms = 600000;
	options.identity.clock_skew_s = 5;
	options.identity.min_iat_s = 0;
	return options;
}

} // namespace quack_oauth_test
