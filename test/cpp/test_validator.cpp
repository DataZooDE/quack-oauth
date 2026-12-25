#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include <jwt-cpp/traits/kazuho-picojson/defaults.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include "http_client.hpp"
#include "decision_cache.hpp"
#include "jwks_cache.hpp"
#include "jwt_parse.hpp"
#include "jwt_verify.hpp"
#include "tokeninfo.hpp"
#include "validator.hpp"

using quack_oauth::DecisionCache;
using quack_oauth::IHttpClient;
using quack_oauth::IntrospectContext;
using quack_oauth::Jwk;
using quack_oauth::JwksCache;
using quack_oauth::JwksLookupStatus;
using quack_oauth::kReasonRefreshBudgetThrottled;
using quack_oauth::kReasonRefreshFetchFailed;
using quack_oauth::kReasonRefreshKidAbsent;
using quack_oauth::kReasonRefreshKidEvicted;
using quack_oauth::kReasonRefreshNoRotation;
using quack_oauth::kReasonRefreshParseFailed;
using quack_oauth::kReasonRefreshRevoked;
using quack_oauth::kReasonRefreshRotated;
using quack_oauth::kReasonRefreshSuperseded;
using quack_oauth::kReasonRefreshThrottled;
using quack_oauth::ParseJwt;
using quack_oauth::Principal;
using quack_oauth::RefreshEvent;
using quack_oauth::TokeninfoContext;
using quack_oauth::ValidateContext;
using quack_oauth::ValidateToken;
using quack_oauth::ValidateTokenViaIntrospection;
using quack_oauth::ValidateTokenViaTokeninfo;
using quack_oauth::VerifyOptions;
using quack_oauth::VerifyResult;

namespace {

constexpr const char *kTestJwksUri = "https://idp.test/jwks";

using TraitsT = jwt::traits::kazuho_picojson;

std::string B64UrlNoPad(const std::string &raw) {
	auto s = jwt::base::encode<jwt::alphabet::base64url>(raw);
	// See test_jwt_verify.cpp -- jwt-cpp's encoder uses "%3d" for padding.
	while (s.size() >= 3 && s.substr(s.size() - 3) == "%3d") {
		s.resize(s.size() - 3);
	}
	while (!s.empty() && s.back() == '=') {
		s.pop_back();
	}
	return s;
}

struct TestKey {
	std::string priv_pem;
	Jwk jwk;
};

TestKey GenerateValidatorKey(const std::string &kid, unsigned int bits = 2048) {
	EVP_PKEY *pkey = EVP_RSA_gen(bits);
	REQUIRE(pkey != nullptr);

	BIO *priv_bio = BIO_new(BIO_s_mem());
	PEM_write_bio_PrivateKey(priv_bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
	char *priv_data = nullptr;
	const long priv_len = BIO_get_mem_data(priv_bio, &priv_data);
	std::string priv_pem(priv_data, static_cast<std::size_t>(priv_len));
	BIO_free(priv_bio);

	BIGNUM *n_bn = nullptr;
	BIGNUM *e_bn = nullptr;
	EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &n_bn);
	EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &e_bn);

	auto bn_to_b64url = [](const BIGNUM *bn) {
		std::vector<unsigned char> buf(static_cast<std::size_t>(BN_num_bytes(bn)));
		BN_bn2bin(bn, buf.data());
		return B64UrlNoPad(std::string(buf.begin(), buf.end()));
	};

	Jwk jwk;
	jwk.kid = kid;
	jwk.kty = "RSA";
	jwk.alg = "RS256";
	jwk.use = "sig";
	jwk.n = bn_to_b64url(n_bn);
	jwk.e = bn_to_b64url(e_bn);

	BN_free(n_bn);
	BN_free(e_bn);
	EVP_PKEY_free(pkey);

	return TestKey {std::move(priv_pem), std::move(jwk)};
}

const TestKey &GetValidatorKey() {
	static const TestKey k = GenerateValidatorKey("validator-key-1");
	return k;
}

std::string Sign(const TestKey &k, std::int64_t exp_s, std::int64_t iat_s) {
	return jwt::create<TraitsT>()
	    .set_type("JWT")
	    .set_key_id(k.jwk.kid)
	    .set_issuer("https://idp.test")
	    .set_subject("alice")
	    .set_audience("api://quack")
	    .set_issued_at(std::chrono::system_clock::time_point(std::chrono::seconds(iat_s)))
	    .set_expires_at(std::chrono::system_clock::time_point(std::chrono::seconds(exp_s)))
	    .sign(jwt::algorithm::rs256("", k.priv_pem, "", ""));
}

std::string SignWithCustomKid(const TestKey &k, const std::string &kid, std::int64_t exp_s, std::int64_t iat_s) {
	return jwt::create<TraitsT>()
	    .set_type("JWT")
	    .set_key_id(kid)
	    .set_issuer("https://idp.test")
	    .set_subject("alice")
	    .set_audience("api://quack")
	    .set_issued_at(std::chrono::system_clock::time_point(std::chrono::seconds(iat_s)))
	    .set_expires_at(std::chrono::system_clock::time_point(std::chrono::seconds(exp_s)))
	    .sign(jwt::algorithm::rs256("", k.priv_pem, "", ""));
}

TestKey GenerateEcValidatorKey(const std::string &kid) {
	EVP_PKEY *pkey = EVP_EC_gen(OBJ_nid2sn(NID_X9_62_prime256v1));
	REQUIRE(pkey != nullptr);

	BIO *priv_bio = BIO_new(BIO_s_mem());
	PEM_write_bio_PrivateKey(priv_bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
	char *priv_data = nullptr;
	const long priv_len = BIO_get_mem_data(priv_bio, &priv_data);
	std::string priv_pem(priv_data, static_cast<std::size_t>(priv_len));
	BIO_free(priv_bio);

	BIGNUM *x_bn = nullptr;
	BIGNUM *y_bn = nullptr;
	EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_X, &x_bn);
	EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &y_bn);

	const std::size_t coord_bytes = 32;
	auto bn_to_b64url_padded = [&](const BIGNUM *bn) {
		std::vector<unsigned char> buf(coord_bytes, 0);
		BN_bn2binpad(bn, buf.data(), static_cast<int>(coord_bytes));
		return B64UrlNoPad(std::string(buf.begin(), buf.end()));
	};

	Jwk jwk;
	jwk.kid = kid;
	jwk.kty = "EC";
	jwk.alg = "ES256";
	jwk.use = "sig";
	jwk.crv = "P-256";
	jwk.x = bn_to_b64url_padded(x_bn);
	jwk.y = bn_to_b64url_padded(y_bn);

	BN_free(x_bn);
	BN_free(y_bn);
	EVP_PKEY_free(pkey);

	return TestKey {std::move(priv_pem), std::move(jwk)};
}

std::string SignEc(const TestKey &k, std::int64_t exp_s, std::int64_t iat_s) {
	return jwt::create<TraitsT>()
	    .set_type("JWT")
	    .set_key_id(k.jwk.kid)
	    .set_issuer("https://idp.test")
	    .set_subject("alice")
	    .set_audience("api://quack")
	    .set_issued_at(std::chrono::system_clock::time_point(std::chrono::seconds(iat_s)))
	    .set_expires_at(std::chrono::system_clock::time_point(std::chrono::seconds(exp_s)))
	    .sign(jwt::algorithm::es256("", k.priv_pem, "", ""));
}

TestKey GenerateEd25519ValidatorKey(const std::string &kid) {
	EVP_PKEY *pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519");
	REQUIRE(pkey != nullptr);

	BIO *priv_bio = BIO_new(BIO_s_mem());
	PEM_write_bio_PrivateKey(priv_bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
	char *priv_data = nullptr;
	const long priv_len = BIO_get_mem_data(priv_bio, &priv_data);
	std::string priv_pem(priv_data, static_cast<std::size_t>(priv_len));
	BIO_free(priv_bio);

	std::size_t raw_len = 0;
	EVP_PKEY_get_raw_public_key(pkey, nullptr, &raw_len);
	std::vector<unsigned char> raw(raw_len);
	EVP_PKEY_get_raw_public_key(pkey, raw.data(), &raw_len);

	Jwk jwk;
	jwk.kid = kid;
	jwk.kty = "OKP";
	jwk.alg = "EdDSA";
	jwk.use = "sig";
	jwk.crv = "Ed25519";
	jwk.x = B64UrlNoPad(std::string(raw.begin(), raw.end()));

	EVP_PKEY_free(pkey);
	return TestKey {std::move(priv_pem), std::move(jwk)};
}

std::string SignEd25519(const TestKey &k, std::int64_t exp_s, std::int64_t iat_s) {
	return jwt::create<TraitsT>()
	    .set_type("JWT")
	    .set_key_id(k.jwk.kid)
	    .set_issuer("https://idp.test")
	    .set_subject("alice")
	    .set_audience("api://quack")
	    .set_issued_at(std::chrono::system_clock::time_point(std::chrono::seconds(iat_s)))
	    .set_expires_at(std::chrono::system_clock::time_point(std::chrono::seconds(exp_s)))
	    .sign(jwt::algorithm::ed25519("", k.priv_pem, "", ""));
}

std::string JwksWith(const Jwk &j) {
	// Hand-rolled JSON to avoid pulling picojson into the test.
	auto quote = [](const std::string &s) {
		return std::string("\"") + s + "\"";
	};
	std::string body = "{\"keys\":[{";
	body += quote("kid") + ":" + quote(j.kid) + ",";
	body += quote("kty") + ":" + quote(j.kty) + ",";
	body += quote("alg") + ":" + quote(j.alg) + ",";
	body += quote("use") + ":" + quote(j.use) + ",";
	body += quote("n") + ":" + quote(j.n) + ",";
	body += quote("e") + ":" + quote(j.e);
	body += "}]}";
	return body;
}

VerifyOptions BaseOpts(std::int64_t now_s = 1700000000) {
	VerifyOptions opts;
	opts.expected_issuer = "https://idp.test";
	opts.expected_audience = "api://quack";
	opts.clock_skew_s = 60;
	opts.now_s = now_s;
	// allowed_algorithms empty defaults to architecture default {RS256, RS384, RS512, ES256, ES384, EdDSA}
	return opts;
}

class FakeHttpClient : public IHttpClient {
public:
	int call_count = 0;
	std::optional<Response> next_response;
	std::optional<std::string> last_url;
	int post_call_count = 0;
	std::function<void()> on_get;

	Answer Get(std::string_view url) override {
		++call_count;
		last_url = std::string(url);
		if (on_get) {
			on_get();
		}
		return next_response;
	}

	Answer Post(const PostRequest &) override {
		++post_call_count;
		return std::nullopt;
	}
};

} // namespace

TEST_CASE("Validator: cache hit short-circuits the HTTP fetch", "[validator][cache-hit]") {
	const auto &k = GetValidatorKey();
	JwksCache cache(30);
	cache.OnFetchSuccess(k.jwk.kid, {k.jwk}, 1700000000, kTestJwksUri);

	FakeHttpClient http;
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto token = Sign(k, 1700003600, 1700000000);
	CHECK(ValidateToken(token, BaseOpts(), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 0);
}

TEST_CASE("Validator: invalid signature refreshes a reused kid and retries once", "[validator][rotation]") {
	const auto &old_key = GetValidatorKey();
	const auto rotated_key = GenerateValidatorKey(old_key.jwk.kid);
	JwksCache cache(30);
	cache.OnFetchSuccess(old_key.jwk.kid, {old_key.jwk}, 1699999900, kTestJwksUri);

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, JwksWith(rotated_key.jwk)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto token = Sign(rotated_key, 1700003600, 1700000000);
	CHECK(ValidateToken(token, BaseOpts(), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: cached-key refresh failure keeps the last-good key and rate-limits retries",
          "[validator][rotation][rate-limit]") {
	const auto &old_key = GetValidatorKey();
	const auto rotated_key = GenerateValidatorKey(old_key.jwk.kid);
	JwksCache cache(30);
	cache.OnFetchSuccess(old_key.jwk.kid, {old_key.jwk}, 1699999900, kTestJwksUri);

	FakeHttpClient http;
	http.next_response = std::nullopt;
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto rotated_token = Sign(rotated_key, 1700003600, 1700000000);
	CHECK(ValidateToken(rotated_token, BaseOpts(), ctx) == VerifyResult::InvalidSignature);
	CHECK(http.call_count == 1);

	CHECK(ValidateToken(rotated_token, BaseOpts(1700000010), ctx) == VerifyResult::InvalidSignature);
	CHECK(http.call_count == 1);

	const auto old_token = Sign(old_key, 1700003600, 1700000000);
	CHECK(ValidateToken(old_token, BaseOpts(1700000010), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: malformed JWKS on refresh preserves last-good key and validates old tokens",
          "[validator][rotation][poison]") {
	const auto &old_key = GetValidatorKey();
	const auto rotated_key = GenerateValidatorKey(old_key.jwk.kid);
	JwksCache cache(30);
	cache.OnFetchSuccess(old_key.jwk.kid, {old_key.jwk}, 1699999900, kTestJwksUri);

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {
	    200, R"({"keys":[{"kid":")" + old_key.jwk.kid +
	             R"(","kty":"RSA","use":"sig","alg":"RS256","n":"bad_garbage_rsa_n","e":"AQAB"}]})"};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto rotated_token = Sign(rotated_key, 1700003600, 1700000000);
	CHECK(ValidateToken(rotated_token, BaseOpts(), ctx) == VerifyResult::InvalidSignature);
	CHECK(http.call_count == 1);

	const auto old_token = Sign(old_key, 1700003600, 1700000000);
	CHECK(ValidateToken(old_token, BaseOpts(1700000010), ctx) == VerifyResult::Ok);
}

TEST_CASE("Validator: duplicate kid in refreshed JWKS tests candidate keys until one verifies",
          "[validator][rotation][duplicate-kid]") {
	const auto &old_key = GetValidatorKey();
	const auto rotated_key = GenerateValidatorKey(old_key.jwk.kid);
	JwksCache cache(30);
	cache.OnFetchSuccess(old_key.jwk.kid, {old_key.jwk}, 1699999900, kTestJwksUri);

	std::string jwks_body = std::string(R"({"keys":[)") + R"({"kid":")" + rotated_key.jwk.kid +
	                        R"(","kty":"RSA","use":"sig","alg":"RS256","n":")" + rotated_key.jwk.n + R"(","e":")" +
	                        rotated_key.jwk.e + R"("},)" + R"({"kid":")" + old_key.jwk.kid +
	                        R"(","kty":"RSA","use":"sig","alg":"RS256","n":")" + old_key.jwk.n + R"(","e":")" +
	                        old_key.jwk.e + R"("}]})";

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, std::move(jwks_body)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto rotated_token = Sign(rotated_key, 1700003600, 1700000000);
	CHECK(ValidateToken(rotated_token, BaseOpts(), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: hit-refresh additively ingests sibling keys into cache", "[validator][rotation][sibling]") {
	const auto &old_key = GetValidatorKey();
	const auto rotated_key = GenerateValidatorKey(old_key.jwk.kid);
	const auto sibling_key = GenerateValidatorKey("unverified-sibling");
	JwksCache cache(30);
	cache.OnFetchSuccess(old_key.jwk.kid, {old_key.jwk}, 1699999900, kTestJwksUri);

	std::string jwks_body = std::string(R"({"keys":[)") + R"({"kid":")" + rotated_key.jwk.kid +
	                        R"(","kty":"RSA","use":"sig","alg":"RS256","n":")" + rotated_key.jwk.n + R"(","e":")" +
	                        rotated_key.jwk.e + R"("},)" + R"({"kid":")" + sibling_key.jwk.kid +
	                        R"(","kty":"RSA","use":"sig","alg":"RS256","n":")" + sibling_key.jwk.n + R"(","e":")" +
	                        sibling_key.jwk.e + R"("}]})";

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, std::move(jwks_body)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto rotated_token = Sign(rotated_key, 1700003600, 1700000000);
	CHECK(ValidateToken(rotated_token, BaseOpts(), ctx) == VerifyResult::Ok);

	// The sibling key is ingested additively into the cache (F1, F5).
	CHECK(cache.Lookup("unverified-sibling", 1700000000, kTestJwksUri).status == JwksLookupStatus::Hit);
}

TEST_CASE("Validator: rotated key with claim check failure updates cache and returns true claim error",
          "[validator][rotation][claims]") {
	const auto &old_key = GetValidatorKey();
	const auto rotated_key = GenerateValidatorKey(old_key.jwk.kid);
	JwksCache cache(30);
	cache.OnFetchSuccess(old_key.jwk.kid, {old_key.jwk}, 1699999900, kTestJwksUri);

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, JwksWith(rotated_key.jwk)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// Token was signed with rotated_key, but expired at t=1699999000 (now is 1700000000, skew is 60s).
	const auto expired_token = Sign(rotated_key, 1699999000, 1699990000);

	// The validator must recognize that rotated_key cryptographically signed the token,
	// commit the rotated key to the cache, and return VerifyResult::Expired (NOT InvalidSignature!).
	CHECK(ValidateToken(expired_token, BaseOpts(1700000000), ctx) == VerifyResult::Expired);
	CHECK(http.call_count == 1);

	// Cache must now hold the rotated key!
	const auto lookup = cache.Lookup(old_key.jwk.kid, 1700000000, kTestJwksUri);
	REQUIRE(lookup.status == JwksLookupStatus::Hit);
	CHECK(lookup.keys.front().n == rotated_key.jwk.n);
}

TEST_CASE("Validator: cache miss with duplicate kid in JWKS tests candidate keys until one verifies",
          "[validator][cache-miss][duplicate-kid]") {
	const auto &valid_key = GetValidatorKey();
	const auto invalid_key = GenerateValidatorKey(valid_key.jwk.kid);
	JwksCache cache(30);

	// JWKS body has the valid key FIRST, and a stale/invalid key with the same kid LAST.
	std::string jwks_body = std::string(R"({"keys":[)") + R"({"kid":")" + valid_key.jwk.kid +
	                        R"(","kty":"RSA","use":"sig","alg":"RS256","n":")" + valid_key.jwk.n + R"(","e":")" +
	                        valid_key.jwk.e + R"("},)" + R"({"kid":")" + invalid_key.jwk.kid +
	                        R"(","kty":"RSA","use":"sig","alg":"RS256","n":")" + invalid_key.jwk.n + R"(","e":")" +
	                        invalid_key.jwk.e + R"("}]})";

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, std::move(jwks_body)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto token = Sign(valid_key, 1700003600, 1700000000);
	CHECK(ValidateToken(token, BaseOpts(), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);

	// Under multi-key cache entries, both candidates are cached and the valid key is present.
	const auto lookup = cache.Lookup(valid_key.jwk.kid, 1700000000, kTestJwksUri);
	REQUIRE(lookup.status == JwksLookupStatus::Hit);
	REQUIRE(lookup.keys.size() == 2);
	bool has_valid = false;
	for (const auto &k : lookup.keys) {
		if (k.n == valid_key.jwk.n) {
			has_valid = true;
		}
	}
	CHECK(has_valid);
}

TEST_CASE("Validator: forged token signature failure triggers refresh once and rate-limits subsequent forged tokens",
          "[validator][rotation][rate-limit][security]") {
	const auto &valid_key = GetValidatorKey();
	const auto attacker_key = GenerateValidatorKey("unrelated-kid");
	JwksCache cache(30);
	cache.OnFetchSuccess(valid_key.jwk.kid, {valid_key.jwk}, 1699999900, kTestJwksUri);

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, JwksWith(valid_key.jwk)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// Attacker presents a token with kid="validator-key-1" signed with attacker's private key.
	TestKey forged_key {attacker_key.priv_pem, valid_key.jwk};
	const auto forged_token = Sign(forged_key, 1700003600, 1700000000);

	// First attempt at t=1700000000 triggers an HTTP refresh attempt, but signature is still invalid.
	CHECK(ValidateToken(forged_token, BaseOpts(1700000000), ctx) == VerifyResult::InvalidSignature);
	CHECK(http.call_count == 1);

	// Subsequent attempts within the 30s window must be rate-limited (no HTTP fetch).
	CHECK(ValidateToken(forged_token, BaseOpts(1700000010), ctx) == VerifyResult::InvalidSignature);
	CHECK(http.call_count == 1);

	CHECK(ValidateToken(forged_token, BaseOpts(1700000029), ctx) == VerifyResult::InvalidSignature);
	CHECK(http.call_count == 1);

	// After 30s, the next forged token is allowed one new refresh attempt.
	http.next_response = IHttpClient::Response {200, JwksWith(valid_key.jwk)};
	CHECK(ValidateToken(forged_token, BaseOpts(1700000031), ctx) == VerifyResult::InvalidSignature);
	CHECK(http.call_count == 2);

	// Legitimate token signed with valid_key must still succeed.
	const auto valid_token = Sign(valid_key, 1700003600, 1700000000);
	CHECK(ValidateToken(valid_token, BaseOpts(1700000031), ctx) == VerifyResult::Ok);
}

TEST_CASE("Validator: cache miss triggers a fetch, populates, then verifies", "[validator][cache-miss]") {
	const auto &k = GetValidatorKey();
	JwksCache cache(30);

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, JwksWith(k.jwk)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto token = Sign(k, 1700003600, 1700000000);
	CHECK(ValidateToken(token, BaseOpts(), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);
	CHECK(http.last_url.value_or("") == "https://idp.test/jwks");
	CHECK(cache.Size() == 1);
}

TEST_CASE("Validator: rate-limited cache returns JwksThrottled without fetching (F8)", "[validator][rate-limit]") {
	const auto &k = GetValidatorKey();
	JwksCache cache(30);
	cache.OnFetchMiss(k.jwk.kid, 1700000000, kTestJwksUri);

	FakeHttpClient http;
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto token = Sign(k, 1700003600, 1700000000);
	// 10s after the recorded miss -- inside the 30s rate-limit window.
	CHECK(ValidateToken(token, BaseOpts(1700000010), ctx) == VerifyResult::JwksThrottled);
	CHECK(http.call_count == 0);
}

TEST_CASE("Validator: HTTP failure surfaces as JwksFetchFailed", "[validator][http-fail]") {
	const auto &k = GetValidatorKey();
	JwksCache cache(30);

	FakeHttpClient http;
	http.next_response = std::nullopt; // network error -- no response at all
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto token = Sign(k, 1700003600, 1700000000);
	CHECK(ValidateToken(token, BaseOpts(), ctx) == VerifyResult::JwksFetchFailed);
	CHECK(cache.Size() == 0);
}

TEST_CASE("Validator: HTTP non-200 surfaces as JwksFetchFailed", "[validator][http-fail]") {
	const auto &k = GetValidatorKey();
	JwksCache cache(30);

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {503, "service unavailable"};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto token = Sign(k, 1700003600, 1700000000);
	CHECK(ValidateToken(token, BaseOpts(), ctx) == VerifyResult::JwksFetchFailed);
}

TEST_CASE("Validator: kid absent from JWKS response records a miss", "[validator][unknown-kid]") {
	const auto &k = GetValidatorKey();
	JwksCache cache(30);

	// Build a JWKS doc that contains a DIFFERENT key, not the one the token
	// is signed with.
	Jwk other = k.jwk;
	other.kid = "different-kid";

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, JwksWith(other)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto token = Sign(k, 1700003600, 1700000000);
	CHECK(ValidateToken(token, BaseOpts(), ctx) == VerifyResult::UnknownKid);

	// A subsequent call within the rate-limit window short-circuits.
	http.next_response.reset();
	CHECK(ValidateToken(token, BaseOpts(1700000010), ctx) == VerifyResult::JwksThrottled);
	CHECK(http.call_count == 1); // no second fetch
}

TEST_CASE("Validator: forbidden algorithm rejected before any cache access", "[validator][alg]") {
	const auto &k = GetValidatorKey();
	JwksCache cache(30);

	FakeHttpClient http;
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// HS256 token; the validator MUST reject before touching cache or HTTP.
	const auto token = jwt::create<TraitsT>()
	                       .set_type("JWT")
	                       .set_key_id(k.jwk.kid)
	                       .set_issuer("https://idp.test")
	                       .set_audience("api://quack")
	                       .set_expires_at(std::chrono::system_clock::time_point(std::chrono::seconds(1700003600)))
	                       .sign(jwt::algorithm::hs256 {"shared-secret"});
	CHECK(ValidateToken(token, BaseOpts(), ctx) == VerifyResult::DisallowedAlgorithm);
	CHECK(http.call_count == 0);
	CHECK(cache.Size() == 0);
}

TEST_CASE("Validator: malformed token rejected before any cache access", "[validator][malformed]") {
	JwksCache cache(30);
	FakeHttpClient http;
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	CHECK(ValidateToken("not-a-jwt", BaseOpts(), ctx) == VerifyResult::Malformed);
	CHECK(http.call_count == 0);
}

TEST_CASE("Validator: tokeninfo cache hit returns cached Principal", "[validator][tokeninfo][cache-hit]") {
	DecisionCache cache(64, 30);
	const auto key =
	    DecisionCache::KeyOf({"tokeninfo", "https://oauth2.googleapis.com/tokeninfo", "", "", "", "opaque-token"});
	Principal cached;
	cached.subject = "cached-sub";
	cached.issuer = "https://accounts.google.com";
	cached.scopes = {"scope-a"};
	cached.exp = 1700003600;
	cache.Store(key, cached, 1700000000);

	FakeHttpClient http;
	TokeninfoContext ctx {http, cache, "https://oauth2.googleapis.com/tokeninfo", ""};

	Principal out;
	CHECK(ValidateTokenViaTokeninfo("opaque-token", BaseOpts(), ctx, &out) == VerifyResult::Ok);
	CHECK(http.post_call_count == 0);
	CHECK(out.subject == "cached-sub");
	CHECK(out.issuer == "https://accounts.google.com");
	REQUIRE(out.scopes.size() == 1);
	CHECK(out.scopes[0] == "scope-a");
}

TEST_CASE("Validator: a deeply nested tokeninfo answer is refused", "[validator][tokeninfo]") {
	const auto deep = std::string(100, '[') + std::string(100, ']');
	CHECK_FALSE(quack_oauth::ParseTokeninfoResponse(R"({"sub": "alice", "x": )" + deep + "}", true).has_value());
}

TEST_CASE("Validator: introspection cache hit returns cached Principal", "[validator][introspect][cache-hit]") {
	DecisionCache cache(64, 30);
	const auto key = DecisionCache::KeyOf(
	    {"introspect", "https://idp.test/introspect", "client", "https://idp.test", "", "opaque-token"});
	Principal cached;
	cached.subject = "cached-sub";
	cached.issuer = "https://idp.test";
	cached.scopes = {"quack:read"};
	cached.exp = 1700003600;
	cache.Store(key, cached, 1700000000);

	FakeHttpClient http;
	IntrospectContext ctx {http, cache, "https://idp.test/introspect", "client", "secret", "https://idp.test", ""};

	Principal out;
	CHECK(ValidateTokenViaIntrospection("opaque-token", BaseOpts(), ctx, &out) == VerifyResult::Ok);
	CHECK(http.post_call_count == 0);
	CHECK(out.subject == "cached-sub");
	CHECK(out.issuer == "https://idp.test");
	REQUIRE(out.scopes.size() == 1);
	CHECK(out.scopes[0] == "quack:read");
}

TEST_CASE("Validator: forged token during real rotation commits new key from IdP and does not starve recovery",
          "[validator][rotation][starvation][security]") {
	const auto &old_key = GetValidatorKey();
	const auto rotated_key = GenerateValidatorKey(old_key.jwk.kid);
	const auto attacker_key = GenerateValidatorKey("attacker-key");

	JwksCache cache(30);
	cache.OnFetchSuccess(old_key.jwk.kid, {old_key.jwk}, 1699999900, kTestJwksUri);

	// IdP serves the new rotated key
	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, JwksWith(rotated_key.jwk)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// Attacker presents a forged token for old_key.jwk.kid at t=1700000000
	TestKey forged_key {attacker_key.priv_pem, old_key.jwk};
	const auto forged_token = Sign(forged_key, 1700003600, 1700000000);

	// The forged token must fail verification (InvalidSignature)
	CHECK(ValidateToken(forged_token, BaseOpts(1700000000), ctx) == VerifyResult::InvalidSignature);
	CHECK(http.call_count == 1);

	// Crucially, the fresh TLS-fetched key material for old_key.jwk.kid from the IdP MUST be committed!
	// So a legitimate client presenting a token signed with rotated_key at t+1 (1700000001) must succeed!
	const auto legit_token = Sign(rotated_key, 1700003600, 1700000001);
	CHECK(ValidateToken(legit_token, BaseOpts(1700000001), ctx) == VerifyResult::Ok);
	// No additional HTTP call needed because rotated_key was committed!
	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: candidates with use=enc or mismatched alg are ignored",
          "[validator][candidates][filtering][security]") {
	const auto &valid_key = GetValidatorKey();
	JwksCache cache(30);

	// JWKS has an 'enc' key with the same kid FIRST, then the 'sig' key
	std::string jwks_body = std::string(R"({"keys":[)") + R"({"kid":")" + valid_key.jwk.kid +
	                        R"(","kty":"RSA","use":"enc","alg":"RS256","n":")" + valid_key.jwk.n + R"(","e":")" +
	                        valid_key.jwk.e + R"("},)" + R"({"kid":")" + valid_key.jwk.kid +
	                        R"(","kty":"RSA","use":"sig","alg":"RS256","n":")" + valid_key.jwk.n + R"(","e":")" +
	                        valid_key.jwk.e + R"("}]})";

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, std::move(jwks_body)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto token = Sign(valid_key, 1700003600, 1700000000);
	CHECK(ValidateToken(token, BaseOpts(), ctx) == VerifyResult::Ok);

	// The cached key must have use="sig"
	const auto lookup = cache.Lookup(valid_key.jwk.kid, 1700000000, kTestJwksUri);
	REQUIRE(lookup.status == JwksLookupStatus::Hit);
	CHECK(lookup.keys.front().use == "sig");
}

TEST_CASE("Validator: cached malformed key triggers refresh and recovers",
          "[validator][rotation][malformed-recovery]") {
	const auto &valid_key = GetValidatorKey();
	JwksCache cache(30);

	// Poison the cache with a malformed RSA key for valid_key.jwk.kid
	Jwk malformed_jwk;
	malformed_jwk.kid = valid_key.jwk.kid;
	malformed_jwk.kty = "RSA";
	malformed_jwk.n = "bad-garbage-rsa-modulus";
	malformed_jwk.e = "AQAB";
	cache.OnFetchSuccess(malformed_jwk.kid, {malformed_jwk}, 1699999900, kTestJwksUri);

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, JwksWith(valid_key.jwk)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto token = Sign(valid_key, 1700003600, 1700000000);
	// Verification must detect the unusable cached key, trigger a refresh, and succeed!
	CHECK(ValidateToken(token, BaseOpts(1700000000), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);
	CHECK(cache.Lookup(valid_key.jwk.kid, 1700000000, kTestJwksUri).keys.front().n == valid_key.jwk.n);
}

TEST_CASE("Validator: cache miss when no candidate verifies does not negative-cache published kid",
          "[validator][cache-miss][security]") {
	const auto &valid_key = GetValidatorKey();
	JwksCache cache(30);

	const auto bad_key = GenerateValidatorKey(valid_key.jwk.kid);

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, JwksWith(bad_key.jwk)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto token = Sign(valid_key, 1700003600, 1700000000);
	CHECK(ValidateToken(token, BaseOpts(), ctx) == VerifyResult::InvalidSignature);

	// The published key must be ingested as a Hit, not negative-cached as Miss/RateLimited (F3).
	CHECK(cache.Lookup(valid_key.jwk.kid, 1700000000, kTestJwksUri).status == JwksLookupStatus::Hit);
}

TEST_CASE("Validator: RefreshEvent receives kid and reason on refresh events", "[validator][audit][jwks-refresh]") {
	const auto &initial_key = GetValidatorKey();
	const auto rotated_key = GenerateValidatorKey(initial_key.jwk.kid);
	JwksCache cache(30);
	cache.OnFetchSuccess(initial_key.jwk.kid, {initial_key.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// 1. Success on rotated key
	http.next_response = IHttpClient::Response {200, JwksWith(rotated_key.jwk)};
	const auto token1 = Sign(rotated_key, 2000, 1030);
	RefreshEvent ev1;
	CHECK(ValidateToken(token1, BaseOpts(1030), ctx, &ev1) == VerifyResult::Ok);
	CHECK(ev1.kid == initial_key.jwk.kid);
	CHECK(ev1.reason == kReasonRefreshRotated);

	// 2. Throttled within rate-limit window
	const auto attacker_key = GenerateValidatorKey(initial_key.jwk.kid);
	const auto token2 = Sign(attacker_key, 2000, 1040); // fails against both cached keys
	RefreshEvent ev2;
	CHECK(ValidateToken(token2, BaseOpts(1040), ctx, &ev2) == VerifyResult::InvalidSignature);
	CHECK(ev2.kid == initial_key.jwk.kid);
	CHECK(ev2.reason == kReasonRefreshThrottled);

	// 3. Fetch failed (e.g. 500)
	http.next_response = IHttpClient::Response {500, "internal error"};
	RefreshEvent ev3;
	CHECK(ValidateToken(token2, BaseOpts(1080), ctx, &ev3) == VerifyResult::InvalidSignature);
	CHECK(ev3.kid == initial_key.jwk.kid);
	CHECK(ev3.reason == kReasonRefreshFetchFailed);

	// 4. Parse failed (e.g. invalid json)
	http.next_response = IHttpClient::Response {200, "not-json"};
	RefreshEvent ev4;
	CHECK(ValidateToken(token2, BaseOpts(1120), ctx, &ev4) == VerifyResult::InvalidSignature);
	CHECK(ev4.kid == initial_key.jwk.kid);
	CHECK(ev4.reason == kReasonRefreshParseFailed);

	// 5. Kid absent in fresh JWKS
	Jwk other_key = rotated_key.jwk;
	other_key.kid = "some-other-kid";
	http.next_response = IHttpClient::Response {200, JwksWith(other_key)};
	RefreshEvent ev5;
	CHECK(ValidateToken(token2, BaseOpts(1160), ctx, &ev5) == VerifyResult::InvalidSignature);
	CHECK(ev5.kid == initial_key.jwk.kid);
	CHECK(ev5.reason == kReasonRefreshKidAbsent);
}

TEST_CASE("Validator: multi-key entry verifies tokens for both keys under same kid without HTTP calls",
          "[validator][multi-key]") {
	const auto k1 = GenerateValidatorKey("common-kid");
	const auto k2 = GenerateValidatorKey("common-kid");
	JwksCache cache(30);
	cache.OnFetchSuccess("common-kid", {k1.jwk, k2.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto token1 = Sign(k1, 2000, 1010);
	const auto token2 = Sign(k2, 2000, 1010);

	CHECK(ValidateToken(token1, BaseOpts(1010), ctx) == VerifyResult::Ok);
	CHECK(ValidateToken(token2, BaseOpts(1010), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 0);
}

TEST_CASE("Validator: refresh_no_rotation emitted when fresh JWKS contains only already-cached keys",
          "[validator][no-rotation]") {
	const auto key = GenerateValidatorKey("k1");
	JwksCache cache(30);
	cache.OnFetchSuccess(key.jwk.kid, {key.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, JwksWith(key.jwk)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// Forged token: fails signature
	const auto forged_key = GenerateValidatorKey("k1");
	const auto forged_token = Sign(forged_key, 2000, 1050);

	RefreshEvent ev;
	CHECK(ValidateToken(forged_token, BaseOpts(1050), ctx, &ev) == VerifyResult::InvalidSignature);
	CHECK(ev.reason == kReasonRefreshNoRotation);
	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: 100 distinct unknown kids in one batch trigger exactly 1 HTTP GET", "[validator][budget]") {
	JwksCache cache(30);
	const auto real_key = GenerateValidatorKey("real-key");

	FakeHttpClient http;
	// IdP publishes only real-key
	http.next_response = IHttpClient::Response {200, JwksWith(real_key.jwk)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	for (int i = 0; i < 100; ++i) {
		const auto bogus_key = GenerateValidatorKey("unknown-" + std::to_string(i));
		const auto bogus_token = Sign(bogus_key, 2000, 1000);
		CHECK(ValidateToken(bogus_token, BaseOpts(1000), ctx) == VerifyResult::UnknownKid);
	}

	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: cold miss where kid is published in JWKS returns InvalidSignature and does not negative-cache",
          "[validator][cold-miss]") {
	JwksCache cache(30);
	const auto legit_key = GenerateValidatorKey("my-kid");
	const auto forged_key = GenerateValidatorKey("my-kid");

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, JwksWith(legit_key.jwk)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// Attacker sends forged token for "my-kid" while cache is cold
	const auto forged_token = Sign(forged_key, 2000, 1000);
	CHECK(ValidateToken(forged_token, BaseOpts(1000), ctx) == VerifyResult::InvalidSignature);
	CHECK(http.call_count == 1);

	// Legitimate token for "my-kid" arrives at t+1; must NOT be negative-cached!
	http.next_response.reset();
	const auto legit_token = Sign(legit_key, 2000, 1001);
	CHECK(ValidateToken(legit_token, BaseOpts(1001), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1); // 0 additional HTTP calls
}

TEST_CASE("Validator: key removed from IdP JWKS is revoked upon successful 200 refresh",
          "[validator][revocation][security][f1]") {
	const auto old_key = GenerateValidatorKey("rot-key");
	const auto new_key = GenerateValidatorKey("rot-key");
	JwksCache cache(30);
	cache.OnFetchSuccess(old_key.jwk.kid, {old_key.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	// IdP has rotated and now publishes ONLY new_key for rot-key
	http.next_response = IHttpClient::Response {200, JwksWith(new_key.jwk)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// New token validates and triggers refresh committing new_key
	const auto new_token = Sign(new_key, 2000, 1050);
	CHECK(ValidateToken(new_token, BaseOpts(1050), ctx) == VerifyResult::Ok);

	// Old key must be REVOKED now; old tokens must fail signature!
	const auto old_token = Sign(old_key, 2000, 1051);
	CHECK(ValidateToken(old_token, BaseOpts(1051), ctx) == VerifyResult::InvalidSignature);
}

TEST_CASE("Validator: global fetch budget bounds failed fetches (100 unknown kids against failing IdP triggers at most "
          "1 GET)",
          "[validator][budget][f2]") {
	JwksCache cache(30);
	FakeHttpClient http;
	http.next_response = std::nullopt; // IdP is down / network failure
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	for (int i = 0; i < 100; ++i) {
		const auto key = GenerateValidatorKey("unknown-" + std::to_string(i));
		const auto token = Sign(key, 2000, 1000);
		const auto expected = (i == 0) ? VerifyResult::JwksFetchFailed : VerifyResult::JwksThrottled;
		CHECK(ValidateToken(token, BaseOpts(1000), ctx) == expected);
	}
	CHECK(http.call_count <= 1);
}

TEST_CASE("Validator: TryRefreshRotatedKid obeys global fetch budget across distinct cached kids",
          "[validator][budget][f3]") {
	JwksCache cache(30);
	std::vector<TestKey> keys;
	for (int i = 0; i < 5; ++i) {
		keys.push_back(GenerateValidatorKey("kid-" + std::to_string(i)));
		cache.OnFetchSuccess(keys.back().jwk.kid, {keys.back().jwk}, 1000, kTestJwksUri);
	}

	FakeHttpClient http;
	// Fresh JWKS that returns something
	http.next_response = IHttpClient::Response {200, JwksWith(keys[0].jwk)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// Present forged tokens for all 5 cached kids at now_s = 1050
	for (int i = 0; i < 5; ++i) {
		const auto forged_key = GenerateValidatorKey("kid-" + std::to_string(i));
		const auto token = Sign(forged_key, 2000, 1050);
		CHECK(ValidateToken(token, BaseOpts(1050), ctx) == VerifyResult::InvalidSignature);
	}

	// At most 1 HTTP GET across all 5 cached kids within the rate limit window
	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: budget-blocked cold miss does not negative-cache and recovers after window",
          "[validator][cold-miss][f4]") {
	JwksCache cache(30);
	const auto key1 = GenerateValidatorKey("kid-1");
	const auto key2 = GenerateValidatorKey("kid-2");

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {500, "internal error"};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// t=1000: failed fetch for kid-1
	const auto token1 = Sign(key1, 2000, 1000);
	CHECK(ValidateToken(token1, BaseOpts(1000), ctx) == VerifyResult::JwksFetchFailed);
	CHECK(http.call_count == 1);

	// t=1001: IdP publishes kid-2, but client requests kid-2 within 2s global budget window.
	// Global budget blocks fetch and returns JwksThrottled (F-G).
	http.next_response = IHttpClient::Response {200, JwksWith(key2.jwk)};
	const auto token2 = Sign(key2, 2000, 1001);
	CHECK(ValidateToken(token2, BaseOpts(1001), ctx) == VerifyResult::JwksThrottled);
	CHECK(http.call_count == 1); // 0 additional fetches

	// kid-2 must NOT have been negative-cached!
	CHECK(cache.Lookup("kid-2", 1001, kTestJwksUri).status != JwksLookupStatus::RateLimited);

	// t=1005: global budget window (2s) has passed; request for kid-2 now fetches successfully!
	CHECK(ValidateToken(token2, BaseOpts(1005), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 2);
}

TEST_CASE("Validator: hit path alg filter skips refresh during cooldown and refreshes after (F9)",
          "[validator][alg-filter][f9]") {
	JwksCache cache(30);
	auto key = GenerateValidatorKey("kid-alg");
	key.jwk.alg = "RS512"; // Key in cache is pinned to RS512
	cache.OnFetchSuccess(key.jwk.kid, {key.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	// IdP JWKS still only has the RS512 key
	http.next_response = IHttpClient::Response {200, JwksWith(key.jwk)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// Token is signed with RS256; arrives at t=1010 (inside kid's 30s cooldown)
	const auto token = Sign(key, 2000, 1010);
	CHECK(ValidateToken(token, BaseOpts(1010), ctx) == VerifyResult::NoMatchingKey);
	CHECK(http.call_count == 0);

	// Arrives at t=1050 (after kid's 30s cooldown): attempts refresh, still no matching key
	CHECK(ValidateToken(token, BaseOpts(1050), ctx) == VerifyResult::NoMatchingKey);
	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: sub-2048 RSA key returns UnsupportedKeyType and does not trigger refresh loop",
          "[validator][rsa-size][f7]") {
	JwksCache cache(30);
	const auto sub_key = GenerateValidatorKey("sub-2048-kid", 1024);
	cache.OnFetchSuccess(sub_key.jwk.kid, {sub_key.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto token = Sign(sub_key, 2000, 1010);
	CHECK(ValidateToken(token, BaseOpts(1010), ctx) == VerifyResult::UnsupportedKeyType);
	CHECK(http.call_count == 0); // Must NOT trigger refresh!

	// Second attempt in same or next window also does not trigger refresh
	CHECK(ValidateToken(token, BaseOpts(1050), ctx) == VerifyResult::UnsupportedKeyType);
	CHECK(http.call_count == 0);
}

TEST_CASE("Validator: F-A 200 fetch lacking target kid ingests document without new-kid lockout", "[validator][f-a]") {
	JwksCache cache(30);
	const auto old_key = GenerateValidatorKey("kid-old");
	const auto new_key = GenerateValidatorKey("kid-new");
	cache.OnFetchSuccess(old_key.jwk.kid, {old_key.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	// IdP now publishes only kid-new!
	http.next_response = IHttpClient::Response {200, JwksWith(new_key.jwk)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// Present a forged token for kid-old at t=1050
	const auto forged_old = GenerateValidatorKey("kid-old");
	const auto token_old = Sign(forged_old, 2000, 1050);
	CHECK(ValidateToken(token_old, BaseOpts(1050), ctx) == VerifyResult::InvalidSignature);
	CHECK(http.call_count == 1);

	// Now present a valid token for kid-new at t=1053 (after global budget window)
	const auto token_new = Sign(new_key, 2000, 1053);
	// kid-new must be present in cache from the previous fetch! No second HTTP fetch needed.
	CHECK(ValidateToken(token_new, BaseOpts(1053), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: F-B Removal-only revocation prunes removed key on 200 OK refresh", "[validator][f-b]") {
	JwksCache cache(30);
	const auto key_a = GenerateValidatorKey("shared-kid");
	const auto key_b = GenerateValidatorKey("shared-kid");
	// Cache initially has both key A and key B under shared-kid
	cache.OnFetchSuccess("shared-kid", {key_a.jwk, key_b.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	// IdP has removed key_b, publishes only key_a
	http.next_response = IHttpClient::Response {200, JwksWith(key_a.jwk)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// Present a forged token to trigger refresh at t=1050
	const auto forged = GenerateValidatorKey("shared-kid");
	const auto forged_token = Sign(forged, 2000, 1050);
	CHECK(ValidateToken(forged_token, BaseOpts(1050), ctx) == VerifyResult::InvalidSignature);
	CHECK(http.call_count == 1);

	// Token signed with removed key_b must now be REJECTED!
	const auto token_b = Sign(key_b, 2000, 1050);
	CHECK(ValidateToken(token_b, BaseOpts(1050), ctx) == VerifyResult::InvalidSignature);

	// Token signed with key_a still verifies OK
	const auto token_a = Sign(key_a, 2000, 1050);
	CHECK(ValidateToken(token_a, BaseOpts(1050), ctx) == VerifyResult::Ok);
}

TEST_CASE("Validator: F-C TryReserveRefresh does not burn per-kid window when global budget is blocked",
          "[validator][f-c]") {
	JwksCache cache(30);
	const auto key = GenerateValidatorKey("kid-1");
	cache.OnFetchSuccess(key.jwk.kid, {key.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// Saturate global budget by recording a fetch attempt at t=1030
	cache.RecordJwksFetch(1030);

	// Present forged token for kid-1 at t=1031 (global budget closed).
	// Global budget check must reject BEFORE reserving kid-1's 30s window.
	const auto forged = GenerateValidatorKey("kid-1");
	const auto token_bad = Sign(forged, 2000, 1031);
	CHECK(ValidateToken(token_bad, BaseOpts(1031), ctx) == VerifyResult::InvalidSignature);
	CHECK(http.call_count == 0);

	// At t=1033 (global window of 2s has passed, but per-kid 30s window from 1031 has NOT passed).
	// If kid-1 was erroneously reserved at 1031, it would be blocked until 1061.
	// Because it was NOT reserved at 1031, it can refresh now!
	const auto rotated_key = GenerateValidatorKey("kid-1");
	http.next_response = IHttpClient::Response {200, JwksWith(rotated_key.jwk)};
	const auto token_rotated = Sign(rotated_key, 2000, 1033);
	CHECK(ValidateToken(token_rotated, BaseOpts(1033), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: F-F Global fetch budget decoupled from min_refresh_s", "[validator][f-f]") {
	JwksCache cache(300); // 5-minute per-kid min_refresh_s
	const auto key1 = GenerateValidatorKey("kid-1");
	const auto key2 = GenerateValidatorKey("kid-2");

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, JwksWith(key1.jwk)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// t=1000: cold miss for kid-1 fetches JWKS
	const auto token1 = Sign(key1, 2000, 1000);
	CHECK(ValidateToken(token1, BaseOpts(1000), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);

	// t=1003: 3 seconds later (> 2s global budget, but way < 300s per-kid setting).
	// Cold miss for kid-2 must be permitted to fetch!
	http.next_response = IHttpClient::Response {200, JwksWith(key2.jwk)};
	const auto token2 = Sign(key2, 2000, 1003);
	CHECK(ValidateToken(token2, BaseOpts(1003), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 2);
}

TEST_CASE("Validator: F-G Budget-blocked cold miss returns JwksThrottled", "[validator][f-g]") {
	JwksCache cache(30);
	const auto key2 = GenerateValidatorKey("kid-2");

	FakeHttpClient http;
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// Satiate global budget by recording a fetch attempt at t=1000 without successful document
	cache.RecordJwksFetch(1000);

	// t=1001: 1 second later (< 2s global budget), cold miss for kid-2 without fresh document
	const auto token2 = Sign(key2, 2000, 1001);
	CHECK(ValidateToken(token2, BaseOpts(1001), ctx) == VerifyResult::JwksThrottled);
	CHECK(http.call_count == 0);
}

TEST_CASE("Validator: F-K Sub-2048 key in cache does not mask valid 2048-bit key rotation", "[validator][f-k]") {
	JwksCache cache(30);
	const auto weak_key = GenerateValidatorKey("kid-k", 1024);
	const auto valid_key = GenerateValidatorKey("kid-k", 2048);
	// Cache holds both weak key and rotated valid key
	cache.OnFetchSuccess("kid-k", {weak_key.jwk, valid_key.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// Token signed with the valid 2048-bit key must verify OK, not return UnsupportedKeyType!
	const auto token_valid = Sign(valid_key, 2000, 1010);
	CHECK(ValidateToken(token_valid, BaseOpts(1010), ctx) == VerifyResult::Ok);
}

TEST_CASE("Validator: F-O ParseJwt rejects kid > 256 bytes or control characters as malformed", "[validator][f-o]") {
	const auto key = GenerateValidatorKey("k");
	// Normal token verifies
	const auto valid_token = Sign(key, 2000, 1000);
	CHECK(ParseJwt(valid_token).has_value());

	// Token with kid containing control character '\n'
	const auto bad_ctrl_token = SignWithCustomKid(key, "bad\nkid", 2000, 1000);
	CHECK_FALSE(ParseJwt(bad_ctrl_token).has_value());

	// Token with kid > 256 chars
	std::string long_kid(257, 'a');
	const auto long_kid_token = SignWithCustomKid(key, long_kid, 2000, 1000);
	CHECK_FALSE(ParseJwt(long_kid_token).has_value());
}

TEST_CASE(
    "Validator: candidate returning UnsupportedKeyType does not mask InvalidSignature and allows rotation recovery",
    "[validator][weak-key][rotation-recovery]") {
	JwksCache cache(30);
	const auto weak_key = GenerateValidatorKey("mixed-kid", 1024);
	const auto stale_key = GenerateValidatorKey("mixed-kid", 2048);
	const auto rotated_key = GenerateValidatorKey("mixed-kid", 2048);

	// Cache contains BOTH weak_key (1024-bit) and stale_key (2048-bit) under "mixed-kid"
	cache.OnFetchSuccess("mixed-kid", {weak_key.jwk, stale_key.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, JwksWith(rotated_key.jwk)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// Client presents token signed with fresh rotated_key at t=1050
	const auto token = Sign(rotated_key, 2000, 1050);
	// Must NOT return UnsupportedKeyType; must recognize InvalidSignature against stale_key,
	// trigger TryRefreshRotatedKid, and verify Ok with 1 HTTP GET!
	CHECK(ValidateToken(token, BaseOpts(1050), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: cold-miss ingest filters unusable keys through ScreenUsableKeys",
          "[validator][cold-miss][screening]") {
	JwksCache cache(30);
	const auto weak_key = GenerateValidatorKey("cold-weak", 1024);
	const auto valid_key = GenerateValidatorKey("cold-valid", 2048);

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {
	    200, std::string(R"({"keys":[)") + R"({"kid":")" + weak_key.jwk.kid +
	             R"(","kty":"RSA","use":"sig","alg":"RS256","n":")" + weak_key.jwk.n + R"(","e":")" + weak_key.jwk.e +
	             R"("},)" + R"({"kid":")" + valid_key.jwk.kid + R"(","kty":"RSA","use":"sig","alg":"RS256","n":")" +
	             valid_key.jwk.n + R"(","e":")" + valid_key.jwk.e + R"("}]})"};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto token_valid = Sign(valid_key, 2000, 1000);
	CHECK(ValidateToken(token_valid, BaseOpts(1000), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);

	// The weak key for "cold-weak" must have been screened out by ScreenUsableKeys during ingest,
	// rather than resident in the cache as an unusable key.
	const auto lookup = cache.Lookup("cold-weak", 1000, kTestJwksUri);
	CHECK(lookup.keys.empty());
}

TEST_CASE("Validator: cold-miss on enc-only published key returns NoMatchingKey and negative-caches miss to prevent "
          "fetch loop",
          "[validator][cold-miss][enc-only]") {
	JwksCache cache(30);
	const auto enc_key = GenerateValidatorKey("enc-kid");

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, std::string(R"({"keys":[)") + R"({"kid":")" + enc_key.jwk.kid +
	                                                     R"(","kty":"RSA","use":"enc","alg":"RSA-OAEP","n":")" +
	                                                     enc_key.jwk.n + R"(","e":")" + enc_key.jwk.e + R"("}]})"};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto token = Sign(enc_key, 2000, 1000);
	const auto res = ValidateToken(token, BaseOpts(1000), ctx);
	CHECK(res == VerifyResult::NoMatchingKey);
	CHECK(http.call_count == 1);

	// Cache MUST hold a negative-cache miss for enc-kid to prevent fetch loop
	const auto lookup = cache.Lookup("enc-kid", 1005, "https://idp.test/jwks");
	CHECK(lookup.status == JwksLookupStatus::RateLimited);
	CHECK(cache.MissSize() == 1);

	// Subsequent validation attempt during cooldown is throttled without an HTTP fetch
	const auto res2 = ValidateToken(token, BaseOpts(1005), ctx);
	CHECK(res2 == VerifyResult::JwksThrottled);
	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: sibling key published only as enc-only increments absence and evicts cached signing key",
          "[validator][sibling][enc-only-eviction]") {
	JwksCache cache(30);
	const auto target_old = GenerateValidatorKey("target-kid");
	const auto target_new = GenerateValidatorKey("target-kid");
	const auto sib_key = GenerateValidatorKey("sib-kid");

	// Initial cache: target and sibling both have cached signing keys
	cache.OnFetchSuccess(target_old.jwk.kid, {target_old.jwk}, 1000, kTestJwksUri);
	cache.OnFetchSuccess(sib_key.jwk.kid, {sib_key.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	ValidateContext ctx {http, cache, kTestJwksUri};

	// Refresh 1 at t=1035: IdP rotates target-kid, but publishes sib-kid with use="enc" (no signing keys)
	http.next_response =
	    IHttpClient::Response {200, std::string(R"({"keys":[)") + R"({"kid":")" + target_new.jwk.kid +
	                                    R"(","kty":"RSA","use":"sig","alg":"RS256","n":")" + target_new.jwk.n +
	                                    R"(","e":")" + target_new.jwk.e + R"("},)" + R"({"kid":")" + sib_key.jwk.kid +
	                                    R"(","kty":"RSA","use":"enc","alg":"RSA-OAEP","n":")" + sib_key.jwk.n +
	                                    R"(","e":")" + sib_key.jwk.e + R"("}]})"};

	const auto target_token1 = Sign(target_new, 2000, 1035);
	CHECK(ValidateToken(target_token1, BaseOpts(1035), ctx) == VerifyResult::Ok);

	// First absence: cached signing key for sib-kid is retained pending corroboration
	const auto sib_lookup1 = cache.Lookup("sib-kid", 1036, kTestJwksUri);
	CHECK(sib_lookup1.status == JwksLookupStatus::Hit);
	CHECK(sib_lookup1.keys.size() == 1);

	// Refresh 2 at t=1070: Another rotation on target-kid; sib-kid is STILL published only with use="enc"
	const auto target_new2 = GenerateValidatorKey("target-kid");
	http.next_response =
	    IHttpClient::Response {200, std::string(R"({"keys":[)") + R"({"kid":")" + target_new2.jwk.kid +
	                                    R"(","kty":"RSA","use":"sig","alg":"RS256","n":")" + target_new2.jwk.n +
	                                    R"(","e":")" + target_new2.jwk.e + R"("},)" + R"({"kid":")" + sib_key.jwk.kid +
	                                    R"(","kty":"RSA","use":"enc","alg":"RSA-OAEP","n":")" + sib_key.jwk.n +
	                                    R"(","e":")" + sib_key.jwk.e + R"("}]})"};

	const auto target_token2 = Sign(target_new2, 2000, 1070);
	CHECK(ValidateToken(target_token2, BaseOpts(1070), ctx) == VerifyResult::Ok);

	// Second consecutive absence corroborates revocation: sib-kid's stale signing key MUST BE EVICTED!
	const auto sib_lookup2 = cache.Lookup("sib-kid", 1071, kTestJwksUri);
	CHECK(sib_lookup2.status == JwksLookupStatus::Miss);
	CHECK(sib_lookup2.keys.empty());
}

TEST_CASE("Validator: TryRefreshRotatedKid commits target kid before sibling ingest under LRU pressure",

          "[validator][lru][ordering]") {
	JwksCache cache(30, /*max_entries=*/2);
	const auto target_old = GenerateValidatorKey("target-kid");
	const auto target_new = GenerateValidatorKey("target-kid");
	const auto old_other = GenerateValidatorKey("old-other");
	const auto sib1 = GenerateValidatorKey("sib1");

	// Populate cache: target_old first, then old_other (target_old is at back of LRU)
	cache.OnFetchSuccess(target_old.jwk.kid, {target_old.jwk}, 990, kTestJwksUri);
	cache.OnFetchSuccess(old_other.jwk.kid, {old_other.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	http.next_response =
	    IHttpClient::Response {200, std::string(R"({"keys":[)") + R"({"kid":")" + target_new.jwk.kid +
	                                    R"(","kty":"RSA","use":"sig","alg":"RS256","n":")" + target_new.jwk.n +
	                                    R"(","e":")" + target_new.jwk.e + R"("},)" + R"({"kid":")" + sib1.jwk.kid +
	                                    R"(","kty":"RSA","use":"sig","alg":"RS256","n":")" + sib1.jwk.n + R"(","e":")" +
	                                    sib1.jwk.e + R"("}]})"};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto token = Sign(target_new, 2000, 1050);
	CHECK(ValidateToken(token, BaseOpts(1050), ctx) == VerifyResult::Ok);

	const auto lookup = cache.Lookup("target-kid", 1050, kTestJwksUri);
	REQUIRE(lookup.status == JwksLookupStatus::Hit);
	REQUIRE(!lookup.keys.empty());
	CHECK(lookup.keys.front().n == target_new.jwk.n);
}

TEST_CASE("Validator: failed fetch for kid A does not mislabel budget-blocked cold miss for kid B as JwksFetchFailed",
          "[validator][budget][isolated-error]") {
	JwksCache cache(30);
	FakeHttpClient http;
	http.next_response = IHttpClient::Response {500, "server error"};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto key_a = GenerateValidatorKey("kid-a");
	const auto token_a = Sign(key_a, 2000, 1000);
	CHECK(ValidateToken(token_a, BaseOpts(1000), ctx) == VerifyResult::JwksFetchFailed);

	const auto key_b = GenerateValidatorKey("kid-b");
	const auto token_b = Sign(key_b, 2000, 1001);
	CHECK(ValidateToken(token_b, BaseOpts(1001), ctx) == VerifyResult::JwksThrottled);
}

TEST_CASE("Validator: concurrent cache update invalidating reservation causes stale refresh to reject uncommitted key",
          "[validator][rotation][concurrent-revocation]") {
	const auto initial_key = GenerateValidatorKey("target-kid");
	const auto concurrent_key = GenerateValidatorKey("target-kid");
	const auto stale_key = GenerateValidatorKey("target-kid");

	JwksCache cache(30);
	cache.OnFetchSuccess("target-kid", {initial_key.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, JwksWith(stale_key.jwk)};
	// When http.Get is invoked (while reservation is active), simulate concurrent thread T2
	// updating the cache with concurrent_key at t=1040, which invalidates target-kid's reservation.
	http.on_get = [&]() {
		cache.OnFetchSuccess("target-kid", {concurrent_key.jwk}, 1040, kTestJwksUri);
	};

	ValidateContext ctx {http, cache, "https://idp.test/jwks"};
	RefreshEvent refresh;
	const auto token = Sign(stale_key, 2000, 1050);
	const auto res = ValidateToken(token, BaseOpts(1050), ctx, &refresh);

	// The stale refresh's commit is refused (refresh_superseded).
	// Crucially, the token signed by stale_key MUST NOT be accepted against uncommitted keys!
	CHECK(res == VerifyResult::InvalidSignature);
	CHECK(refresh.reason == kReasonRefreshSuperseded);
}

TEST_CASE("Validator: reserved refresh against 200 JWKS missing target kid evicts cached entry after 2 consecutive "
          "refreshes (F2)",
          "[validator][revocation][kid-absent-evict]") {
	const auto target_key = GenerateValidatorKey("revoked-kid");
	const auto other_key = GenerateValidatorKey("other-kid");

	JwksCache cache(30);
	cache.OnFetchSuccess("revoked-kid", {target_key.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	// 200 OK containing only other-kid; revoked-kid has been deleted by the IdP!
	http.next_response = IHttpClient::Response {200, JwksWith(other_key.jwk)};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	RefreshEvent refresh;
	// Token with expired or modified signature triggers hit-refresh
	const auto bad_token = SignWithCustomKid(other_key, "revoked-kid", 2000, 1050);
	const auto res = ValidateToken(bad_token, BaseOpts(1050), ctx, &refresh);

	CHECK(res == VerifyResult::InvalidSignature);
	CHECK(refresh.reason == kReasonRefreshKidAbsent);

	// First absent response does NOT evict immediately; corroboration requires 2 (F2)
	const auto lookup1 = cache.Lookup("revoked-kid", 1050, kTestJwksUri);
	CHECK(lookup1.status == JwksLookupStatus::Hit);

	// Second absent refresh at t=1090 corroborates absence and evicts
	http.next_response = IHttpClient::Response {200, JwksWith(other_key.jwk)};
	const auto res2 = ValidateToken(bad_token, BaseOpts(1090), ctx, &refresh);
	CHECK(res2 == VerifyResult::InvalidSignature);
	CHECK(refresh.reason == kReasonRefreshKidEvicted);

	const auto lookup2 = cache.Lookup("revoked-kid", 1090, kTestJwksUri);
	CHECK(lookup2.status == JwksLookupStatus::Miss);
}

TEST_CASE("Validator: cold miss for random kid cannot mutate unrelated recently-refreshed cached kid",
          "[validator][cold-miss][unrelated-isolation]") {
	const auto stable_v1 = GenerateValidatorKey("stable-kid");
	const auto stable_v2 = GenerateValidatorKey("stable-kid");
	const auto random_key = GenerateValidatorKey("random-kid");

	JwksCache cache(30);
	cache.OnFetchSuccess("stable-kid", {stable_v1.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	// IdP publishes both random-kid and a modified stable-kid v2
	http.next_response =
	    IHttpClient::Response {200, std::string(R"({"keys":[)") + R"({"kid":")" + random_key.jwk.kid +
	                                    R"(","kty":"RSA","use":"sig","alg":"RS256","n":")" + random_key.jwk.n +
	                                    R"(","e":")" + random_key.jwk.e + R"("},)" + R"({"kid":")" + stable_v2.jwk.kid +
	                                    R"(","kty":"RSA","use":"sig","alg":"RS256","n":")" + stable_v2.jwk.n +
	                                    R"(","e":")" + stable_v2.jwk.e + R"("}]})"};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// Unauthenticated request with random-kid arrives at t=1005 (only 5s after stable-kid was cached; min_refresh_s is
	// 30)
	const auto random_token = Sign(random_key, 2000, 1005);
	CHECK(ValidateToken(random_token, BaseOpts(1005), ctx) == VerifyResult::Ok);

	// stable-kid was NOT due for refresh (< 30s elapsed); cold miss must NOT have mutated its cached keys!
	const auto lookup = cache.Lookup("stable-kid", 1005, kTestJwksUri);
	REQUIRE(lookup.status == JwksLookupStatus::Hit);
	REQUIRE(!lookup.keys.empty());
	CHECK(lookup.keys.front().n == stable_v1.jwk.n);
}

TEST_CASE(
    "Validator: cold miss for unknown kid within 2s of successful fetch returns UnknownKid without negative cache (F1)",
    "[validator][budget][cold-miss][f1]") {
	const auto known_key = GenerateValidatorKey("known-kid");
	const auto unknown_key = GenerateValidatorKey("unknown-kid");

	JwksCache cache(30);
	FakeHttpClient http;
	// IdP publishes known-kid
	http.next_response = IHttpClient::Response {200, std::string(R"({"keys":[)") + R"({"kid":")" + known_key.jwk.kid +
	                                                     R"(","kty":"RSA","use":"sig","alg":"RS256","n":")" +
	                                                     known_key.jwk.n + R"(","e":")" + known_key.jwk.e + R"("}]})"};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// Request 1 at t=1000 with known-kid fetches JWKS successfully and validates OK
	const auto known_token = Sign(known_key, 2000, 1000);
	CHECK(ValidateToken(known_token, BaseOpts(1000), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);

	// Request 2 at t=1001 (1s later, within the 2s budget window) with unknown-kid arrives.
	// Fresh document exists; unknown-kid returns UnknownKid without fetching.
	const auto unknown_token = Sign(unknown_key, 2000, 1001);
	CHECK(ValidateToken(unknown_token, BaseOpts(1001), ctx) == VerifyResult::UnknownKid);
	CHECK(http.call_count == 1);

	// unknown-kid MUST NOT be negative-cached, so after the 2s budget window passes,
	// a subsequent request will be allowed to hit the network rather than being blocked for 30s.
	CHECK(cache.Lookup("unknown-kid", 1001, kTestJwksUri).status != JwksLookupStatus::RateLimited);
}

TEST_CASE("Validator: key removal on refresh emits refresh_revoked audit reason",
          "[validator][rotation][revocation][f8]") {
	const auto key1 = GenerateValidatorKey("dual-kid");
	const auto key2 = GenerateValidatorKey("dual-kid");

	JwksCache cache(30);
	// Cache initially has both key1 and key2
	cache.OnFetchSuccess("dual-kid", {key1.jwk, key2.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	// IdP revoked key2, so document now only has key1
	http.next_response = IHttpClient::Response {200, std::string(R"({"keys":[)") + R"({"kid":")" + key1.jwk.kid +
	                                                     R"(","kty":"RSA","use":"sig","alg":"RS256","n":")" +
	                                                     key1.jwk.n + R"(","e":")" + key1.jwk.e + R"("}]})"};
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	RefreshEvent refresh;
	// Presenting a token signed by a third key at t=1035 triggers refresh
	const auto key3 = GenerateValidatorKey("dual-kid");
	const auto token = Sign(key3, 2000, 1035);
	const auto res = ValidateToken(token, BaseOpts(1035), ctx, &refresh);
	CHECK(res == VerifyResult::InvalidSignature);
	CHECK(refresh.kid == "dual-kid");
	CHECK(refresh.reason == kReasonRefreshRevoked);
}

TEST_CASE("Validator: 5 keys under one kid prioritizes verifying key and keeps verifying (F8)",
          "[validator][rotation][trimming][f8]") {
	std::vector<TestKey> keys;
	for (int i = 0; i < 5; ++i) {
		keys.push_back(GenerateValidatorKey("multi-kid"));
	}

	JwksCache cache(30);
	// Initially cache keys 0..3
	cache.OnFetchSuccess("multi-kid", {keys[0].jwk, keys[1].jwk, keys[2].jwk, keys[3].jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	// IdP publishes all 5 keys in order 0, 1, 2, 3, 4
	std::string jwks_json = R"({"keys":[)";
	for (int i = 0; i < 5; ++i) {
		if (i > 0) {
			jwks_json += ",";
		}
		jwks_json += R"({"kid":")" + keys[i].jwk.kid + R"(","kty":"RSA","use":"sig","alg":"RS256","n":")" +
		             keys[i].jwk.n + R"(","e":")" + keys[i].jwk.e + R"("})";
	}
	jwks_json += "]}";
	http.next_response = IHttpClient::Response {200, jwks_json};

	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// Present token signed by key #5 (index 4) at t=1035 (triggers refresh)
	const auto token1 = Sign(keys[4], 2000, 1035);
	CHECK(ValidateToken(token1, BaseOpts(1035), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);

	// Consecutive verification for key #5 must also succeed directly from cache
	const auto token2 = Sign(keys[4], 2000, 1036);
	CHECK(ValidateToken(token2, BaseOpts(1036), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: cold miss during fresh document window does not starve budget and returns UnknownKid (F1)",
          "[validator][cold-miss][starvation][f1]") {
	JwksCache cache(30);
	const auto &known_key = GetValidatorKey();
	// IdP fetch succeeds at t=1000
	cache.RecordJwksFetch(1000);
	cache.OnPassiveFetchSuccess(known_key.jwk.kid, {known_key.jwk}, 1000, "https://idp.test/jwks");

	FakeHttpClient http;
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// At t=1001, token arrives with unknown kid
	const auto stranger_key = GenerateValidatorKey("stranger-kid");
	const auto token = Sign(stranger_key, 2000, 1001);

	RefreshEvent refresh;
	const auto res = ValidateToken(token, BaseOpts(1001), ctx, &refresh);
	CHECK(res == VerifyResult::UnknownKid);
	// No network request attempted because fresh document exists
	CHECK(http.call_count == 0);
}

TEST_CASE("Validator: single transient absent response does not evict cached key; second consecutive absent response "
          "evicts (F2)",
          "[validator][corroborated-eviction][f2]") {
	const auto valid_key = GenerateValidatorKey("corroborated-kid");
	const auto other_key = GenerateValidatorKey("other-kid");
	const auto attacker_key = GenerateValidatorKey("corroborated-kid");

	JwksCache cache(30);
	cache.OnFetchSuccess("corroborated-kid", {valid_key.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	// IdP serves document omitting corroborated-kid
	std::string jwks_omitted = R"({"keys":[{"kid":")" + other_key.jwk.kid +
	                           R"(","kty":"RSA","use":"sig","alg":"RS256","n":")" + other_key.jwk.n + R"(","e":")" +
	                           other_key.jwk.e + R"("}]})";
	http.next_response = IHttpClient::Response {200, jwks_omitted};

	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// Attacker / invalid signature triggers refresh at t=1035
	TestKey forged {attacker_key.priv_pem, valid_key.jwk};
	const auto invalid_token = Sign(forged, 2000, 1035);
	RefreshEvent refresh1;
	const auto res1 = ValidateToken(invalid_token, BaseOpts(1035), ctx, &refresh1);
	CHECK(res1 == VerifyResult::InvalidSignature);
	CHECK(refresh1.reason == kReasonRefreshKidAbsent);
	CHECK(http.call_count == 1);

	// First absent observation: key must NOT be evicted! Legitimate token must still verify at t=1036!
	const auto legit_token = Sign(valid_key, 2000, 1036);
	CHECK(ValidateToken(legit_token, BaseOpts(1036), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);

	// Second absent observation at t=1070: another invalid token triggers refresh
	http.next_response = IHttpClient::Response {200, jwks_omitted};
	RefreshEvent refresh2;
	const auto res2 = ValidateToken(invalid_token, BaseOpts(1070), ctx, &refresh2);
	CHECK(res2 == VerifyResult::InvalidSignature);
	CHECK(refresh2.reason == kReasonRefreshKidEvicted);
	CHECK(http.call_count == 2);

	// Now key MUST be evicted after two consecutive corroborations
	const auto res3 = ValidateToken(legit_token, BaseOpts(1071), ctx);
	// Fresh document exists from t=1070 fetch; unknown kid returns UnknownKid
	CHECK(res3 == VerifyResult::UnknownKid);
}

TEST_CASE("Validator: multi-tenant caches partitioned by jwks_uri do not cross-talk (F3)",
          "[validator][multi-tenant][f3]") {
	const auto key_a = GenerateValidatorKey("shared-kid");
	const auto key_b = GenerateValidatorKey("shared-kid");

	JwksCache cache(30);
	FakeHttpClient http;

	ValidateContext ctx_a {http, cache, "https://tenant-a.com/jwks"};
	ValidateContext ctx_b {http, cache, "https://tenant-b.com/jwks"};

	// Seed tenant A with key_a
	cache.OnFetchSuccess("shared-kid", {key_a.jwk}, 1000, "https://tenant-a.com/jwks");

	// Tenant A verifies token signed with key_a
	const auto token_a = Sign(key_a, 2000, 1000);
	CHECK(ValidateToken(token_a, BaseOpts(1000), ctx_a) == VerifyResult::Ok);
	CHECK(http.call_count == 0);

	// Tenant B does NOT see tenant A's key (cold miss)
	std::string jwks_b = R"({"keys":[{"kid":"shared-kid","kty":"RSA","use":"sig","alg":"RS256","n":")" + key_b.jwk.n +
	                     R"(","e":")" + key_b.jwk.e + R"("}]})";
	http.next_response = IHttpClient::Response {200, jwks_b};

	const auto token_b = Sign(key_b, 2000, 1001);
	CHECK(ValidateToken(token_b, BaseOpts(1001), ctx_b) == VerifyResult::Ok);
	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: screening failure for published kid returns UnsupportedKeyType / UnusableKey and enters negative "
          "caching (F7)",
          "[validator][screening][unusable-key][f7]") {
	JwksCache cache(30);
	FakeHttpClient http;
	// EC P-521 is unsupported (only P-256 and P-384 supported)
	std::string p521_jwks = R"({"keys":[{"kid":"p521-kid","kty":"EC","crv":"P-521","use":"sig","x":"abc","y":"def"}]})";
	http.next_response = IHttpClient::Response {200, p521_jwks};

	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto key = GenerateValidatorKey("p521-kid");
	const auto token = Sign(key, 2000, 1000);

	const auto res = ValidateToken(token, BaseOpts(1000), ctx);
	CHECK(res == VerifyResult::UnusableKey);

	// MUST be placed in negative cache (lookup is RateLimited, preventing fetch amplification loop)
	const auto lookup = cache.Lookup("p521-kid", 1001, "https://idp.test/jwks");
	CHECK(lookup.status == JwksLookupStatus::RateLimited);
}

TEST_CASE("Validator: per-kid rate-limited lookup returns JwksThrottled (F8)",
          "[validator][rate-limited][throttled][f8]") {
	JwksCache cache(30);
	cache.OnFetchMiss("unknown-kid", 1000, kTestJwksUri);

	FakeHttpClient http;
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto key = GenerateValidatorKey("unknown-kid");
	const auto token = Sign(key, 2000, 1005);

	RefreshEvent refresh;
	const auto res = ValidateToken(token, BaseOpts(1005), ctx, &refresh);
	CHECK(res == VerifyResult::JwksThrottled);
	CHECK(refresh.reason == kReasonRefreshThrottled);
	CHECK(http.call_count == 0);
}

TEST_CASE("Validator: token with alg mismatch against cached kid returns NoMatchingKey without HTTP call (F9)",
          "[validator][alg-mismatch][no-matching-key][f9]") {
	const auto key = GenerateValidatorKey("rsa-kid");

	JwksCache cache(30);
	cache.OnFetchSuccess("rsa-kid", {key.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// Create token with alg="RS384" but kid="rsa-kid" (cached key is RSA RS256)
	const auto token = jwt::create<TraitsT>()
	                       .set_type("JWT")
	                       .set_key_id("rsa-kid")
	                       .set_issuer("https://idp.test")
	                       .set_subject("alice")
	                       .set_audience("api://quack")
	                       .set_issued_at(std::chrono::system_clock::time_point(std::chrono::seconds(1000)))
	                       .set_expires_at(std::chrono::system_clock::time_point(std::chrono::seconds(2000)))
	                       .sign(jwt::algorithm::rs384("", key.priv_pem, "", ""));

	VerifyOptions opts = BaseOpts(1000);
	opts.allowed_algorithms = {"RS256", "RS384"};

	const auto res = ValidateToken(token, opts, ctx);
	CHECK(res == VerifyResult::NoMatchingKey);
	CHECK(http.call_count == 0);
}

TEST_CASE("Validator: multi-candidate superseded commit refuses token and reports refresh_superseded",
          "[validator][rotation][concurrent-revocation-multi]") {
	const auto initial_key = GenerateValidatorKey("target-kid");
	const auto concurrent_key = GenerateValidatorKey("target-kid");
	const auto stale_key_1 = GenerateValidatorKey("target-kid");
	const auto stale_key_2 = GenerateValidatorKey("target-kid");

	JwksCache cache(30);
	cache.OnFetchSuccess("target-kid", {initial_key.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	// JWKS returns 2 keys for target-kid
	http.next_response = IHttpClient::Response {
	    200, std::string(R"({"keys":[)") + R"({"kid":"target-kid","kty":"RSA","use":"sig","alg":"RS256","n":")" +
	             stale_key_1.jwk.n + R"(","e":")" + stale_key_1.jwk.e + R"("},)" +
	             R"({"kid":"target-kid","kty":"RSA","use":"sig","alg":"RS256","n":")" + stale_key_2.jwk.n +
	             R"(","e":")" + stale_key_2.jwk.e + R"("}]})"};

	http.on_get = [&]() {
		cache.OnFetchSuccess("target-kid", {concurrent_key.jwk}, 1040, kTestJwksUri);
	};

	ValidateContext ctx {http, cache, "https://idp.test/jwks"};
	RefreshEvent refresh;
	const auto token = Sign(stale_key_2, 2000, 1050);
	const auto res = ValidateToken(token, BaseOpts(1050), ctx, &refresh);

	CHECK(res == VerifyResult::InvalidSignature);
	CHECK(refresh.reason == kReasonRefreshSuperseded);
}

TEST_CASE("Validator: alg mismatch on cached key triggers refresh and succeeds if document has matching key",
          "[validator][rotation][alg-mismatch-refresh]") {
	const auto old_key = GenerateValidatorKey("target-kid");
	const auto new_key = GenerateValidatorKey("target-kid");

	JwksCache cache(30);
	// Cached key has RS256
	cache.OnFetchSuccess("target-kid", {old_key.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	// IdP publishes updated key with RS384
	auto updated_jwk = new_key.jwk;
	updated_jwk.alg = "RS384";
	http.next_response = IHttpClient::Response {200, JwksWith(updated_jwk)};

	ValidateContext ctx {http, cache, "https://idp.test/jwks"};
	const auto token = jwt::create<TraitsT>()
	                       .set_type("JWT")
	                       .set_key_id("target-kid")
	                       .set_issuer("https://idp.test")
	                       .set_subject("alice")
	                       .set_audience("api://quack")
	                       .set_issued_at(std::chrono::system_clock::time_point(std::chrono::seconds(1050)))
	                       .set_expires_at(std::chrono::system_clock::time_point(std::chrono::seconds(2000)))
	                       .sign(jwt::algorithm::rs384("", new_key.priv_pem, "", ""));

	VerifyOptions opts = BaseOpts(1050);
	opts.allowed_algorithms = {"RS256", "RS384"};

	const auto res = ValidateToken(token, opts, ctx);
	CHECK(res == VerifyResult::Ok);
	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: alg mismatch on cached key records throttled refresh and returns NoMatchingKey during cooldown",
          "[validator][rotation][alg-mismatch-throttled]") {
	const auto old_key = GenerateValidatorKey("target-kid");
	const auto new_key = GenerateValidatorKey("target-kid");

	JwksCache cache(30);
	// Cached key has RS256 at t=1000
	cache.OnFetchSuccess("target-kid", {old_key.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	const auto token = jwt::create<TraitsT>()
	                       .set_type("JWT")
	                       .set_key_id("target-kid")
	                       .set_issuer("https://idp.test")
	                       .set_subject("alice")
	                       .set_audience("api://quack")
	                       .set_issued_at(std::chrono::system_clock::time_point(std::chrono::seconds(1010)))
	                       .set_expires_at(std::chrono::system_clock::time_point(std::chrono::seconds(2000)))
	                       .sign(jwt::algorithm::rs384("", new_key.priv_pem, "", ""));

	VerifyOptions opts = BaseOpts(1010);
	opts.allowed_algorithms = {"RS256", "RS384"};

	RefreshEvent refresh;
	const auto res = ValidateToken(token, opts, ctx, &refresh);
	CHECK(res == VerifyResult::NoMatchingKey);
	CHECK(refresh.reason == kReasonRefreshThrottled);
	CHECK(http.call_count == 0);
}

TEST_CASE("Validator: 5 candidate keys preserves signature-matching key for expired token",
          "[validator][rotation][prioritize-expired]") {
	const auto k1 = GenerateValidatorKey("target-kid");
	const auto k2 = GenerateValidatorKey("target-kid");
	const auto k3 = GenerateValidatorKey("target-kid");
	const auto k4 = GenerateValidatorKey("target-kid");
	const auto k5 = GenerateValidatorKey("target-kid");

	JwksCache cache(30);
	cache.OnFetchSuccess("target-kid", {k1.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {
	    200, std::string(R"({"keys":[)") + R"({"kid":"target-kid","kty":"RSA","use":"sig","alg":"RS256","n":")" +
	             k1.jwk.n + R"(","e":")" + k1.jwk.e + R"("},)" +
	             R"({"kid":"target-kid","kty":"RSA","use":"sig","alg":"RS256","n":")" + k2.jwk.n + R"(","e":")" +
	             k2.jwk.e + R"("},)" + R"({"kid":"target-kid","kty":"RSA","use":"sig","alg":"RS256","n":")" + k3.jwk.n +
	             R"(","e":")" + k3.jwk.e + R"("},)" +
	             R"({"kid":"target-kid","kty":"RSA","use":"sig","alg":"RS256","n":")" + k4.jwk.n + R"(","e":")" +
	             k4.jwk.e + R"("},)" + R"({"kid":"target-kid","kty":"RSA","use":"sig","alg":"RS256","n":")" + k5.jwk.n +
	             R"(","e":")" + k5.jwk.e + R"("}]})"};

	ValidateContext ctx {http, cache, "https://idp.test/jwks"};

	// Token signed by k5 is expired (exp=900, now=1050)
	const auto expired_token = Sign(k5, 900, 800);
	const auto res = ValidateToken(expired_token, BaseOpts(1050), ctx);

	// Must be recognized as Expired, NOT InvalidSignature (which would happen if k5 was trimmed)
	CHECK(res == VerifyResult::Expired);

	// And k5 is now cached, so a subsequent valid token with k5 passes with 0 HTTP calls
	const auto valid_token = Sign(k5, 2000, 1051);
	CHECK(ValidateToken(valid_token, BaseOpts(1051), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: 200 OK JWKS refresh corroborates and evicts absent sibling keys",
          "[validator][sibling][corroborated-eviction]") {
	JwksCache cache(30);
	const auto ka1 = GenerateValidatorKey("kid-a");
	const auto ka2 = GenerateValidatorKey("kid-a");
	const auto ka3 = GenerateValidatorKey("kid-a");
	const auto kb = GenerateValidatorKey("kid-b");

	// Cache initially has both kid-a (ka1) and kid-b (kb)
	cache.OnFetchSuccess("kid-a", {ka1.jwk}, 1000, kTestJwksUri);
	cache.OnFetchSuccess("kid-b", {kb.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	// 1st JWKS response: kid-a has ka2, but kid-b is absent
	http.next_response = IHttpClient::Response {
	    200, std::string(R"({"keys":[)") + R"({"kid":"kid-a","kty":"RSA","use":"sig","alg":"RS256","n":")" + ka2.jwk.n +
	             R"(","e":")" + ka2.jwk.e + R"("}]})"};

	ValidateContext ctx {http, cache, kTestJwksUri};

	// Token signed by ka2 triggers refresh of kid-a at t=1050
	const auto token_a2 = Sign(ka2, 2000, 1050);
	CHECK(ValidateToken(token_a2, BaseOpts(1050), ctx) == VerifyResult::Ok);

	// After 1st refresh: kid-b was absent once, but NOT yet evicted (corroboration requirement)
	CHECK(cache.Lookup("kid-b", 1051, kTestJwksUri).status == JwksLookupStatus::Hit);

	// 2nd JWKS response at t=1100: kid-a rotates to ka3, kid-b is STILL absent
	http.next_response = IHttpClient::Response {
	    200, std::string(R"({"keys":[)") + R"({"kid":"kid-a","kty":"RSA","use":"sig","alg":"RS256","n":")" + ka3.jwk.n +
	             R"(","e":")" + ka3.jwk.e + R"("}]})"};

	const auto token_a3 = Sign(ka3, 2000, 1100);
	CHECK(ValidateToken(token_a3, BaseOpts(1100), ctx) == VerifyResult::Ok);

	// After 2nd refresh: kid-b absence is corroborated across 2 consecutive distinct 200 OK refreshes -> EVICTED!
	CHECK(cache.Lookup("kid-b", 1101, kTestJwksUri).status == JwksLookupStatus::Miss);
}

TEST_CASE("Validator: present non-signing sibling key (use=enc) increments absent count and is evicted",
          "[validator][sibling][enc-retention]") {
	JwksCache cache(30);
	const auto ka1 = GenerateValidatorKey("kid-a");
	const auto ka2 = GenerateValidatorKey("kid-a");
	const auto ka3 = GenerateValidatorKey("kid-a");
	const auto kb = GenerateValidatorKey("kid-enc");

	// Cache initially has both kid-a and kid-enc
	cache.OnFetchSuccess("kid-a", {ka1.jwk}, 1000, kTestJwksUri);
	cache.OnFetchSuccess("kid-enc", {kb.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	// 1st JWKS response: kid-a has ka2, AND kid-enc is present with use="enc"
	http.next_response = IHttpClient::Response {
	    200, std::string(R"({"keys":[)") + R"({"kid":"kid-a","kty":"RSA","use":"sig","alg":"RS256","n":")" + ka2.jwk.n +
	             R"(","e":")" + ka2.jwk.e + R"("},)" +
	             R"({"kid":"kid-enc","kty":"RSA","use":"enc","alg":"RSA-OAEP","n":")" + kb.jwk.n + R"(","e":")" +
	             kb.jwk.e + R"("}]})"};

	ValidateContext ctx {http, cache, kTestJwksUri};

	// Token signed by ka2 triggers refresh of kid-a at t=1050
	const auto token_a2 = Sign(ka2, 2000, 1050);
	CHECK(ValidateToken(token_a2, BaseOpts(1050), ctx) == VerifyResult::Ok);

	// 2nd JWKS response at t=1100: kid-a rotates to ka3, kid-enc is STILL present with use="enc"
	http.next_response = IHttpClient::Response {
	    200, std::string(R"({"keys":[)") + R"({"kid":"kid-a","kty":"RSA","use":"sig","alg":"RS256","n":")" + ka3.jwk.n +
	             R"(","e":")" + ka3.jwk.e + R"("},)" +
	             R"({"kid":"kid-enc","kty":"RSA","use":"enc","alg":"RSA-OAEP","n":")" + kb.jwk.n + R"(","e":")" +
	             kb.jwk.e + R"("}]})"};

	const auto token_a3 = Sign(ka3, 2000, 1100);
	CHECK(ValidateToken(token_a3, BaseOpts(1100), ctx) == VerifyResult::Ok);

	// kid-enc is only published with use="enc" (no signing keys), so after 2 consecutive refreshes
	// its stale cached signing key is authoritatively evicted!
	CHECK(cache.Lookup("kid-enc", 1101, kTestJwksUri).status == JwksLookupStatus::Miss);
}

TEST_CASE("Validator: cold miss with 5 same-kid keys preserves token-matching key even if 5th in document",
          "[validator][cold-miss][5-keys]") {
	JwksCache cache(30);
	const auto k1 = GenerateValidatorKey("5key-kid");
	const auto k2 = GenerateValidatorKey("5key-kid");
	const auto k3 = GenerateValidatorKey("5key-kid");
	const auto k4 = GenerateValidatorKey("5key-kid");
	const auto k5 = GenerateValidatorKey("5key-kid");

	FakeHttpClient http;
	http.next_response = IHttpClient::Response {
	    200, std::string(R"({"keys":[)") + R"({"kid":"5key-kid","kty":"RSA","use":"sig","alg":"RS256","n":")" +
	             k1.jwk.n + R"(","e":")" + k1.jwk.e + R"("},)" +
	             R"({"kid":"5key-kid","kty":"RSA","use":"sig","alg":"RS256","n":")" + k2.jwk.n + R"(","e":")" +
	             k2.jwk.e + R"("},)" + R"({"kid":"5key-kid","kty":"RSA","use":"sig","alg":"RS256","n":")" + k3.jwk.n +
	             R"(","e":")" + k3.jwk.e + R"("},)" +
	             R"({"kid":"5key-kid","kty":"RSA","use":"sig","alg":"RS256","n":")" + k4.jwk.n + R"(","e":")" +
	             k4.jwk.e + R"("},)" + R"({"kid":"5key-kid","kty":"RSA","use":"sig","alg":"RS256","n":")" + k5.jwk.n +
	             R"(","e":")" + k5.jwk.e + R"("}]})"};

	ValidateContext ctx {http, cache, kTestJwksUri};

	// Token is signed by k5 (the 5th candidate key in the JWKS document)
	const auto token = Sign(k5, 2000, 1000);
	CHECK(ValidateToken(token, BaseOpts(1000), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);

	// Cached entry must retain k5
	const auto lookup = cache.Lookup("5key-kid", 1001, kTestJwksUri);
	REQUIRE(lookup.status == JwksLookupStatus::Hit);
	bool has_k5 = false;
	for (const auto &k : lookup.keys) {
		if (k.n == k5.jwk.n) {
			has_k5 = true;
			break;
		}
	}
	CHECK(has_k5);
}

TEST_CASE("Validator: forged token refresh on 5-key document preserves newly rotated 5th key for subsequent token",
          "[validator][refresh][5-keys-unverified]") {
	JwksCache cache(30);
	const auto k1 = GenerateValidatorKey("rotate-5k");
	const auto k2 = GenerateValidatorKey("rotate-5k");
	const auto k3 = GenerateValidatorKey("rotate-5k");
	const auto k4 = GenerateValidatorKey("rotate-5k");
	const auto k5 = GenerateValidatorKey("rotate-5k"); // Newly rotated 5th key

	// Initial cache has k1, k2, k3, k4
	cache.OnFetchSuccess("rotate-5k", {k1.jwk, k2.jwk, k3.jwk, k4.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	// IdP publishes k1..k5
	http.next_response = IHttpClient::Response {
	    200, std::string(R"({"keys":[)") + R"({"kid":"rotate-5k","kty":"RSA","use":"sig","alg":"RS256","n":")" +
	             k1.jwk.n + R"(","e":")" + k1.jwk.e + R"("},)" +
	             R"({"kid":"rotate-5k","kty":"RSA","use":"sig","alg":"RS256","n":")" + k2.jwk.n + R"(","e":")" +
	             k2.jwk.e + R"("},)" + R"({"kid":"rotate-5k","kty":"RSA","use":"sig","alg":"RS256","n":")" + k3.jwk.n +
	             R"(","e":")" + k3.jwk.e + R"("},)" +
	             R"({"kid":"rotate-5k","kty":"RSA","use":"sig","alg":"RS256","n":")" + k4.jwk.n + R"(","e":")" +
	             k4.jwk.e + R"("},)" + R"({"kid":"rotate-5k","kty":"RSA","use":"sig","alg":"RS256","n":")" + k5.jwk.n +
	             R"(","e":")" + k5.jwk.e + R"("}]})"};

	ValidateContext ctx {http, cache, kTestJwksUri};

	// A forged/garbage token for rotate-5k arrives at t=1050 (cooldown expired)
	const auto forged_token = "eyJhbGciOiJSUzI1NiIsImtpZCI6InJvdGF0ZS01ayJ9.eyJzdWIiOiJ4IiwiZXhwIjoyMDAwfQ.Zm9yZ2Vk";
	CHECK(ValidateToken(forged_token, BaseOpts(1050), ctx) == VerifyResult::InvalidSignature);
	CHECK(http.call_count == 1);

	// Immediately after at t=1051, a legitimate token signed by k5 arrives.
	// Even though the refresh was triggered by an unverifiable forged token, k5 (the new rotation)
	// must have been preserved in cache, allowing the valid token to verify without another fetch!
	const auto valid_k5_token = Sign(k5, 2000, 1051);
	CHECK(ValidateToken(valid_k5_token, BaseOpts(1051), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1); // No new network call!
}

TEST_CASE("Validator: passive sibling ingestion preserves newly rotated 5th key across JWKS fetch",
          "[validator][sibling][5-keys]") {
	JwksCache cache(30);
	const auto s1 = GenerateValidatorKey("shared-kid");
	const auto s2 = GenerateValidatorKey("shared-kid");
	const auto s3 = GenerateValidatorKey("shared-kid");
	const auto s4 = GenerateValidatorKey("shared-kid");
	const auto s5 = GenerateValidatorKey("shared-kid"); // 5th newly rotated key for shared-kid

	const auto other = GenerateValidatorKey("other-kid");

	// Initial cache has shared-kid with s1..s4
	cache.OnFetchSuccess("shared-kid", {s1.jwk, s2.jwk, s3.jwk, s4.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	// JWKS published on cold-miss of other-kid contains other-kid AND shared-kid with all 5 keys [s1, s2, s3, s4, s5]
	http.next_response = IHttpClient::Response {
	    200, std::string(R"({"keys":[)") + R"({"kid":"other-kid","kty":"RSA","use":"sig","alg":"RS256","n":")" +
	             other.jwk.n + R"(","e":")" + other.jwk.e + R"("},)" +
	             R"({"kid":"shared-kid","kty":"RSA","use":"sig","alg":"RS256","n":")" + s1.jwk.n + R"(","e":")" +
	             s1.jwk.e + R"("},)" + R"({"kid":"shared-kid","kty":"RSA","use":"sig","alg":"RS256","n":")" + s2.jwk.n +
	             R"(","e":")" + s2.jwk.e + R"("},)" +
	             R"({"kid":"shared-kid","kty":"RSA","use":"sig","alg":"RS256","n":")" + s3.jwk.n + R"(","e":")" +
	             s3.jwk.e + R"("},)" + R"({"kid":"shared-kid","kty":"RSA","use":"sig","alg":"RS256","n":")" + s4.jwk.n +
	             R"(","e":")" + s4.jwk.e + R"("},)" +
	             R"({"kid":"shared-kid","kty":"RSA","use":"sig","alg":"RS256","n":")" + s5.jwk.n + R"(","e":")" +
	             s5.jwk.e + R"("}]})"};

	ValidateContext ctx {http, cache, kTestJwksUri};

	// Cold miss on other-kid triggers fetch at t=1005 (after 2s fetch budget window) and ingests sibling shared-kid
	const auto other_token = Sign(other, 2000, 1005);
	CHECK(ValidateToken(other_token, BaseOpts(1005), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);

	// Now token signed by s5 arrives for shared-kid at t=1006.
	// It must verify directly from cache with ZERO new network calls!
	const auto s5_token = Sign(s5, 2000, 1006);
	CHECK(ValidateToken(s5_token, BaseOpts(1006), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);

	// Check cached keys directly: newly rotated s5 is present, and oldest s1 was evicted
	const auto shared_lookup = cache.Lookup("shared-kid", 1006, kTestJwksUri);
	REQUIRE(shared_lookup.status == JwksLookupStatus::Hit);
	REQUIRE(shared_lookup.keys.size() == 4);
	bool found_s5 = false;
	bool found_s1 = false;
	for (const auto &k : shared_lookup.keys) {
		if (k.n == s5.jwk.n) {
			found_s5 = true;
		}
		if (k.n == s1.jwk.n) {
			found_s1 = true;
		}
	}
	CHECK(found_s5);
	CHECK_FALSE(found_s1);
}

TEST_CASE("Validator: ES256 JWKS token validates with default VerifyOptions (empty allowed_algorithms)",
          "[validator][es256][default_alg]") {
	const auto ec_key = GenerateEcValidatorKey("ec-kid-1");
	JwksCache cache(30);
	FakeHttpClient http;
	http.next_response = IHttpClient::Response {
	    200, R"({"keys":[{"kty":"EC","kid":"ec-kid-1","use":"sig","alg":"ES256","crv":"P-256","x":")" + ec_key.jwk.x +
	             R"(","y":")" + ec_key.jwk.y + R"("}]})"};

	ValidateContext ctx {http, cache, kTestJwksUri};
	const auto token = SignEc(ec_key, 1700003600, 1700000000);

	// BaseOpts() has empty allowed_algorithms, representing default server configuration.
	CHECK(ValidateToken(token, BaseOpts(), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: EdDSA JWKS token validates with default VerifyOptions (empty allowed_algorithms)",
          "[validator][eddsa][default_alg]") {
	const auto ed_key = GenerateEd25519ValidatorKey("eddsa-kid-1");
	JwksCache cache(30);
	FakeHttpClient http;
	http.next_response = IHttpClient::Response {
	    200, R"({"keys":[{"kty":"OKP","kid":"eddsa-kid-1","use":"sig","alg":"EdDSA","crv":"Ed25519","x":")" +
	             ed_key.jwk.x + R"("}]})"};

	ValidateContext ctx {http, cache, kTestJwksUri};
	const auto token = SignEd25519(ed_key, 1700003600, 1700000000);

	CHECK(ValidateToken(token, BaseOpts(), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: cold unknown-kid fetch does not increment absence or evict unrelated cached keys",
          "[validator][cold_miss][absence_dos]") {
	const auto &legit_key = GetValidatorKey();
	JwksCache cache(30);
	// Legit key is cached and valid at t=1000
	cache.OnFetchSuccess(legit_key.jwk.kid, {legit_key.jwk}, 1000, kTestJwksUri);

	FakeHttpClient http;
	ValidateContext ctx {http, cache, kTestJwksUri};

	// Attacker token 1 with unknown kid "attacker-kid-1" arrives at t=1005 (after 2s budget window).
	// HTTP response is a partial JWKS that contains only "other-kid" (omits legit_key.jwk.kid).
	const auto other_key = GenerateValidatorKey("other-kid");
	http.next_response =
	    IHttpClient::Response {200, R"({"keys":[{"kty":"RSA","kid":"other-kid","use":"sig","alg":"RS256","n":")" +
	                                    other_key.jwk.n + R"(","e":")" + other_key.jwk.e + R"("}]})"};

	const auto attacker_key1 = GenerateValidatorKey("attacker-kid-1");
	const auto attacker_token1 = SignWithCustomKid(attacker_key1, "attacker-kid-1", 2000, 1005);
	CHECK(ValidateToken(attacker_token1, BaseOpts(1005), ctx) == VerifyResult::UnknownKid);
	CHECK(http.call_count == 1);

	// Attacker token 2 with another unknown kid "attacker-kid-2" arrives at t=1010 (after 2s budget window).
	// HTTP response still omits legit_key.jwk.kid.
	http.next_response =
	    IHttpClient::Response {200, R"({"keys":[{"kty":"RSA","kid":"other-kid","use":"sig","alg":"RS256","n":")" +
	                                    other_key.jwk.n + R"(","e":")" + other_key.jwk.e + R"("}]})"};
	const auto attacker_key2 = GenerateValidatorKey("attacker-kid-2");
	const auto attacker_token2 = SignWithCustomKid(attacker_key2, "attacker-kid-2", 2000, 1010);
	CHECK(ValidateToken(attacker_token2, BaseOpts(1010), ctx) == VerifyResult::UnknownKid);
	CHECK(http.call_count == 2);

	// Assert that legit_key was NOT evicted!
	// A legitimate token for legit_key must still verify directly from cache!
	const auto legit_token = Sign(legit_key, 2000, 1015);
	CHECK(ValidateToken(legit_token, BaseOpts(1015), ctx) == VerifyResult::Ok);
	CHECK(http.call_count == 2); // No new HTTP calls!
}

TEST_CASE("IngestJwksDocument stores every usable signing key per kid (JWKS prefetch)", "[validator][jwks]") {
	const auto a = GenerateValidatorKey("kid-a");
	const auto b = GenerateValidatorKey("kid-b");
	auto jwk_json = [](const Jwk &k, const std::string &use) {
		return std::string(R"({"kid":")") + k.kid + R"(","kty":"RSA","use":")" + use + R"(","alg":"RS256","n":")" +
		       k.n + R"(","e":")" + k.e + R"("})";
	};
	const std::string doc = R"({"keys":[)" + jwk_json(a.jwk, "sig") + "," + jwk_json(b.jwk, "sig") + "," +
	                        R"({"kid":"enc-1","kty":"RSA","use":"enc","alg":"RSA-OAEP","n":")" + a.jwk.n +
	                        R"(","e":"AQAB"},{"kid":"bad","kty":"RSA","use":"sig","alg":"RS256","n":"xx","e":"AQAB"}]})";
	JwksCache cache {30};
	std::string error;
	CHECK(quack_oauth::IngestJwksDocument(cache, doc, 1000, kTestJwksUri, error) == 2);
	CHECK(error.empty());
	CHECK(cache.Lookup("kid-a", 1001, kTestJwksUri).status == JwksLookupStatus::Hit);
	CHECK(cache.Lookup("kid-b", 1001, kTestJwksUri).status == JwksLookupStatus::Hit);
	CHECK(cache.Lookup("enc-1", 1001, kTestJwksUri).status != JwksLookupStatus::Hit);
	CHECK(cache.Lookup("bad", 1001, kTestJwksUri).status != JwksLookupStatus::Hit);
	CHECK(cache.Lookup("kid-a", 1001, "https://other/jwks").status != JwksLookupStatus::Hit);

	// a token signed with a prefetched key verifies without any network access
	struct NoNetwork : IHttpClient {
		Answer Get(std::string_view) override {
			FAIL("no fetch expected after a prefetch");
			return std::nullopt;
		}
		Answer Post(const PostRequest &) override {
			return std::nullopt;
		}
	} none;
	VerifyOptions opts;
	opts.expected_issuer = "https://idp.test";
	opts.expected_audience = "api://quack";
	opts.now_s = 1001;
	opts.allowed_algorithms = {"RS256"};
	ValidateContext ctx {none, cache, kTestJwksUri};
	CHECK(ValidateToken(Sign(b, 2000, 1000), opts, ctx) == VerifyResult::Ok);
}

TEST_CASE("IngestJwksDocument refuses documents without a usable signing key", "[validator][jwks]") {
	JwksCache cache {30};
	for (auto body : {"", "not json", "{}", R"({"keys":"x"})", R"({"keys":[]})",
	                  R"({"keys":[{"kid":"k","kty":"RSA","use":"sig","alg":"RS256","n":"xx","e":"AQAB"}]})",
	                  R"({"keys":[{"kid":"k","kty":"oct","k":"c2VjcmV0"}]})"}) {
		INFO(body);
		std::string error;
		CHECK(quack_oauth::IngestJwksDocument(cache, body, 1000, kTestJwksUri, error) == 0);
		CHECK_FALSE(error.empty());
	}
	CHECK(cache.Size() == 0);
}

TEST_CASE("Validator: a token without exp is refused without asking for keys again", "[validator][exp]") {
	const auto &k = GetValidatorKey();
	JwksCache cache(30);
	cache.OnFetchSuccess(k.jwk.kid, {k.jwk}, 1699999000, kTestJwksUri);
	FakeHttpClient http;
	ValidateContext ctx {http, cache, kTestJwksUri};
	const auto token = jwt::create<TraitsT>()
	                       .set_key_id(k.jwk.kid)
	                       .set_issuer("https://idp.test")
	                       .set_audience("api://quack")
	                       .sign(jwt::algorithm::rs256("", k.priv_pem, "", ""));
	CHECK(ValidateToken(token, BaseOpts(), ctx) == VerifyResult::NoExpiry);
	CHECK(http.call_count == 0);
}

// --- Age of cached signing keys: refreshed on use after an hour, not trusted for longer than a day -------------

namespace {

constexpr std::int64_t kFetched = 1700000000;
constexpr std::int64_t kHour = 3600;
constexpr std::int64_t kDay = 24 * kHour;

struct KeyAgeFixture {
	JwksCache cache {30};
	FakeHttpClient http;
	ValidateContext ctx {http, cache, kTestJwksUri};

	// The first token fetches the keys; the provider then answers `document`, or nothing.
	explicit KeyAgeFixture(const std::string &published) {
		http.next_response = IHttpClient::Response {200, published};
		REQUIRE(At(0) == VerifyResult::Ok);
		REQUIRE(http.call_count == 1);
		http.call_count = 0;
	}
	VerifyResult At(std::int64_t age, const TestKey &key = GetValidatorKey()) {
		const auto now_s = kFetched + age;
		return ValidateToken(Sign(key, now_s + 600, now_s), BaseOpts(now_s), ctx);
	}
};

std::string JwksWithTwo(const Jwk &a, const Jwk &b) {
	const auto first = JwksWith(a);
	return first.substr(0, first.size() - 2) + "," + JwksWith(b).substr(std::string("{\"keys\":[").size());
}

} // namespace

TEST_CASE("Validator: a cached key is confirmed by the provider after an hour of use", "[validator][key-age]") {
	KeyAgeFixture f(JwksWith(GetValidatorKey().jwk));
	CHECK(f.At(kHour - 1) == VerifyResult::Ok);
	CHECK(f.http.call_count == 0);
	CHECK(f.At(kHour) == VerifyResult::Ok);
	CHECK(f.http.call_count == 1);
	CHECK(f.At(kHour + 60) == VerifyResult::Ok);
	CHECK(f.At(2 * kHour - 1) == VerifyResult::Ok);
	CHECK(f.http.call_count == 1);
}

TEST_CASE("Validator: a key the provider withdrew is dropped after two refreshes", "[validator][key-age]") {
	KeyAgeFixture f(JwksWith(GetValidatorKey().jwk));
	f.http.next_response = IHttpClient::Response {200, JwksWith(GenerateValidatorKey("another-key").jwk)};
	f.At(kHour);
	CHECK(f.At(kHour + 30) != VerifyResult::Ok);
	CHECK(f.At(kHour + 60) != VerifyResult::Ok);
}

TEST_CASE("Validator: a key replaced under its kid is dropped with the refresh", "[validator][key-age]") {
	KeyAgeFixture f(JwksWith(GetValidatorKey().jwk));
	const auto replacement = GenerateValidatorKey(GetValidatorKey().jwk.kid);
	f.http.next_response = IHttpClient::Response {200, JwksWith(replacement.jwk)};
	CHECK(f.At(kHour) == VerifyResult::InvalidSignature);
	CHECK(f.At(kHour + 1, replacement) == VerifyResult::Ok);
}

TEST_CASE("Validator: a provider that is down locks nobody out for a day, and then the keys end",
          "[validator][key-age]") {
	KeyAgeFixture f(JwksWith(GetValidatorKey().jwk));
	const auto good = f.http.next_response;
	SECTION("no answer") {
		f.http.next_response = std::nullopt;
	}
	SECTION("an error") {
		f.http.next_response = IHttpClient::Response {503, ""};
	}
	SECTION("no document") {
		f.http.next_response = IHttpClient::Response {200, "<html>maintenance</html>"};
	}
	bool always = true;
	for (std::int64_t age = kHour; age < kDay; age += 60) {
		always = always && f.At(age) == VerifyResult::Ok;
	}
	CHECK(always);
	CHECK(f.http.call_count > 200);
	CHECK(f.http.call_count <= 23 * 12); // one user in five minutes waits for the provider
	CHECK(f.At(kDay) != VerifyResult::Ok);
	f.http.next_response = good;
	CHECK(f.At(kDay + 60) == VerifyResult::Ok);
}

TEST_CASE("Validator: one refresh confirms all keys of the document", "[validator][key-age]") {
	const auto other = GenerateValidatorKey("another-key");
	KeyAgeFixture f(JwksWithTwo(GetValidatorKey().jwk, other.jwk));
	CHECK(f.At(kHour) == VerifyResult::Ok);
	CHECK(f.http.call_count == 1);
	CHECK(f.At(kHour + 10, other) == VerifyResult::Ok);
	CHECK(f.http.call_count == 1);
}

TEST_CASE("Validator: a clock set back does not prolong the trust in a key", "[validator][key-age]") {
	KeyAgeFixture f(JwksWith(GetValidatorKey().jwk));
	f.http.next_response = std::nullopt;
	CHECK(f.At(-kHour) == VerifyResult::Ok);
	CHECK(f.http.call_count == 1);
	CHECK(f.At(-kDay) != VerifyResult::Ok);
}

// --- The clock is read again after a request ---------------------------------------------------------------------

TEST_CASE("Validator: a token that ends while the keys are fetched is refused", "[validator][clock]") {
	std::int64_t now_s = 1700000000;
	auto opts = BaseOpts(now_s);
	opts.clock = [&] {
		return now_s;
	};
	JwksCache cache(30);
	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, JwksWith(GetValidatorKey().jwk)};
	http.on_get = [&] {
		now_s += 20;
	};
	ValidateContext ctx {http, cache, kTestJwksUri};
	// the skew is 60 s: one token ends 61 s before the answer, the other 60 s
	CHECK(ValidateToken(Sign(GetValidatorKey(), now_s - 41, now_s - 600), opts, ctx) == VerifyResult::Expired);
	CHECK(http.call_count == 1);
	CHECK(ValidateToken(Sign(GetValidatorKey(), now_s - 60, now_s - 600), opts, ctx) == VerifyResult::Ok);
}

namespace {

// What a session whose requests are not allowed gets.
class RefusedHttpClient : public IHttpClient {
public:
	Answer Get(std::string_view) override {
		throw std::runtime_error("external access is off");
	}
	Ready ReadyFor(std::string_view) override {
		return Ready::REFUSED;
	}
};

} // namespace

TEST_CASE("Validator: a request that is not allowed is an error each time, no throttle answers instead",
          "[validator][access]") {
	const auto &k = GetValidatorKey();
	const auto unknown = GenerateValidatorKey("kid-unknown");
	const auto rotated = GenerateValidatorKey(k.jwk.kid);
	JwksCache cache(30);
	cache.OnFetchSuccess(k.jwk.kid, {k.jwk}, 1699999900, kTestJwksUri);
	RefusedHttpClient http;
	ValidateContext ctx {http, cache, kTestJwksUri};
	for (int i = 0; i < 2; i++) {
		CHECK_THROWS_AS(ValidateToken(Sign(unknown, 1700003600, 1700000000), BaseOpts(), ctx), std::runtime_error);
		CHECK_THROWS_AS(ValidateToken(Sign(rotated, 1700003600, 1700000000), BaseOpts(), ctx), std::runtime_error);
	}
	CHECK(cache.GetThrottledRefreshesCount() == 0);
	CHECK(cache.CanFetchJwks(1700000000));
	CHECK(ValidateToken(Sign(k, 1700003600, 1700000000), BaseOpts(), ctx) == VerifyResult::Ok);
}

TEST_CASE("Validator: a key that is only due for its confirmation needs no request that is not allowed",
          "[validator][access][key-age]") {
	const auto &k = GetValidatorKey();
	JwksCache cache(30);
	cache.OnFetchSuccess(k.jwk.kid, {k.jwk}, 1700000000 - 4000, kTestJwksUri);
	REQUIRE(cache.RefreshDue(k.jwk.kid, 1700000000, kTestJwksUri));
	RefusedHttpClient http;
	ValidateContext ctx {http, cache, kTestJwksUri};
	CHECK(ValidateToken(Sign(k, 1700003600, 1700000000), BaseOpts(), ctx) == VerifyResult::Ok);
}

TEST_CASE("Validator: after a failed refresh the keys count that are cached then", "[validator][rotation]") {
	const auto &old_key = GetValidatorKey();
	const auto new_key = GenerateValidatorKey(old_key.jwk.kid);
	const auto old_token = Sign(old_key, 1700003600, 1700000000);
	const auto new_token = Sign(new_key, 1700003600, 1700000000);
	for (const auto *token : {&old_token, &new_token}) {
		JwksCache cache(30);
		cache.OnFetchSuccess(old_key.jwk.kid, {old_key.jwk}, 1700000000 - 4000, kTestJwksUri);
		FakeHttpClient http; // no answer, and meanwhile another session has learned that the key was replaced
		http.on_get = [&] {
			cache.OnFetchSuccess(old_key.jwk.kid, {new_key.jwk}, 1700000001, kTestJwksUri);
		};
		ValidateContext ctx {http, cache, kTestJwksUri};
		CHECK(ValidateToken(*token, BaseOpts(), ctx) ==
		      (token == &old_token ? VerifyResult::InvalidSignature : VerifyResult::Ok));
		CHECK(http.call_count == 1);
	}
}

TEST_CASE("Validator: a key that ends during a failed refresh is not used", "[validator][key-age]") {
	const auto &k = GetValidatorKey();
	std::int64_t now = 1700000000;
	JwksCache cache(30);
	cache.OnFetchSuccess(k.jwk.kid, {k.jwk}, now - quack_oauth::kKeyMaxAgeSeconds + 5, kTestJwksUri);
	FakeHttpClient http;
	http.on_get = [&] {
		now += 10;
	};
	ValidateContext ctx {http, cache, kTestJwksUri};
	auto opts = BaseOpts();
	opts.clock = [&] {
		return now;
	};
	CHECK(ValidateToken(Sign(k, 1700003600, 1700000000), opts, ctx) == VerifyResult::JwksFetchFailed);
	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: a document is as fresh as its answer, not as its request", "[validator][rate-limit]") {
	const auto &k = GetValidatorKey();
	std::int64_t now = 1700000000;
	JwksCache cache(30);
	FakeHttpClient http;
	http.next_response = IHttpClient::Response {200, JwksWith(k.jwk)};
	http.on_get = [&] {
		now += 10;
	};
	ValidateContext ctx {http, cache, kTestJwksUri};
	auto opts = BaseOpts();
	opts.clock = [&] {
		return now;
	};
	CHECK(ValidateToken(Sign(k, 1700003600, 1700000000), opts, ctx) == VerifyResult::Ok);
	CHECK(ValidateToken(Sign(GenerateValidatorKey("kid-unknown"), 1700003600, 1700000000), BaseOpts(now), ctx) ==
	      VerifyResult::UnknownKid);
	CHECK(http.call_count == 1);
}

TEST_CASE("Validator: while the keys are on their way for somebody else, only who needs them is told to wait",
          "[validator][single-flight]") {
	struct Running : FakeHttpClient {
		Ready ReadyFor(std::string_view) override {
			return Ready::RUNNING;
		}
	} http;
	const auto &k = GetValidatorKey();
	const auto rotated = GenerateValidatorKey(k.jwk.kid);
	const auto unknown = GenerateValidatorKey("kid-unknown");
	JwksCache cache(30);
	cache.OnFetchSuccess(k.jwk.kid, {k.jwk}, 1700000000 - 4000, kTestJwksUri);
	cache.RecordJwksFetch(1700000000); // the running one
	ValidateContext ctx {http, cache, kTestJwksUri};
	CHECK(ValidateToken(Sign(k, 1700003600, 1700000000), BaseOpts(), ctx) == VerifyResult::Ok);
	CHECK(ValidateToken(Sign(k, 1700003600, 1700000000), BaseOpts(1700000010), ctx) == VerifyResult::Ok);
	CHECK(ValidateToken(Sign(rotated, 1700003600, 1700000000), BaseOpts(), ctx) == VerifyResult::JwksFetchRunning);
	CHECK(ValidateToken(Sign(unknown, 1700003600, 1700000000), BaseOpts(), ctx) == VerifyResult::JwksFetchRunning);
	CHECK(http.call_count == 0);
	CHECK(cache.GetThrottledRefreshesCount() == 0);
}
