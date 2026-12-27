// Unit & live-host tests for QuackOauthIssuer::static_jwks_json (offline ES256 verification).

#include "catch.hpp"
#include "host_fixtures.hpp"

#include <chrono>
#include <vector>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

namespace {

using namespace duckdb;
using namespace quack_oauth_test;

struct EcTestKey {
	string priv_pem;
	string pub_pem;
	string kid;
	string jwks_json;
};

EcTestKey GenerateEcP256Key(const string &kid) {
	EVP_PKEY *pkey = EVP_EC_gen("P-256");
	REQUIRE(pkey != nullptr);

	auto dump_pem = [](EVP_PKEY *k, bool priv) {
		BIO *bio = BIO_new(BIO_s_mem());
		REQUIRE(bio != nullptr);
		int ok = priv ? PEM_write_bio_PrivateKey(bio, k, nullptr, nullptr, 0, nullptr, nullptr)
		              : PEM_write_bio_PUBKEY(bio, k);
		REQUIRE(ok == 1);
		char *data = nullptr;
		long len = BIO_get_mem_data(bio, &data);
		string out(data, static_cast<size_t>(len));
		BIO_free(bio);
		return out;
	};

	auto coord_b64 = [](EVP_PKEY *k, const char *param) {
		BIGNUM *bn = nullptr;
		REQUIRE(EVP_PKEY_get_bn_param(k, param, &bn) == 1);
		std::vector<unsigned char> buf(32, 0);
		int written = BN_bn2binpad(bn, buf.data(), 32);
		REQUIRE(written == 32);
		BN_free(bn);
		return B64UrlNoPad(string(buf.begin(), buf.end()));
	};

	EcTestKey out;
	out.kid = kid;
	out.priv_pem = dump_pem(pkey, true);
	out.pub_pem = dump_pem(pkey, false);
	const string x = coord_b64(pkey, OSSL_PKEY_PARAM_EC_PUB_X);
	const string y = coord_b64(pkey, OSSL_PKEY_PARAM_EC_PUB_Y);
	out.jwks_json = R"({"keys":[{"kty":"EC","use":"sig","alg":"ES256","crv":"P-256","kid":")" + kid + R"(","x":")" +
	                x + R"(","y":")" + y + R"("}]})";
	EVP_PKEY_free(pkey);
	return out;
}

string SignEs256Jwt(const EcTestKey &k, const string &iss, const string &sub, const string &aud, int64_t iat_s,
                    int64_t exp_s, const string &kid_override = "", const vector<string> &roles = {}) {
	auto b = jwt::create<TraitsT>()
	             .set_type("JWT")
	             .set_key_id(kid_override.empty() ? k.kid : kid_override)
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
	return b.sign(jwt::algorithm::es256(k.pub_pem, k.priv_pem, "", ""));
}

QuackOauthHostOptions StaticOptions(const string &static_jwks, const string &jwks_uri = "") {
	QuackOauthHostOptions options;
	options.listen_uri = "quack:localhost:0";
	QuackOauthIssuer issuer;
	issuer.issuer = "urn:erpl-outpost:paired-gateway";
	issuer.audience = "erpl-outpost-loopback";
	issuer.jwks_uri = jwks_uri;
	issuer.static_jwks_json = static_jwks;
	options.identity.issuers = {issuer};
	options.identity.sweep_interval_ms = 600000;
	options.identity.clock_skew_s = 5;
	options.identity.min_iat_s = 0;
	options.identity.allow_key_fetch_without_external_access = false;
	return options;
}

} // namespace

TEST_CASE("static_jwks_json: verifies valid ES256 JWT offline and rejects invalid tokens", "[host][static_jwks]") {
	auto good_key = GenerateEcP256Key("static-es256-1");
	auto wrong_key = GenerateEcP256Key("static-es256-2");
	auto db = OpenDb();
	auto host = QuackOauthHost::Start(*db->instance, StaticOptions(good_key.jwks_json));
	// Turn off external access after Start to prove zero network access is ever needed for verification or prefetch.
	DBConfig::GetConfig(*db->instance).SetOptionByName("enable_external_access", Value::BOOLEAN(false));
	const auto now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
	                     .count();

	// Prefetch succeeds offline without hitting any URL.
	auto prefetched = host->PrefetchJwks(std::chrono::milliseconds(1000));
	REQUIRE(prefetched.size() == 1);
	CHECK(prefetched[0].ok);
	CHECK(prefetched[0].kids == 1);

	// Valid ES256 token succeeds both via VerifyBearerToken and live Quack connect.
	const string valid =
	    SignEs256Jwt(good_key, "urn:erpl-outpost:paired-gateway", "tenant:alice", "erpl-outpost-loopback", now - 2,
	                 now + 300, "", {"paired-gateway-reader"});
	auto ok = host->VerifyBearerToken(valid);
	REQUIRE(ok.ok);
	CHECK(ok.principal.issuer == "urn:erpl-outpost:paired-gateway");
	CHECK(ok.principal.subject == "tenant:alice");
	CHECK(ok.principal.roles == vector<string> {"paired-gateway-reader"});

	auto conn = Connect(host->ListenUri(), valid);
	CHECK(conn.Is(quack_oauth::wire::MessageType::CONNECTION_RESPONSE));

	// Wrong key (different kid) fails with A002 (never A015 fetch error).
	const string wrong_kid = SignEs256Jwt(wrong_key, "urn:erpl-outpost:paired-gateway", "tenant:alice",
	                                      "erpl-outpost-loopback", now - 2, now + 300);
	auto r_wrong_kid = host->VerifyBearerToken(wrong_kid);
	CHECK_FALSE(r_wrong_kid.ok);
	CHECK(r_wrong_kid.error == quack_oauth::GwError::A002);

	// Wrong key masquerading under the trusted kid fails with A002.
	const string spoofed_kid = SignEs256Jwt(wrong_key, "urn:erpl-outpost:paired-gateway", "tenant:alice",
	                                        "erpl-outpost-loopback", now - 2, now + 300, good_key.kid);
	auto r_spoofed = host->VerifyBearerToken(spoofed_kid);
	CHECK_FALSE(r_spoofed.ok);
	CHECK(r_spoofed.error == quack_oauth::GwError::A002);

	// Tampered signature fails with A002 (mutate an interior byte, not trailing unused base64url padding bits).
	string tampered = valid;
	auto &sig_ch = tampered[tampered.size() - 5];
	sig_ch = (sig_ch == 'A') ? 'B' : 'A';
	auto r_tampered = host->VerifyBearerToken(tampered);
	CHECK_FALSE(r_tampered.ok);
	CHECK(r_tampered.error == quack_oauth::GwError::A002);

	// Expired token fails with A003.
	const string expired = SignEs256Jwt(good_key, "urn:erpl-outpost:paired-gateway", "tenant:alice",
	                                    "erpl-outpost-loopback", now - 600, now - 10);
	auto r_expired = host->VerifyBearerToken(expired);
	CHECK_FALSE(r_expired.ok);
	CHECK(r_expired.error == quack_oauth::GwError::A003);

	// Wrong audience fails with A004.
	const string wrong_aud =
	    SignEs256Jwt(good_key, "urn:erpl-outpost:paired-gateway", "tenant:alice", "wrong-aud", now - 2, now + 300);
	auto r_aud = host->VerifyBearerToken(wrong_aud);
	CHECK_FALSE(r_aud.ok);
	CHECK(r_aud.error == quack_oauth::GwError::A004);

	// Wrong issuer fails with A002.
	const string wrong_iss =
	    SignEs256Jwt(good_key, "https://other.issuer", "tenant:alice", "erpl-outpost-loopback", now - 2, now + 300);
	auto r_iss = host->VerifyBearerToken(wrong_iss);
	CHECK_FALSE(r_iss.ok);
	CHECK(r_iss.error == quack_oauth::GwError::A002);
}

TEST_CASE("static_jwks_json: enforces min_iat_s and never fetches jwks_uri", "[host][static_jwks]") {
	auto key = GenerateEcP256Key("static-es256-min-iat");
	LoopbackJwksServer jwks_server;
	auto db = OpenDb();
	const auto now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
	                     .count();
	auto opts = StaticOptions(key.jwks_json, jwks_server.Uri());
	opts.identity.min_iat_s = now;
	auto host = QuackOauthHost::Start(*db->instance, opts);

	auto prefetched = host->PrefetchJwks(std::chrono::milliseconds(1000));
	REQUIRE(prefetched.size() == 1);
	CHECK(prefetched[0].ok);
	CHECK(jwks_server.hits.load() == 0);

	// Token issued before min_iat_s must still be rejected.
	const string old_tok =
	    SignEs256Jwt(key, "urn:erpl-outpost:paired-gateway", "tenant:alice", "erpl-outpost-loopback", now - 60,
	                 now + 300);
	auto r_old = host->VerifyBearerToken(old_tok);
	CHECK_FALSE(r_old.ok);
	CHECK((r_old.error == quack_oauth::GwError::A003 || r_old.error == quack_oauth::GwError::A016));

	// Unknown kid must never trigger an HTTP fetch.
	const string unknown_kid =
	    SignEs256Jwt(key, "urn:erpl-outpost:paired-gateway", "tenant:alice", "erpl-outpost-loopback", now + 10,
	                 now + 300, "no-such-kid");
	auto r_unk = host->VerifyBearerToken(unknown_kid);
	CHECK_FALSE(r_unk.ok);
	CHECK(r_unk.error == quack_oauth::GwError::A002);
	CHECK(jwks_server.hits.load() == 0);
}

TEST_CASE("static_jwks_json: rejects malformed or unusable JWKS fail-closed at startup", "[host][static_jwks]") {
	auto valid_key = GenerateEcP256Key("valid-kid");
	const string enc_only = R"({"keys":[{"kty":"EC","use":"enc","alg":"ES256","crv":"P-256","kid":"k1","x":"AA","y":"BB"}]})";
	const string bad_coords = R"({"keys":[{"kty":"EC","use":"sig","alg":"ES256","crv":"P-256","kid":"k1","x":"not-valid","y":"not-valid"}]})";

	const vector<string> bad_docs = {
	    "not json at all",
	    "{}",
	    R"({"keys":[]})",
	    R"({"keys":"not-an-array"})",
	    enc_only,
	    bad_coords,
	};
	for (const auto &doc : bad_docs) {
		auto db = OpenDb();
		INFO("doc=" << doc);
		REQUIRE_THROWS(QuackOauthHost::Start(*db->instance, StaticOptions(doc)));
	}
	// Sanity: no issuer requires static_jwks_json to be empty when jwks_uri is empty.
	{
		auto db = OpenDb();
		REQUIRE_THROWS(QuackOauthHost::Start(*db->instance, StaticOptions("")));
	}
	// Valid doc still succeeds cleanly.
	{
		auto db = OpenDb();
		REQUIRE_NOTHROW(QuackOauthHost::Start(*db->instance, StaticOptions(valid_key.jwks_json)));
	}
}
