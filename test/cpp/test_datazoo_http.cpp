// The extension links the shared HTTP library (datazoo-http): its URL parser and its default judgement of an answer.
#include <catch2/catch_test_macros.hpp>

#include "datazoo/http/exchange.hpp"

TEST_CASE("datazoo-http: a URL is split into origin and target", "[datazoo-http]") {
	const auto url = datazoo::http::ParseUrl("https://IdP.Example.com:8443/realms/a/certs?x=%2F#part");

	REQUIRE(url.origin.scheme == "https");
	REQUIRE(url.origin.host == "idp.example.com");
	REQUIRE(url.origin.port == 8443);
	REQUIRE(url.target == "/realms/a/certs?x=%2F");
}

TEST_CASE("datazoo-http: a 429 was not acted on by the site", "[datazoo-http]") {
	datazoo::http::Attempt answered;
	answered.response.status = 429;

	const auto judgement = datazoo::http::Policy().Judge(answered);

	REQUIRE(judgement.verdict == datazoo::http::Verdict::REFUSED);
	REQUIRE(judgement.throttled);
}
