// The bytes of the token requests. Sites are picky: they stay as they were before datazoo-http.
#include <catch2/catch_test_macros.hpp>

#include "datazoo/http/redactor.hpp"

#include "token_site.hpp"

using datazoo::oauth2::MakeTokenRequest;
using datazoo::oauth2::Params;
using quack_oauth::MakeTokenSite;
using quack_oauth::TokenSite;
using quack_oauth::WithClientInBody;

namespace {

const Params CREDENTIALS = {{"grant_type", "client_credentials"}, {"scope", "a:b c"}};
const Params REFRESH = {{"grant_type", "refresh_token"}, {"refresh_token", "r/+"}};

std::string Body(const TokenSite &site, const Params &grant) {
	return MakeTokenRequest(site.provider, site.client, grant).request.body;
}

std::string Login(const TokenSite &site) {
	return MakeTokenRequest(site.provider, site.client, REFRESH).authorization;
}

} // namespace

TEST_CASE("token site: client credentials", "[token-site]") {
	const auto site = MakeTokenSite("https://idp.test/token?a=%2F", "app%id", "s:/ +", "a:b c");
	const auto sent = MakeTokenRequest(site.provider, site.client, CREDENTIALS);
	CHECK(sent.request.method == "POST");
	CHECK(sent.request.target == "/token?a=%2F");
	CHECK(sent.request.content_type == "application/x-www-form-urlencoded");
	CHECK(sent.request.body == "grant_type=client_credentials&scope=a%3Ab%20c");
	CHECK(sent.authorization == "Basic " + datazoo::http::Base64Encode("app%id:s:/ +"));
}

TEST_CASE("token site: a confidential client is in the header and in the body", "[token-site]") {
	const auto site = WithClientInBody(MakeTokenSite("https://idp.test/token", "app%id", "s", ""));
	CHECK(Body(site, REFRESH) == "grant_type=refresh_token&refresh_token=r%2F%2B&client_id=app%25id");
	CHECK(Login(site) == "Basic " + datazoo::http::Base64Encode("app%id:s"));
}

TEST_CASE("token site: a public client is in the body only", "[token-site]") {
	const auto site = WithClientInBody(MakeTokenSite("https://idp.test/token", "app", "", ""));
	CHECK(Body(site, REFRESH) == "grant_type=refresh_token&refresh_token=r%2F%2B&client_id=app");
	CHECK(Login(site).empty());
}

TEST_CASE("token site: a secret without a client id sends neither", "[token-site]") {
	const auto site = WithClientInBody(MakeTokenSite("https://idp.test/token", "", "s", ""));
	CHECK(Body(site, REFRESH) == "grant_type=refresh_token&refresh_token=r%2F%2B");
	CHECK(Login(site).empty());
}

TEST_CASE("token site: plain http only on this computer", "[token-site]") {
	const auto site = MakeTokenSite("http://idp.test/token", "app", "s", "");
	CHECK_THROWS_AS(MakeTokenRequest(site.provider, site.client, CREDENTIALS), std::invalid_argument);
	CHECK_NOTHROW(Body(MakeTokenSite("http://localhost:8080/token", "app", "s", ""), CREDENTIALS));
}
