// The answer of IHttpClient, and how an address is shown.
#include <catch2/catch_test_macros.hpp>

#include "http_client.hpp"

using quack_oauth::AddressForText;
using quack_oauth::IHttpClient;

TEST_CASE("an answer is a response, or the reason why there is none", "[http-client]") {
	const IHttpClient::Answer response = IHttpClient::Response {204, "body"};
	REQUIRE(response.has_value());
	CHECK(response->status_code == 204);
	CHECK((*response).body == "body");
	CHECK(response.Reason().empty());

	const auto none = IHttpClient::Answer::None("the connection was refused");
	CHECK_FALSE(none.has_value());
	CHECK_FALSE(none);
	CHECK(none.Reason() == "the connection was refused");

	CHECK_FALSE(IHttpClient::Answer(std::nullopt).has_value());
}

TEST_CASE("a client that only reads answers no POST", "[http-client]") {
	struct Reader : IHttpClient {
		Answer Get(std::string_view) override {
			return Response {200, ""};
		}
	} reader;
	CHECK_FALSE(reader.Post({}).has_value());
	CHECK(reader.ReadyFor("https://idp.test/keys") == IHttpClient::Ready::YES);
}

TEST_CASE("an address is shown without the values of its query and without a login", "[http-client]") {
	CHECK(AddressForText("https://idp.test/keys") == "https://idp.test/keys");
	CHECK(AddressForText("https://idp.test/keys?appid=abc&flag&x=1=2&&e=") ==
	      "https://idp.test/keys?appid=redacted&redacted&x=redacted&redacted&e=redacted");
	CHECK(AddressForText("https://user:pass@idp.test:8443/a@b?q=c@d") ==
	      "https://redacted@idp.test:8443/a@b?q=redacted");
	CHECK(AddressForText("https://idp.test/keys#access_token=abc") == "https://idp.test/keys");
	CHECK(AddressForText("") == "");
}
