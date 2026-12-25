#include <catch2/catch_test_macros.hpp>

#include <cstdint>

#include "device_code.hpp"

using quack_oauth::DeviceAuthorizationRequest;
using quack_oauth::ParseDeviceAuthorizationResponse;
using quack_oauth::PollingTime;
using quack_oauth::PollPauses;
using quack_oauth::TerminalText;

TEST_CASE("ParseDeviceAuthorizationResponse: full body", "[device-code][parse]") {
	const auto r = ParseDeviceAuthorizationResponse(R"({
	  "device_code": "DC-abc-123",
	  "user_code": "WGYJ-NBCM",
	  "verification_uri": "https://idp.test/device",
	  "verification_uri_complete": "https://idp.test/device?code=WGYJ-NBCM",
	  "expires_in": 600,
	  "interval": 5
	})");
	REQUIRE(r.has_value());
	CHECK(r->device_code == "DC-abc-123");
	CHECK(r->user_code == "WGYJ-NBCM");
	CHECK(r->verification_uri == "https://idp.test/device");
	CHECK(r->verification_uri_complete == "https://idp.test/device?code=WGYJ-NBCM");
	CHECK(r->expires_in == 600);
	CHECK(r->interval == 5);
}

TEST_CASE("ParseDeviceAuthorizationResponse: missing required fields → nullopt", "[device-code][parse][error]") {
	CHECK_FALSE(ParseDeviceAuthorizationResponse(R"({"device_code": "x", "user_code": "y"})").has_value());
	CHECK_FALSE(ParseDeviceAuthorizationResponse(R"({"user_code": "y", "verification_uri": "z"})").has_value());
	CHECK_FALSE(ParseDeviceAuthorizationResponse("not json").has_value());
	const auto deep = std::string(100, '[') + std::string(100, ']');
	CHECK_FALSE(ParseDeviceAuthorizationResponse(
	                R"({"device_code": "x", "user_code": "y", "verification_uri": "z", "x": )" + deep + "}")
	                .has_value());
}

TEST_CASE("ParseDeviceAuthorizationResponse: defaults interval to 5s", "[device-code][parse]") {
	const auto r = ParseDeviceAuthorizationResponse(R"({
	  "device_code": "x", "user_code": "y", "verification_uri": "z",
	  "expires_in": 600
	})");
	REQUIRE(r.has_value());
	CHECK(r->interval == 5);
}

TEST_CASE("DeviceAuthorizationRequest: a public client", "[device-code]") {
	const auto request = DeviceAuthorizationRequest("https://idp.test/device", "app%id", "", "openid a:b");
	CHECK(request.url == "https://idp.test/device");
	CHECK(request.content_type == "application/x-www-form-urlencoded");
	CHECK(request.body == "client_id=app%25id&scope=openid%20a%3Ab");
	CHECK(request.basic_user.empty());
}

TEST_CASE("DeviceAuthorizationRequest: a client with a secret", "[device-code]") {
	const auto request = DeviceAuthorizationRequest("https://idp.test/device", "c", "s", "");
	CHECK(request.body == "client_id=c");
	CHECK(request.basic_user == "c");
	CHECK(request.basic_pass == "s");
}

TEST_CASE("PollPauses: longer when the site asks for it, and while it does not answer", "[device-code]") {
	PollPauses pauses(5);
	CHECK(pauses.Next() == 5);
	pauses.SlowDown();
	CHECK(pauses.Next() == 10);
	pauses.NoAnswer();
	CHECK(pauses.Next() == 20);
	pauses.NoAnswer();
	CHECK(pauses.Next() == 40);
	pauses.NoAnswer();
	CHECK(pauses.Next() == 60);
	pauses.Answered();
	CHECK(pauses.Next() == 10);
}

TEST_CASE("PollPauses: from 1 to 60 seconds", "[device-code]") {
	CHECK(PollPauses(1).Next() == 1);
	CHECK(PollPauses(0).Next() == 5);
	CHECK(PollPauses(-3).Next() == 5);
	PollPauses pauses(INT64_MAX);
	pauses.SlowDown();
	for (int i = 0; i < 100; i++) {
		pauses.NoAnswer();
	}
	CHECK(pauses.Next() == 60);
}

TEST_CASE("PollingTime", "[device-code]") {
	CHECK(PollingTime(900) == 900);
	CHECK(PollingTime(0) == 600);
	CHECK(PollingTime(-1) == 600);
	CHECK(PollingTime(INT64_MAX) == 86400);
}

TEST_CASE("TerminalText: no control characters", "[device-code]") {
	CHECK(TerminalText("AB\x1b[2J\r\n\x07\x7f"
	                   "C") == "AB[2JC");
	CHECK(TerminalText("a\xc2\x9b"
	                   "2Jb") == "a2Jb");
	CHECK(TerminalText("gr\xc3\xbc\xc3\x9f \xc2\xa9") == "gr\xc3\xbc\xc3\x9f \xc2\xa9");
}
