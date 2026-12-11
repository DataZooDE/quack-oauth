// Wire-format contract for the quack messages the host sends to its own server (IDENTITY-CONTRACT §8).
// Test-only, never shipped.
//
// quack is a LOADed release file (P27), so the host cannot reach quack's C++ API; it ends a session with
// quack's own CANCEL_REQUEST then DISCONNECT_MESSAGE and plants its instance sentinel with a
// CONNECTION_REQUEST. These goldens are the bytes quack 3bc63c0's QuackMessage::ToMemoryStream writes
// for the same messages (DuckDB BinarySerializer: little-endian u16 field ids, LEB128 integers,
// length-prefixed strings, 0xFFFF object terminator, defaults omitted; an unset optional_idx is
// UINT64_MAX). They replace the static_asserts on quack internals: a quack or DuckDB bump that changes
// a type number, a field id or the encoding turns this red before any E2E test runs. The E2E tests
// (test_sc_authn.py, I6 and F3) prove the pinned release build accepts them.

#define CATCH_CONFIG_MAIN
#include "catch.hpp"

#include <string>

#include "quack_oauth_wire.hpp"

using namespace quack_oauth::wire;

namespace {

std::string Hex(const std::string &bytes) {
	static const char *digits = "0123456789abcdef";
	std::string out;
	for (unsigned char c : bytes) {
		out.push_back(digits[c >> 4]);
		out.push_back(digits[c & 0xF]);
	}
	return out;
}

std::string Unhex(const std::string &hex) {
	std::string out;
	for (size_t i = 0; i + 1 < hex.size(); i += 2) {
		out.push_back(static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16)));
	}
	return out;
}

// An unset optional_idx: UINT64_MAX as unsigned LEB128.
const std::string kNoQueryId = "ffffffffffffffffff01";
const std::string kEnd = "ffff";

// MessageHeader {1 type, 2 connection_id, 3 client_query_id} for connection id "abc".
std::string HeaderAbc(const std::string &type) {
	return "0100" + type + "0200" + "03616263" + "0300" + kNoQueryId + kEnd;
}

} // namespace

TEST_CASE("quack 3bc63c0 message type numbers", "[wire]") {
	CHECK(static_cast<int>(MessageType::CONNECTION_REQUEST) == 1);
	CHECK(static_cast<int>(MessageType::CONNECTION_RESPONSE) == 2);
	CHECK(static_cast<int>(MessageType::SUCCESS_RESPONSE) == 10);
	CHECK(static_cast<int>(MessageType::DISCONNECT_MESSAGE) == 11);
	CHECK(static_cast<int>(MessageType::CANCEL_REQUEST) == 12);
	CHECK(static_cast<int>(MessageType::ERROR_RESPONSE) == 100);
	CHECK(kQuackProtocolVersion == 3);
}

TEST_CASE("CANCEL_REQUEST: header, then {1 query_uuid = 0 (wildcard)}", "[wire]") {
	// hugeint_t is {upper (signed LEB128), lower (unsigned LEB128)}: 0 and 0.
	CHECK(Hex(EncodeCancel("abc")) == HeaderAbc("0c") + "0100" + "00" + "00" + kEnd);
}

TEST_CASE("DISCONNECT_MESSAGE: header, then an empty body", "[wire]") {
	CHECK(Hex(EncodeDisconnect("abc")) == HeaderAbc("0b") + kEnd);
}

TEST_CASE("CONNECTION_REQUEST: no connection id, fields 1-7 of ConnectionRequestMessage", "[wire]") {
	auto bytes = EncodeConnectionRequest("s", "v2.0.1", "linux_amd64", "c", 10);
	std::string header = "0100" "01" "0300" + kNoQueryId + kEnd; // connection_id "" is a default: omitted
	std::string body = "0100" "0173"                             // auth_string "s"
	                   "0200" "06" "76322e302e31"                // client_duckdb_version "v2.0.1"
	                   "0300" "0b" "6c696e75785f616d643634"      // client_platform "linux_amd64"
	                   "0400" "03"                               // min_supported_quack_version
	                   "0500" "03"                               // max_supported_quack_version
	                   "0600" "0163"                             // client_id "c"
	                   "0700" "0a"                               // heartbeat_timeout_seconds 10
	                   + kEnd;
	CHECK(Hex(bytes) == header + body);
}

TEST_CASE("a long connection id and a large heartbeat use multi-byte lengths and LEB128", "[wire]") {
	std::string id(200, 'x'); // quack's ids are 64 hex chars; 200 forces a two-byte length
	auto hex = Hex(EncodeDisconnect(id));
	CHECK(hex.substr(0, 12) == "0100" "0b" "0200" "c8");
	CHECK(hex.substr(12, 2) == "01"); // 200 = 0xc8 0x01 in LEB128
	auto conn = Hex(EncodeConnectionRequest("", "", "", "", 300));
	CHECK(conn.find("0700" "ac02") != std::string::npos); // 300 = 0xac 0x02
	// empty strings are defaults: the body starts at field 4 (min_supported_quack_version)
	CHECK(conn.find(kEnd + "0400" "03") != std::string::npos);
}

TEST_CASE("quack's answers decode", "[wire]") {
	SECTION("SUCCESS_RESPONSE") {
		auto r = DecodeResponse(Unhex(HeaderAbc("0a") + kEnd));
		CHECK(r.Is(MessageType::SUCCESS_RESPONSE));
		CHECK(r.error.empty());
	}
	SECTION("ERROR_RESPONSE carries quack's message") {
		std::string message = "Invalid connection id";
		std::string body = "0100" "15" + Hex(message) + "0200" "00" + kEnd; // 21 chars; the rest is skipped
		auto r = DecodeResponse(Unhex(HeaderAbc("64") + body));
		CHECK(r.Is(MessageType::ERROR_RESPONSE));
		CHECK(r.error == message);
	}
	SECTION("CONNECTION_RESPONSE") {
		auto r = DecodeResponse(Unhex(HeaderAbc("02") + "0300" "03" + kEnd));
		CHECK(r.Is(MessageType::CONNECTION_RESPONSE));
	}
	SECTION("garbage is refused") {
		CHECK_THROWS(DecodeResponse(std::string()));
		CHECK_THROWS(DecodeResponse(Unhex("0100")));
	}
}
