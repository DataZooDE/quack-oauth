#pragma once

// The few quack wire messages the host sends to its own quack server (IDENTITY-CONTRACT §8). quack is
// a LOADed extension (P27): its C++ API is unreachable (the Windows release DLL exports none of it),
// so the host speaks quack's own protocol to its own `/quack` endpoint instead:
//   - CANCEL_REQUEST (wildcard query) then DISCONNECT_MESSAGE, addressed by the connection id the
//     authentication callback saw: I6 termination steps 2-4. quack runs AbortStatement + Interrupt
//     itself, then drops the connection.
//   - CONNECTION_REQUEST with a one-time host secret: the instance sentinel (F3).
//
// Encoded with DuckDB's own BinarySerializer exactly as quack 3bc63c0's QuackMessage::ToMemoryStream
// does: a header object {1 type, 2 connection_id, 3 client_query_id}, then the body object, both with
// storage compatibility v2.0.0. test/host/quack_wire_test.cpp pins the bytes; a quack bump must re-run
// it against the new build (it replaces the static_asserts on quack internals).

#include <cstdint>
#include <string>

namespace quack_oauth {
namespace wire {

// quack 3bc63c0 MessageType values (src/include/quack_message.hpp).
enum class MessageType : uint8_t {
	CONNECTION_REQUEST = 1,
	CONNECTION_RESPONSE = 2,
	SUCCESS_RESPONSE = 10,
	DISCONNECT_MESSAGE = 11,
	CANCEL_REQUEST = 12,
	ERROR_RESPONSE = 100,
};

// QUACK_VERSION at 3bc63c0: the server accepts a CONNECTION_REQUEST whose [min, max] includes it.
constexpr uint64_t kQuackProtocolVersion = 3;

// CANCEL_REQUEST for whatever statement runs on `connection_id` (query_uuid 0 is quack's wildcard).
std::string EncodeCancel(const std::string &connection_id);
// DISCONNECT_MESSAGE for `connection_id`.
std::string EncodeDisconnect(const std::string &connection_id);
// CONNECTION_REQUEST with `auth_string` as the client's credential. quack hashes `client_id` with its
// per-server key (quack_active_connections().client_id_hash), so it is no marker on its own.
std::string EncodeConnectionRequest(const std::string &auth_string, const std::string &client_duckdb_version,
                                    const std::string &client_platform, const std::string &client_id,
                                    uint64_t heartbeat_timeout_seconds);

struct Response {
	uint8_t type = 0;
	std::string error; // ERROR_RESPONSE: quack's message ("Invalid connection id", ...)
	bool Is(MessageType t) const {
		return type == static_cast<uint8_t>(t);
	}
};

// Decodes the header of quack's answer and, for an ERROR_RESPONSE, its message. Throws on bytes that
// are not a quack message.
Response DecodeResponse(const std::string &bytes);

} // namespace wire
} // namespace quack_oauth
