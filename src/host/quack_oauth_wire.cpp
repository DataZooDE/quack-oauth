#include "quack_oauth_wire.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/optional_idx.hpp"
#include "duckdb/common/serializer/binary_deserializer.hpp"
#include "duckdb/common/serializer/binary_serializer.hpp"
#include "duckdb/common/serializer/memory_stream.hpp"
#include "duckdb/common/types/hugeint.hpp"
#include "duckdb/storage/storage_info.hpp"

namespace quack_oauth {
namespace wire {

using duckdb::BinaryDeserializer;
using duckdb::BinarySerializer;
using duckdb::MemoryStream;
using duckdb::optional_idx;

namespace {

// QuackWireSerializationOptions() at 3bc63c0.
duckdb::SerializationOptions WireOptions() {
	duckdb::SerializationOptions options;
	options.storage_compatibility = duckdb::StorageCompatibility::FromIndex(duckdb::StorageVersion::V2_0_0);
	return options;
}

// MessageHeader::Serialize at 3bc63c0: {1 type, 2 connection_id (default ""), 3 client_query_id}.
void WriteHeader(BinarySerializer &serializer, MessageType type, const std::string &connection_id) {
	serializer.Begin();
	serializer.WriteProperty<uint8_t>(1, "type", static_cast<uint8_t>(type));
	serializer.WritePropertyWithDefault<std::string>(2, "connection_id", connection_id);
	serializer.WriteProperty<optional_idx>(3, "client_query_id", optional_idx());
	serializer.End();
}

std::string Bytes(MemoryStream &stream) {
	return std::string(reinterpret_cast<const char *>(stream.GetData()), stream.GetPosition());
}

} // namespace

std::string EncodeCancel(const std::string &connection_id) {
	MemoryStream stream;
	BinarySerializer serializer(stream, WireOptions());
	WriteHeader(serializer, MessageType::CANCEL_REQUEST, connection_id);
	// CancelRequestMessage::Serialize: {1 query_uuid}; {0, 0} cancels whatever runs on the connection.
	serializer.Begin();
	serializer.WriteProperty<duckdb::hugeint_t>(1, "query_uuid", duckdb::hugeint_t(0));
	serializer.End();
	return Bytes(stream);
}

std::string EncodeDisconnect(const std::string &connection_id) {
	MemoryStream stream;
	BinarySerializer serializer(stream, WireOptions());
	WriteHeader(serializer, MessageType::DISCONNECT_MESSAGE, connection_id);
	// DisconnectMessage::Serialize: no fields.
	serializer.Begin();
	serializer.End();
	return Bytes(stream);
}

std::string EncodeConnectionRequest(const std::string &auth_string, const std::string &client_duckdb_version,
                                    const std::string &client_platform, const std::string &client_id,
                                    uint64_t heartbeat_timeout_seconds) {
	MemoryStream stream;
	BinarySerializer serializer(stream, WireOptions());
	WriteHeader(serializer, MessageType::CONNECTION_REQUEST, std::string());
	// ConnectionRequestMessage::Serialize at 3bc63c0, every field with its default.
	serializer.Begin();
	serializer.WritePropertyWithDefault<std::string>(1, "auth_string", auth_string);
	serializer.WritePropertyWithDefault<std::string>(2, "client_duckdb_version", client_duckdb_version);
	serializer.WritePropertyWithDefault<std::string>(3, "client_platform", client_platform);
	serializer.WritePropertyWithDefault<duckdb::idx_t>(4, "min_supported_quack_version", kQuackProtocolVersion);
	serializer.WritePropertyWithDefault<duckdb::idx_t>(5, "max_supported_quack_version", kQuackProtocolVersion);
	serializer.WritePropertyWithDefault<std::string>(6, "client_id", client_id);
	serializer.WritePropertyWithDefault<duckdb::idx_t>(7, "heartbeat_timeout_seconds", heartbeat_timeout_seconds);
	serializer.End();
	return Bytes(stream);
}

Response DecodeResponse(const std::string &bytes) {
	if (bytes.empty()) {
		throw duckdb::IOException("quack answered with an empty body");
	}
	MemoryStream in(reinterpret_cast<duckdb::data_ptr_t>(const_cast<char *>(bytes.data())), bytes.size());
	BinaryDeserializer deserializer(in);
	Response response;
	deserializer.Begin();
	response.type = deserializer.ReadProperty<uint8_t>(1, "type");
	deserializer.ReadPropertyWithDefault<std::string>(2, "connection_id");
	optional_idx client_query_id;
	deserializer.ReadProperty<optional_idx>(3, "client_query_id", client_query_id);
	deserializer.End();
	if (response.Is(MessageType::ERROR_RESPONSE)) {
		// ErrorResponse::Serialize: {1 message, 2 exception_type, 3 extra_info, 4 must_invalidate}
		deserializer.Begin();
		response.error = deserializer.ReadPropertyWithDefault<std::string>(1, "message");
	}
	return response;
}

} // namespace wire
} // namespace quack_oauth
