#pragma once

#include <cstdint>
#include <span>
#include <vector>

namespace aw {

struct IkePayload {
    // SK (46) and SKF (53) use this byte as the first encrypted payload type;
    // it is not a link to another cleartext payload.
    std::uint8_t next_payload = 0;
    bool critical = false;
    std::uint8_t payload_type = 0;
    std::vector<std::uint8_t> body;
};

struct IkePacket {
    std::vector<std::uint8_t> initiator_spi;
    std::vector<std::uint8_t> responder_spi;
    std::uint8_t next_payload = 0;
    std::uint8_t version = 0;
    std::uint8_t exchange_type = 0;
    std::uint8_t flags = 0;
    std::uint32_t message_id = 0;
    std::vector<IkePayload> payloads;
};

struct IkeHeader {
    std::vector<std::uint8_t> initiator_spi;
    std::vector<std::uint8_t> responder_spi;
    std::uint8_t next_payload = 0;
    std::uint8_t version = 0;
    std::uint8_t exchange_type = 0;
    std::uint8_t flags = 0;
    std::uint32_t message_id = 0;
    std::uint32_t length = 0;
};

[[nodiscard]] std::vector<std::uint8_t> encode_ike_header(
    std::span<const std::uint8_t> initiator_spi,
    std::span<const std::uint8_t> responder_spi,
    std::uint8_t next_payload,
    std::uint8_t version,
    std::uint8_t exchange_type,
    std::uint8_t flags,
    std::uint32_t message_id,
    std::span<const std::uint8_t> payload_bytes);

[[nodiscard]] IkeHeader decode_ike_header(std::span<const std::uint8_t> packet);

[[nodiscard]] std::vector<std::uint8_t> encode_ike_packet(
    std::span<const std::uint8_t> initiator_spi,
    std::span<const std::uint8_t> responder_spi,
    std::uint8_t next_payload,
    std::uint8_t version,
    std::uint8_t exchange_type,
    std::uint8_t flags,
    std::uint32_t message_id,
    std::span<const std::uint8_t> payload_bytes);

[[nodiscard]] IkePacket decode_ike_packet(std::span<const std::uint8_t> packet);

// Structural parser only. Callers must reject unsupported *critical* payload
// types before interpreting them. SK/SKF bodies remain opaque ciphertext.
[[nodiscard]] std::vector<IkePayload> parse_ike_payload_chain(
    std::uint8_t first_payload_type,
    std::span<const std::uint8_t> payload_bytes);

[[nodiscard]] std::vector<std::uint8_t> encode_ike_payload_chain(
    std::span<const IkePayload> payloads);


}  // namespace aw
