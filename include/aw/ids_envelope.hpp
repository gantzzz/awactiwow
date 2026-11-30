#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace aw {

// IDS socket-pair command 0x03. PBBridge and the other setup services travel
// inside this frame. Encoding it does not open a link or send anything.
inline constexpr std::uint8_t kIdsCommandProtobuf = 0x03;
inline constexpr std::uint8_t kIdsFlagExpectsPeerResponse = 0x01;
inline constexpr std::uint8_t kIdsFlagCompressed = 0x02;
inline constexpr std::uint8_t kIdsFlagWantsAppAck = 0x04;
inline constexpr std::uint8_t kIdsFlagHasExpiry = 0x08;
inline constexpr std::uint8_t kIdsFlagHasTopic = 0x10;
inline constexpr std::uint8_t kIdsFlagDidWakeHint = 0x20;

struct IdsProtobufMessage {
    std::uint32_t sequence = 0;
    std::uint16_t stream_id = 0;
    std::uint8_t flags = 0;
    std::optional<std::string> peer_response_identifier;
    std::string message_uuid;
    std::optional<std::string> topic;
    std::uint16_t protobuf_type = 0;
    bool response = false;
    std::vector<std::uint8_t> payload;
    std::optional<std::uint32_t> expiry_seconds;
};

[[nodiscard]] std::vector<std::uint8_t> encode_ids_protobuf(const IdsProtobufMessage& message);
[[nodiscard]] IdsProtobufMessage decode_ids_protobuf(std::span<const std::uint8_t> frame);

}  // namespace aw
