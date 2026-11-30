#include "aw/ids_envelope.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kEnvelopeHeaderBytes = 5;
constexpr std::size_t kEnvelopeMaxFrameBytes = 1048576;
constexpr std::size_t kEnvelopeMaxStringBytes = 65535;
constexpr std::uint8_t kKnownFlagsMask =
    kIdsFlagExpectsPeerResponse | kIdsFlagCompressed | kIdsFlagWantsAppAck |
    kIdsFlagHasExpiry | kIdsFlagHasTopic | kIdsFlagDidWakeHint;

[[nodiscard]] bool is_ascii_hex(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

[[nodiscard]] bool is_canonical_uuid_str(std::string_view value) noexcept {
    if (value.size() != 36) {
        return false;
    }
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (value[i] != '-') {
                return false;
            }
        } else if (!is_ascii_hex(value[i])) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool is_valid_utf8(std::string_view text) noexcept {
    std::size_t i = 0;
    const std::size_t n = text.size();
    while (i < n) {
        const auto b0 = static_cast<std::uint8_t>(text[i]);
        if (b0 <= 0x7fU) {
            ++i;
            continue;
        }
        std::size_t seq_len = 0;
        std::uint32_t cp = 0;
        std::uint32_t min_cp = 0;
        if (b0 >= 0xc2U && b0 <= 0xdfU) {
            seq_len = 2;
            cp = b0 & 0x1fU;
            min_cp = 0x80U;
        } else if (b0 >= 0xe0U && b0 <= 0xefU) {
            seq_len = 3;
            cp = b0 & 0x0fU;
            min_cp = 0x800U;
        } else if (b0 >= 0xf0U && b0 <= 0xf4U) {
            seq_len = 4;
            cp = b0 & 0x07U;
            min_cp = 0x10000U;
        } else {
            return false;
        }
        if (n - i < seq_len) {
            return false;
        }
        for (std::size_t k = 1; k < seq_len; ++k) {
            const auto bk = static_cast<std::uint8_t>(text[i + k]);
            if ((bk & 0xc0U) != 0x80U) {
                return false;
            }
            cp = (cp << 6) | (bk & 0x3fU);
        }
        if (cp < min_cp || cp > 0x10ffffU || (cp >= 0xd800U && cp <= 0xdfffU)) {
            return false;
        }
        i += seq_len;
    }
    return true;
}

[[nodiscard]] std::uint16_t read_be16(const std::uint8_t* ptr) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(ptr[0]) << 8) |
                                      static_cast<std::uint16_t>(ptr[1]));
}

[[nodiscard]] std::uint32_t read_be32(const std::uint8_t* ptr) noexcept {
    return (static_cast<std::uint32_t>(ptr[0]) << 24) |
           (static_cast<std::uint32_t>(ptr[1]) << 16) |
           (static_cast<std::uint32_t>(ptr[2]) << 8) |
           static_cast<std::uint32_t>(ptr[3]);
}

void write_be16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xffU));
    out.push_back(static_cast<std::uint8_t>(value & 0xffU));
}

void write_be32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    out.push_back(static_cast<std::uint8_t>((value >> 24) & 0xffU));
    out.push_back(static_cast<std::uint8_t>((value >> 16) & 0xffU));
    out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xffU));
    out.push_back(static_cast<std::uint8_t>(value & 0xffU));
}

void validate_flags_value(std::uint8_t flags) {
    if ((flags & ~kKnownFlagsMask) != 0) {
        throw std::invalid_argument("ids_envelope: unknown flag bits set");
    }
    if ((flags & kIdsFlagCompressed) != 0) {
        throw std::invalid_argument("ids_envelope: compressed flag is unsupported");
    }
}

void validate_utf8_string(std::string_view value, bool allow_empty, const char* field) {
    if (!allow_empty && value.empty()) {
        throw std::invalid_argument(std::string("ids_envelope: empty ") + field);
    }
    if (value.size() > kEnvelopeMaxStringBytes) {
        throw std::invalid_argument(std::string("ids_envelope: oversized ") + field);
    }
    if (!is_valid_utf8(value)) {
        throw std::invalid_argument(std::string("ids_envelope: invalid UTF-8 in ") + field);
    }
}

struct BodyReader {
    std::span<const std::uint8_t> data;
    std::size_t offset = 0;

    [[nodiscard]] std::size_t remaining() const noexcept { return data.size() - offset; }

    [[nodiscard]] std::uint8_t read_u8() {
        if (remaining() < 1) {
            throw std::invalid_argument("ids_envelope: unexpected end of frame");
        }
        return data[offset++];
    }

    [[nodiscard]] std::uint16_t read_u16() {
        if (remaining() < 2) {
            throw std::invalid_argument("ids_envelope: unexpected end of frame");
        }
        const std::uint16_t val = read_be16(data.data() + offset);
        offset += 2;
        return val;
    }

    [[nodiscard]] std::uint32_t read_u32() {
        if (remaining() < 4) {
            throw std::invalid_argument("ids_envelope: unexpected end of frame");
        }
        const std::uint32_t val = read_be32(data.data() + offset);
        offset += 4;
        return val;
    }

    [[nodiscard]] std::string read_length_prefixed_string(std::size_t max_len, const char* field) {
        const std::uint32_t len = read_u32();
        if (len > max_len || len > remaining()) {
            throw std::invalid_argument(std::string("ids_envelope: invalid length for ") + field);
        }
        std::string out(reinterpret_cast<const char*>(data.data() + offset), len);
        offset += len;
        return out;
    }
};

}  // namespace

std::vector<std::uint8_t> encode_ids_protobuf(const IdsProtobufMessage& message) {
    validate_flags_value(message.flags);

    const bool has_topic = (message.flags & kIdsFlagHasTopic) != 0;
    const bool has_expiry = (message.flags & kIdsFlagHasExpiry) != 0;
    if (has_topic != message.topic.has_value()) {
        throw std::invalid_argument("ids_envelope: kIdsFlagHasTopic does not match topic");
    }
    if (has_expiry != message.expiry_seconds.has_value()) {
        throw std::invalid_argument("ids_envelope: kIdsFlagHasExpiry does not match expiry_seconds");
    }

    if (message.peer_response_identifier.has_value()) {
        validate_utf8_string(*message.peer_response_identifier, false, "peer_response_identifier");
    }
    if (!is_canonical_uuid_str(message.message_uuid)) {
        throw std::invalid_argument("ids_envelope: message_uuid must be a canonical UUID");
    }
    if (message.topic.has_value()) {
        validate_utf8_string(*message.topic, false, "topic");
    }
    if (message.payload.size() > kEnvelopeMaxFrameBytes) {
        throw std::invalid_argument("ids_envelope: payload exceeds maximum frame size");
    }

    std::vector<std::uint8_t> frame;
    frame.reserve(kEnvelopeHeaderBytes + 64 + message.payload.size());
    frame.push_back(kIdsCommandProtobuf);
    write_be32(frame, 0);  // Placeholder for body_length.

    write_be32(frame, message.sequence);
    write_be16(frame, message.stream_id);
    frame.push_back(message.flags);

    if (message.peer_response_identifier.has_value()) {
        write_be32(frame, static_cast<std::uint32_t>(message.peer_response_identifier->size()));
        frame.insert(frame.end(), message.peer_response_identifier->begin(),
                     message.peer_response_identifier->end());
    } else {
        write_be32(frame, 0);
    }

    write_be32(frame, static_cast<std::uint32_t>(message.message_uuid.size()));
    frame.insert(frame.end(), message.message_uuid.begin(), message.message_uuid.end());

    if (message.topic.has_value()) {
        write_be32(frame, static_cast<std::uint32_t>(message.topic->size()));
        frame.insert(frame.end(), message.topic->begin(), message.topic->end());
    }

    write_be16(frame, message.protobuf_type);
    write_be16(frame, static_cast<std::uint16_t>(message.response ? 1U : 0U));
    write_be32(frame, static_cast<std::uint32_t>(message.payload.size()));
    frame.insert(frame.end(), message.payload.begin(), message.payload.end());

    if (message.expiry_seconds.has_value()) {
        write_be32(frame, *message.expiry_seconds);
    }

    if (frame.size() > kEnvelopeMaxFrameBytes) {
        throw std::invalid_argument("ids_envelope: encoded frame exceeds 1 MiB limit");
    }
    const auto body_len = static_cast<std::uint32_t>(frame.size() - kEnvelopeHeaderBytes);
    frame[1] = static_cast<std::uint8_t>((body_len >> 24) & 0xffU);
    frame[2] = static_cast<std::uint8_t>((body_len >> 16) & 0xffU);
    frame[3] = static_cast<std::uint8_t>((body_len >> 8) & 0xffU);
    frame[4] = static_cast<std::uint8_t>(body_len & 0xffU);
    return frame;
}

IdsProtobufMessage decode_ids_protobuf(std::span<const std::uint8_t> frame) {
    if (frame.size() < kEnvelopeHeaderBytes || frame.size() > kEnvelopeMaxFrameBytes) {
        throw std::invalid_argument("ids_envelope: invalid frame size");
    }
    if (frame[0] != kIdsCommandProtobuf) {
        throw std::invalid_argument("ids_envelope: expected command 0x03");
    }
    const std::uint32_t body_length = read_be32(frame.data() + 1);
    if (body_length != frame.size() - kEnvelopeHeaderBytes) {
        throw std::invalid_argument("ids_envelope: body_length mismatch");
    }

    BodyReader reader{frame.subspan(kEnvelopeHeaderBytes)};
    IdsProtobufMessage msg;
    msg.sequence = reader.read_u32();
    msg.stream_id = reader.read_u16();
    msg.flags = reader.read_u8();
    validate_flags_value(msg.flags);

    std::string peer_id =
        reader.read_length_prefixed_string(kEnvelopeMaxStringBytes, "peer_response_identifier");
    if (!peer_id.empty()) {
        validate_utf8_string(peer_id, false, "peer_response_identifier");
        msg.peer_response_identifier = std::move(peer_id);
    }

    msg.message_uuid = reader.read_length_prefixed_string(36, "message_uuid");
    if (!is_canonical_uuid_str(msg.message_uuid)) {
        throw std::invalid_argument("ids_envelope: invalid message_uuid");
    }

    if ((msg.flags & kIdsFlagHasTopic) != 0) {
        std::string topic = reader.read_length_prefixed_string(kEnvelopeMaxStringBytes, "topic");
        validate_utf8_string(topic, false, "topic");
        msg.topic = std::move(topic);
    }

    msg.protobuf_type = reader.read_u16();
    const std::uint16_t response_raw = reader.read_u16();
    if (response_raw > 1) {
        throw std::invalid_argument("ids_envelope: response value must be 0 or 1");
    }
    msg.response = (response_raw == 1);

    const std::uint32_t payload_len = reader.read_u32();
    if (payload_len > reader.remaining()) {
        throw std::invalid_argument("ids_envelope: truncated payload");
    }
    msg.payload.assign(reader.data.begin() + static_cast<std::ptrdiff_t>(reader.offset),
                       reader.data.begin() + static_cast<std::ptrdiff_t>(reader.offset + payload_len));
    reader.offset += payload_len;

    if ((msg.flags & kIdsFlagHasExpiry) != 0) {
        msg.expiry_seconds = reader.read_u32();
    }

    if (reader.remaining() != 0) {
        throw std::invalid_argument("ids_envelope: trailing bytes after envelope");
    }
    return msg;
}

}  // namespace aw
