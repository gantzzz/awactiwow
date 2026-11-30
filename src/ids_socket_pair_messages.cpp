#include "aw/ids_socket_pair_messages.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <openssl/rand.h>
#include <zlib.h>

namespace aw {
namespace {

constexpr std::size_t kMaxStringBytes = 65535;
constexpr std::size_t kMaxBodyLength = kIdsSocketPairMaxFrame - kIdsSocketPairHeaderLength;
constexpr std::size_t kMaxUnknownHexBytes = 24;

[[nodiscard]] bool is_ascii_hex(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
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

void validate_utf8_field(std::string_view value, bool allow_empty, const char* field) {
    if (!allow_empty && value.empty()) {
        throw std::invalid_argument(std::string("ids_socket_pair_messages: empty ") + field);
    }
    if (value.size() > kMaxStringBytes) {
        throw std::invalid_argument(std::string("ids_socket_pair_messages: oversized ") + field);
    }
    if (!is_valid_utf8(value)) {
        throw std::invalid_argument(std::string("ids_socket_pair_messages: invalid UTF-8 in ") + field);
    }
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

[[nodiscard]] std::uint64_t read_be64(const std::uint8_t* ptr) noexcept {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        value = (value << 8) | static_cast<std::uint64_t>(ptr[i]);
    }
    return value;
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

[[nodiscard]] std::vector<std::uint8_t> wrap_socket_pair_frame(std::uint8_t command,
                                                               const std::vector<std::uint8_t>& body) {
    if (body.size() > kMaxBodyLength) {
        throw std::invalid_argument("ids_socket_pair_messages: frame exceeds 1 MiB limit");
    }
    std::vector<std::uint8_t> frame;
    frame.reserve(kIdsSocketPairHeaderLength + body.size());
    frame.push_back(command);
    write_be32(frame, static_cast<std::uint32_t>(body.size()));
    frame.insert(frame.end(), body.begin(), body.end());
    return frame;
}

struct BodyCursor {
    std::span<const std::uint8_t> data;
    std::size_t offset = 0;

    [[nodiscard]] std::size_t remaining() const noexcept { return data.size() - offset; }

    [[nodiscard]] std::uint8_t read_u8() {
        if (remaining() < 1) {
            throw std::invalid_argument("ids_socket_pair_messages: unexpected end of body");
        }
        return data[offset++];
    }

    [[nodiscard]] std::uint16_t read_u16() {
        if (remaining() < 2) {
            throw std::invalid_argument("ids_socket_pair_messages: unexpected end of body");
        }
        const std::uint16_t val = read_be16(data.data() + offset);
        offset += 2;
        return val;
    }

    [[nodiscard]] std::uint32_t read_u32() {
        if (remaining() < 4) {
            throw std::invalid_argument("ids_socket_pair_messages: unexpected end of body");
        }
        const std::uint32_t val = read_be32(data.data() + offset);
        offset += 4;
        return val;
    }

    [[nodiscard]] std::string read_len_string(bool allow_empty, const char* field) {
        const std::uint32_t len = read_u32();
        if (len > kMaxStringBytes || len > remaining()) {
            throw std::invalid_argument(std::string("ids_socket_pair_messages: invalid string length for ") + field);
        }
        std::string value(reinterpret_cast<const char*>(data.data() + offset), len);
        offset += len;
        validate_utf8_field(value, allow_empty, field);
        return value;
    }

    [[nodiscard]] std::vector<std::uint8_t> read_bytes(std::size_t len) {
        if (len > remaining()) {
            throw std::invalid_argument("ids_socket_pair_messages: truncated byte field");
        }
        std::vector<std::uint8_t> out(data.begin() + static_cast<std::ptrdiff_t>(offset),
                                      data.begin() + static_cast<std::ptrdiff_t>(offset + len));
        offset += len;
        return out;
    }
};

[[nodiscard]] bool is_gzip_magic(std::span<const std::uint8_t> data) noexcept {
    return data.size() >= 2 && data[0] == 0x1fU && data[1] == 0x8bU;
}

[[nodiscard]] bool is_zlib_magic(std::span<const std::uint8_t> data) noexcept {
    return data.size() >= 2 && data[0] == 0x78U &&
           (data[1] == 0x01U || data[1] == 0x5eU || data[1] == 0x9cU || data[1] == 0xdaU);
}

struct ZStreamGuard {
    z_stream stream{};
    bool active = false;

    ~ZStreamGuard() {
        if (active) {
            inflateEnd(&stream);
        }
    }
};

[[nodiscard]] std::optional<std::vector<std::uint8_t>> try_inflate(std::span<const std::uint8_t> input,
                                                                   int window_bits) {
    if (input.empty() || input.size() > kIdsSocketPairMaxFrame) {
        return std::nullopt;
    }

    ZStreamGuard guard;
    if (inflateInit2(&guard.stream, window_bits) != Z_OK) {
        return std::nullopt;
    }
    guard.active = true;

    guard.stream.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(input.data()));
    guard.stream.avail_in = static_cast<uInt>(input.size());

    std::vector<std::uint8_t> output;
    std::array<std::uint8_t, 16384> chunk{};

    while (true) {
        guard.stream.next_out = reinterpret_cast<Bytef*>(chunk.data());
        guard.stream.avail_out = static_cast<uInt>(chunk.size());

        const int ret = inflate(&guard.stream, Z_NO_FLUSH);
        const std::size_t produced = chunk.size() - static_cast<std::size_t>(guard.stream.avail_out);
        if (produced > kIdsSocketPairMaxFrame - output.size()) {
            throw std::invalid_argument("ids_socket_pair_messages: decompressed payload exceeds 1 MiB");
        }
        output.insert(output.end(), chunk.begin(), chunk.begin() + static_cast<std::ptrdiff_t>(produced));

        if (ret == Z_STREAM_END) {
            if (output.empty()) {
                return std::nullopt;
            }
            return output;
        }
        if (ret != Z_OK) {
            return std::nullopt;
        }
        if (guard.stream.avail_in == 0 && guard.stream.avail_out > 0) {
            return std::nullopt;
        }
    }
}

[[nodiscard]] std::optional<std::vector<std::uint8_t>> try_inflate_chain(std::span<const std::uint8_t> input) {
    if (is_gzip_magic(input)) {
        if (auto out = try_inflate(input, 15 + 16)) {
            return out;
        }
    }
    if (auto out = try_inflate(input, 15)) {
        return out;
    }
    if (auto out = try_inflate(input, -15)) {
        return out;
    }
    return std::nullopt;
}

struct DecompressResult {
    std::vector<std::uint8_t> payload;
    bool decompressed = false;
};

[[nodiscard]] DecompressResult maybe_decompress_standard(std::span<const std::uint8_t> payload,
                                                         std::uint8_t flags) {
    const bool should_try = payload.size() >= 2 &&
                            (is_gzip_magic(payload) || is_zlib_magic(payload) ||
                             (flags & kIdsAppFlagCompressed) != 0);
    if (should_try) {
        if (auto out = try_inflate_chain(payload)) {
            return {std::move(*out), true};
        }
    }
    return {{payload.begin(), payload.end()}, false};
}

[[nodiscard]] DecompressResult maybe_decompress_resource(std::span<const std::uint8_t> payload,
                                                         std::uint8_t flags) {
    if ((flags & kIdsAppFlagCompressed) == 0) {
        return {{payload.begin(), payload.end()}, false};
    }
    if (is_gzip_magic(payload) || (!payload.empty() && payload[0] == 0x78U)) {
        return maybe_decompress_standard(payload, flags);
    }
    if (payload.size() >= 8) {
        const std::uint64_t offset = read_be64(payload.data());
        if (offset <= 0xffffffffULL) {
            auto out = try_inflate_chain(payload.subspan(8));
            if (!out.has_value()) {
                throw std::invalid_argument("ids_socket_pair_messages: failed to decompress resource transfer");
            }
            if (out->size() > kIdsSocketPairMaxFrame - 8) {
                throw std::invalid_argument("ids_socket_pair_messages: decompressed resource exceeds 1 MiB");
            }
            std::vector<std::uint8_t> combined;
            combined.reserve(8 + out->size());
            combined.insert(combined.end(), payload.begin(), payload.begin() + 8);
            combined.insert(combined.end(), out->begin(), out->end());
            return {std::move(combined), true};
        }
    }
    return {{payload.begin(), payload.end()}, false};
}

void decode_common_prefix(BodyCursor& cursor, IdsAppMessage& msg) {
    msg.sequence = cursor.read_u32();
    msg.stream_id = cursor.read_u16();
    msg.flags = cursor.read_u8();
    if ((msg.flags & ~kIdsAppKnownFlags) != 0) {
        throw std::invalid_argument("ids_socket_pair_messages: unknown application flag bits");
    }
    msg.peer_response_identifier = cursor.read_len_string(true, "peer_response_identifier");
    msg.message_uuid = cursor.read_len_string(false, "message_uuid");
    if (!is_canonical_uuid(msg.message_uuid)) {
        throw std::invalid_argument("ids_socket_pair_messages: invalid canonical message_uuid");
    }
    if ((msg.flags & kIdsAppFlagHasTopic) != 0) {
        msg.topic = cursor.read_len_string(false, "topic");
    }
}

void write_common_prefix(std::vector<std::uint8_t>& body, const IdsAppMessage& msg) {
    if ((msg.flags & ~kIdsAppKnownFlags) != 0) {
        throw std::invalid_argument("ids_socket_pair_messages: unknown application flag bits");
    }
    const bool flag_topic = (msg.flags & kIdsAppFlagHasTopic) != 0;
    const bool flag_expiry = (msg.flags & kIdsAppFlagHasExpiry) != 0;
    if (flag_topic == msg.topic.empty()) {
        throw std::invalid_argument("ids_socket_pair_messages: topic presence does not match flag");
    }
    if (flag_expiry != msg.has_expiry) {
        throw std::invalid_argument("ids_socket_pair_messages: expiry presence does not match flag");
    }

    validate_utf8_field(msg.peer_response_identifier, true, "peer_response_identifier");
    if (!is_canonical_uuid(msg.message_uuid)) {
        throw std::invalid_argument("ids_socket_pair_messages: message_uuid must be a canonical UUID");
    }
    if (flag_topic) {
        validate_utf8_field(msg.topic, false, "topic");
    }

    write_be32(body, msg.sequence);
    write_be16(body, msg.stream_id);
    body.push_back(msg.flags);

    write_be32(body, static_cast<std::uint32_t>(msg.peer_response_identifier.size()));
    body.insert(body.end(), msg.peer_response_identifier.begin(), msg.peer_response_identifier.end());

    write_be32(body, static_cast<std::uint32_t>(msg.message_uuid.size()));
    body.insert(body.end(), msg.message_uuid.begin(), msg.message_uuid.end());

    if (flag_topic) {
        write_be32(body, static_cast<std::uint32_t>(msg.topic.size()));
        body.insert(body.end(), msg.topic.begin(), msg.topic.end());
    }
}

[[nodiscard]] std::string format_hex_prefix(std::span<const std::uint8_t> data) {
    static constexpr char kHex[] = "0123456789abcdef";
    const std::size_t count = std::min(data.size(), kMaxUnknownHexBytes);
    std::string hex;
    hex.reserve(count * 2);
    for (std::size_t i = 0; i < count; ++i) {
        hex.push_back(kHex[(data[i] >> 4) & 0x0fU]);
        hex.push_back(kHex[data[i] & 0x0fU]);
    }
    return hex;
}

[[nodiscard]] std::string generate_uppercase_uuid_v4() {
    static constexpr char kUpperHex[] = "0123456789ABCDEF";
    std::array<std::uint8_t, 16> raw{};
    if (RAND_bytes(raw.data(), static_cast<int>(raw.size())) != 1) {
        throw std::runtime_error("ids_socket_pair_messages: RAND_bytes failed");
    }
    raw[6] = static_cast<std::uint8_t>((raw[6] & 0x0fU) | 0x40U);
    raw[8] = static_cast<std::uint8_t>((raw[8] & 0x3fU) | 0x80U);

    std::string out;
    out.reserve(36);
    for (std::size_t i = 0; i < raw.size(); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            out.push_back('-');
        }
        out.push_back(kUpperHex[(raw[i] >> 4) & 0x0fU]);
        out.push_back(kUpperHex[raw[i] & 0x0fU]);
    }
    return out;
}

}  // namespace

bool is_canonical_uuid(const std::string& value) {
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

IdsAppMessage decode_ids_app_message(const IdsSocketPairFrame& frame) {
    if (frame.body.size() > kMaxBodyLength) {
        throw std::invalid_argument("ids_socket_pair_messages: frame body exceeds 1 MiB limit");
    }

    IdsAppMessage msg;
    msg.command = frame.command;
    BodyCursor cursor{frame.body};

    switch (frame.command) {
        case kIdsSocketPairData:
        case kIdsSocketPairDictionary:
        case kIdsSocketPairResourceTransfer: {
            msg.kind = IdsAppMessageKind::Data;
            decode_common_prefix(cursor, msg);
            std::span<const std::uint8_t> raw_payload;
            if ((msg.flags & kIdsAppFlagHasExpiry) != 0) {
                if (cursor.remaining() < 4) {
                    throw std::invalid_argument("ids_socket_pair_messages: truncated expiry_seconds");
                }
                const std::size_t payload_len = cursor.remaining() - 4;
                raw_payload = cursor.data.subspan(cursor.offset, payload_len);
                cursor.offset += payload_len;
                msg.has_expiry = true;
                msg.expiry_seconds = cursor.read_u32();
            } else {
                raw_payload = cursor.data.subspan(cursor.offset);
                cursor.offset = cursor.data.size();
            }

            DecompressResult result = (frame.command == kIdsSocketPairResourceTransfer)
                                          ? maybe_decompress_resource(raw_payload, msg.flags)
                                          : maybe_decompress_standard(raw_payload, msg.flags);
            msg.payload = std::move(result.payload);
            if (result.decompressed) {
                msg.flags = static_cast<std::uint8_t>(msg.flags & ~kIdsAppFlagCompressed);
            }
            return msg;
        }

        case kIdsSocketPairProtobuf: {
            msg.kind = IdsAppMessageKind::Protobuf;
            decode_common_prefix(cursor, msg);
            msg.protobuf_type = cursor.read_u16();
            const std::uint16_t is_response = cursor.read_u16();
            if (is_response > 1) {
                throw std::invalid_argument("ids_socket_pair_messages: protobuf is_response must be 0 or 1");
            }
            msg.protobuf_response = (is_response == 1);
            const std::uint32_t payload_len = cursor.read_u32();
            if (payload_len > cursor.remaining()) {
                throw std::invalid_argument("ids_socket_pair_messages: truncated protobuf payload");
            }
            const std::span<const std::uint8_t> raw_payload = cursor.data.subspan(cursor.offset, payload_len);
            cursor.offset += payload_len;
            if ((msg.flags & kIdsAppFlagHasExpiry) != 0) {
                msg.has_expiry = true;
                msg.expiry_seconds = cursor.read_u32();
            }
            if (cursor.remaining() != 0) {
                throw std::invalid_argument("ids_socket_pair_messages: trailing bytes in protobuf frame");
            }
            DecompressResult result = maybe_decompress_standard(raw_payload, msg.flags);
            msg.payload = std::move(result.payload);
            if (result.decompressed) {
                msg.flags = static_cast<std::uint8_t>(msg.flags & ~kIdsAppFlagCompressed);
            }
            return msg;
        }

        case kIdsSocketPairAck:
        case kIdsSocketPairExpiredAck: {
            if (frame.body.size() != 4) {
                throw std::invalid_argument("ids_socket_pair_messages: Ack body must be 4 bytes");
            }
            msg.kind = (frame.command == kIdsSocketPairExpiredAck) ? IdsAppMessageKind::ExpiredAck
                                                                  : IdsAppMessageKind::Ack;
            msg.sequence = cursor.read_u32();
            return msg;
        }

        case kIdsSocketPairKeepAlive: {
            if (!frame.body.empty()) {
                throw std::invalid_argument("ids_socket_pair_messages: KeepAlive body must be empty");
            }
            msg.kind = IdsAppMessageKind::KeepAlive;
            return msg;
        }

        case kIdsSocketPairHandshake: {
            if (frame.body.size() != 4) {
                throw std::invalid_argument("ids_socket_pair_messages: Handshake body must be 4 bytes");
            }
            msg.kind = IdsAppMessageKind::Handshake;
            msg.handshake_version = cursor.read_u32();
            return msg;
        }

        case kIdsSocketPairAppAck: {
            msg.kind = IdsAppMessageKind::AppAck;
            msg.sequence = cursor.read_u32();
            msg.stream_id = cursor.read_u16();
            msg.peer_response_identifier = cursor.read_len_string(true, "peer_response_identifier");
            if (cursor.remaining() != 0) {
                msg.topic = cursor.read_len_string(false, "topic");
            }
            if (cursor.remaining() != 0) {
                throw std::invalid_argument("ids_socket_pair_messages: trailing bytes in AppAck");
            }
            return msg;
        }

        case kIdsSocketPairFragment: {
            if (frame.body.size() < kIdsAppFragmentMetadataLength) {
                throw std::invalid_argument("ids_socket_pair_messages: Fragment body shorter than 12 bytes");
            }
            msg.kind = IdsAppMessageKind::Fragment;
            msg.fragment_id = cursor.read_u32();
            msg.fragment_index = cursor.read_u32();
            msg.fragment_count = cursor.read_u32();
            if (msg.fragment_count == 0 || msg.fragment_count > 0x7fffffffU ||
                msg.fragment_index >= msg.fragment_count) {
                throw std::invalid_argument("ids_socket_pair_messages: invalid Fragment index or count");
            }
            if (cursor.remaining() > kIdsAppFragmentSliceCapacity) {
                throw std::invalid_argument("ids_socket_pair_messages: Fragment slice exceeds 7983 bytes");
            }
            msg.payload = cursor.read_bytes(cursor.remaining());
            return msg;
        }

        case kIdsSocketPairServiceMap: {
            msg.kind = IdsAppMessageKind::ServiceMap;
            std::array<bool, 4> seen{};
            while (cursor.remaining() > 0) {
                if (cursor.remaining() < 3) {
                    throw std::invalid_argument("ids_socket_pair_messages: truncated ServiceMap TLV header");
                }
                const std::uint8_t field = cursor.read_u8();
                const std::uint16_t len = cursor.read_u16();
                if (len > cursor.remaining()) {
                    throw std::invalid_argument("ids_socket_pair_messages: truncated ServiceMap TLV value");
                }
                const std::span<const std::uint8_t> val = cursor.data.subspan(cursor.offset, len);
                cursor.offset += len;

                if (field < 1 || field > 3) {
                    continue;
                }
                if (seen[field]) {
                    throw std::invalid_argument("ids_socket_pair_messages: duplicate ServiceMap field");
                }
                seen[field] = true;
                if (field == 1) {
                    if (val.size() != 1) {
                        throw std::invalid_argument("ids_socket_pair_messages: ServiceMap field 1 must be 1 byte");
                    }
                    msg.service_map_reason = val[0];
                } else if (field == 2) {
                    if (val.size() != 2) {
                        throw std::invalid_argument("ids_socket_pair_messages: ServiceMap field 2 must be 2 bytes");
                    }
                    msg.stream_id = read_be16(val.data());
                } else {
                    std::string name(reinterpret_cast<const char*>(val.data()), val.size());
                    validate_utf8_field(name, false, "service_map_name");
                    msg.service_map_name = std::move(name);
                }
            }
            if (!seen[1] || !seen[2] || !seen[3]) {
                throw std::invalid_argument("ids_socket_pair_messages: missing required ServiceMap fields");
            }
            return msg;
        }

        default: {
            msg.kind = IdsAppMessageKind::Unknown;
            msg.unknown_body_hex_prefix = format_hex_prefix(frame.body);
            return msg;
        }
    }
}

std::vector<std::uint8_t> encode_ids_app_message(const IdsAppMessage& message) {
    switch (message.kind) {
        case IdsAppMessageKind::Data: {
            if (message.command != kIdsSocketPairData &&
                message.command != kIdsSocketPairDictionary &&
                message.command != kIdsSocketPairResourceTransfer) {
                throw std::invalid_argument("ids_socket_pair_messages: invalid Data command byte");
            }
            if (message.payload.size() > kMaxBodyLength) {
                throw std::invalid_argument("ids_socket_pair_messages: Data payload exceeds frame limit");
            }
            std::vector<std::uint8_t> body;
            body.reserve(64 + message.payload.size());
            write_common_prefix(body, message);
            body.insert(body.end(), message.payload.begin(), message.payload.end());
            if (message.has_expiry) {
                write_be32(body, message.expiry_seconds);
            }
            return wrap_socket_pair_frame(message.command, body);
        }

        case IdsAppMessageKind::Protobuf: {
            const std::uint8_t cmd = (message.command == 0) ? kIdsSocketPairProtobuf : message.command;
            if (cmd != kIdsSocketPairProtobuf) {
                throw std::invalid_argument("ids_socket_pair_messages: invalid Protobuf command byte");
            }
            if (message.payload.size() > kMaxBodyLength) {
                throw std::invalid_argument("ids_socket_pair_messages: Protobuf payload exceeds frame limit");
            }
            std::vector<std::uint8_t> body;
            body.reserve(72 + message.payload.size());
            write_common_prefix(body, message);
            write_be16(body, message.protobuf_type);
            write_be16(body, static_cast<std::uint16_t>(message.protobuf_response ? 1U : 0U));
            write_be32(body, static_cast<std::uint32_t>(message.payload.size()));
            body.insert(body.end(), message.payload.begin(), message.payload.end());
            if (message.has_expiry) {
                write_be32(body, message.expiry_seconds);
            }
            return wrap_socket_pair_frame(cmd, body);
        }

        case IdsAppMessageKind::Ack:
            return encode_ids_ack(message.sequence, false);

        case IdsAppMessageKind::ExpiredAck:
            return encode_ids_ack(message.sequence, true);

        case IdsAppMessageKind::KeepAlive:
            return encode_ids_keep_alive();

        case IdsAppMessageKind::AppAck:
            return encode_ids_app_ack(message.sequence, message.stream_id,
                                      message.peer_response_identifier, message.topic);

        case IdsAppMessageKind::ServiceMap:
            return encode_ids_service_map(message.service_map_reason, message.stream_id,
                                          message.service_map_name);

        case IdsAppMessageKind::Handshake:
        case IdsAppMessageKind::Fragment:
        case IdsAppMessageKind::Unknown:
            throw std::invalid_argument("ids_socket_pair_messages: message kind is not directly encodable");
    }
    throw std::invalid_argument("ids_socket_pair_messages: unknown message kind");
}

std::vector<std::uint8_t> encode_ids_ack(std::uint32_t sequence, bool expired) {
    std::vector<std::uint8_t> body;
    body.reserve(4);
    write_be32(body, sequence);
    return wrap_socket_pair_frame(expired ? kIdsSocketPairExpiredAck : kIdsSocketPairAck, body);
}

std::vector<std::uint8_t> encode_ids_keep_alive() {
    return {kIdsSocketPairKeepAlive, 0x00, 0x00, 0x00, 0x00};
}

std::vector<std::uint8_t> encode_ids_app_ack(std::uint32_t sequence,
                                             std::uint16_t stream_id,
                                             const std::string& peer_response_identifier,
                                             const std::string& topic) {
    validate_utf8_field(peer_response_identifier, true, "peer_response_identifier");
    if (!topic.empty()) {
        validate_utf8_field(topic, false, "topic");
    }

    std::vector<std::uint8_t> body;
    body.reserve(14 + peer_response_identifier.size() + topic.size());
    write_be32(body, sequence);
    write_be16(body, stream_id);
    write_be32(body, static_cast<std::uint32_t>(peer_response_identifier.size()));
    body.insert(body.end(), peer_response_identifier.begin(), peer_response_identifier.end());
    if (!topic.empty()) {
        write_be32(body, static_cast<std::uint32_t>(topic.size()));
        body.insert(body.end(), topic.begin(), topic.end());
    }
    return wrap_socket_pair_frame(kIdsSocketPairAppAck, body);
}

std::vector<std::uint8_t> encode_ids_service_map(std::uint8_t reason,
                                                 std::uint16_t stream_id,
                                                 const std::string& service_name) {
    validate_utf8_field(service_name, false, "service_name");

    std::vector<std::uint8_t> body;
    body.reserve(12 + service_name.size());
    body.push_back(1);
    write_be16(body, 1);
    body.push_back(reason);

    body.push_back(2);
    write_be16(body, 2);
    write_be16(body, stream_id);

    body.push_back(3);
    write_be16(body, static_cast<std::uint16_t>(service_name.size()));
    body.insert(body.end(), service_name.begin(), service_name.end());

    return wrap_socket_pair_frame(kIdsSocketPairServiceMap, body);
}

std::vector<std::vector<std::uint8_t>> fragment_ids_frame(std::uint32_t fragmented_message_id,
                                                          std::span<const std::uint8_t> frame) {
    if (frame.size() <= kIdsAppFragmentFrameLimit || frame.size() > kIdsSocketPairMaxFrame) {
        throw std::invalid_argument("ids_socket_pair_messages: frame size out of fragmentable range");
    }
    const std::uint32_t declared_len = read_be32(frame.data() + 1);
    if (declared_len != frame.size() - kIdsSocketPairHeaderLength) {
        throw std::invalid_argument("ids_socket_pair_messages: frame body length mismatch");
    }

    IdsSocketPairFrame raw;
    raw.command = frame[0];
    raw.body.assign(frame.begin() + static_cast<std::ptrdiff_t>(kIdsSocketPairHeaderLength), frame.end());
    (void)decode_ids_app_message(raw);

    const std::size_t count =
        (frame.size() + kIdsAppFragmentSliceCapacity - 1) / kIdsAppFragmentSliceCapacity;
    std::vector<std::vector<std::uint8_t>> fragments;
    fragments.reserve(count);

    for (std::size_t index = 0; index < count; ++index) {
        const std::size_t start = index * kIdsAppFragmentSliceCapacity;
        const std::size_t slice_len = std::min(kIdsAppFragmentSliceCapacity, frame.size() - start);
        std::vector<std::uint8_t> body;
        body.reserve(kIdsAppFragmentMetadataLength + slice_len);
        write_be32(body, fragmented_message_id);
        write_be32(body, static_cast<std::uint32_t>(index));
        write_be32(body, static_cast<std::uint32_t>(count));
        body.insert(body.end(), frame.begin() + static_cast<std::ptrdiff_t>(start),
                    frame.begin() + static_cast<std::ptrdiff_t>(start + slice_len));
        fragments.push_back(wrap_socket_pair_frame(kIdsSocketPairFragment, body));
    }
    return fragments;
}

IdsAppMessageAllocator::Metadata IdsAppMessageAllocator::next_app_ack_for_identifier(
    const std::string& outgoing_response_identifier) {
    if (!is_canonical_uuid(outgoing_response_identifier)) {
        throw std::invalid_argument("ids_socket_pair_messages: invalid AppAck peer identifier");
    }
    if (exhausted_) {
        throw std::invalid_argument("ids_socket_pair_messages: sequence counter exhausted");
    }
    const std::uint32_t seq = next_sequence_;
    if (next_sequence_ == 0xffffffffU) {
        exhausted_ = true;
    } else {
        ++next_sequence_;
    }
    return {seq, generate_uppercase_uuid_v4(), outgoing_response_identifier};
}

IdsAppMessageAllocator::Metadata IdsAppMessageAllocator::next_message() {
    if (exhausted_) {
        throw std::invalid_argument("ids_socket_pair_messages: sequence counter exhausted");
    }
    const std::uint32_t seq = next_sequence_;
    if (next_sequence_ == 0xffffffffU) {
        exhausted_ = true;
    } else {
        ++next_sequence_;
    }
    return {seq, generate_uppercase_uuid_v4(), ""};
}

IdsAppMessageAllocator::Metadata IdsAppMessageAllocator::next_one_way_requesting_app_ack() {
    return next_message();
}

IdsServiceMapState::IdsServiceMapState(std::uint16_t first_incoming_stream_id)
    : next_incoming_stream_id_(first_incoming_stream_id) {
    if (first_incoming_stream_id == 0) {
        throw std::invalid_argument("ids_socket_pair_messages: first_incoming_stream_id must be non-zero");
    }
}

std::uint16_t IdsServiceMapState::ensure_incoming_mapping(const std::string& service_name) {
    if (const auto it = incoming_by_service_.find(service_name); it != incoming_by_service_.end()) {
        return it->second;
    }
    for (std::uint32_t attempts = 0; attempts < 65535U; ++attempts) {
        const std::uint16_t candidate = next_incoming_stream_id_;
        next_incoming_stream_id_ = (next_incoming_stream_id_ == 0xffffU)
                                       ? 1U
                                       : static_cast<std::uint16_t>(next_incoming_stream_id_ + 1U);
        if (candidate != 0 && incoming_by_id_.find(candidate) == incoming_by_id_.end()) {
            incoming_by_service_.emplace(service_name, candidate);
            incoming_by_id_.emplace(candidate, service_name);
            return candidate;
        }
    }
    throw std::invalid_argument("ids_socket_pair_messages: all incoming stream IDs are occupied");
}

void IdsServiceMapState::associate_outgoing_mapping(const std::string& service_name, std::uint16_t stream_id) {
    if (service_name.empty() || stream_id == 0) {
        throw std::invalid_argument("ids_socket_pair_messages: invalid service mapping");
    }
    if (const auto it = outgoing_by_service_.find(service_name); it != outgoing_by_service_.end()) {
        if (it->second != stream_id) {
            throw std::invalid_argument("ids_socket_pair_messages: peer changed stream ID for service");
        }
    }
    if (const auto it = outgoing_by_id_.find(stream_id); it != outgoing_by_id_.end()) {
        if (it->second != service_name) {
            throw std::invalid_argument("ids_socket_pair_messages: peer reused stream ID across services");
        }
    }
    outgoing_by_service_.emplace(service_name, stream_id);
    outgoing_by_id_.emplace(stream_id, service_name);
}

IdsServiceMapState::OutgoingRoute IdsServiceMapState::route_outgoing(const std::string& service_name) {
    if (service_name.empty()) {
        throw std::invalid_argument("ids_socket_pair_messages: empty service name");
    }
    if (const auto it = outgoing_by_service_.find(service_name); it != outgoing_by_service_.end()) {
        return {service_name, it->second, false};
    }
    const std::uint16_t incoming_id = ensure_incoming_mapping(service_name);
    return {service_name, incoming_id, true};
}

IdsServiceMapState::IncomingRoute IdsServiceMapState::accept_incoming(const IdsAppMessage& message,
                                                                      const std::string& fallback_service) {
    if (message.kind != IdsAppMessageKind::Data &&
        message.kind != IdsAppMessageKind::Protobuf &&
        message.kind != IdsAppMessageKind::AppAck) {
        throw std::invalid_argument("ids_socket_pair_messages: unsupported message kind for routing");
    }
    if (message.stream_id == 0) {
        throw std::invalid_argument("ids_socket_pair_messages: incoming stream_id must be non-zero");
    }

    if (message.topic.empty()) {
        if (const auto it = incoming_by_id_.find(message.stream_id); it != incoming_by_id_.end()) {
            return {it->second, std::nullopt};
        }
        if (!fallback_service.empty()) {
            incoming_by_service_[fallback_service] = message.stream_id;
            incoming_by_id_[message.stream_id] = fallback_service;
            return {fallback_service, std::nullopt};
        }
        throw std::invalid_argument("ids_socket_pair_messages: unknown stream_id without topic or fallback");
    }

    associate_outgoing_mapping(message.topic, message.stream_id);
    const std::uint16_t incoming_id = ensure_incoming_mapping(message.topic);
    const int count = ++inline_topic_count_[message.topic];
    if (count >= kAdvertisementTopicCount && !advertised_[message.topic]) {
        advertised_[message.topic] = true;
        return {message.topic,
                ServiceMapAdvertisement{kAdvertisementReason, incoming_id, message.topic}};
    }
    return {message.topic, std::nullopt};
}

void IdsServiceMapState::accept_service_map(const IdsAppMessage& message) {
    if (message.kind != IdsAppMessageKind::ServiceMap ||
        message.service_map_reason != kAdvertisementReason ||
        message.service_map_name.empty() ||
        message.stream_id == 0) {
        throw std::invalid_argument("ids_socket_pair_messages: invalid ServiceMap message");
    }
    associate_outgoing_mapping(message.service_map_name, message.stream_id);
}

std::optional<IdsAppMessage> IdsSocketPairFragmentReassembler::accept(const IdsAppMessage& fragment) {
    try {
        if (fragment.kind != IdsAppMessageKind::Fragment) {
            throw std::invalid_argument("ids_socket_pair_messages: expected Fragment message");
        }
        if (fragment.fragment_count == 0 || fragment.fragment_count > 0x7fffffffU ||
            fragment.fragment_index >= fragment.fragment_count) {
            throw std::invalid_argument("ids_socket_pair_messages: invalid fragment header");
        }
        if (fragment.payload.size() > kIdsAppFragmentSliceCapacity) {
            throw std::invalid_argument("ids_socket_pair_messages: fragment slice exceeds capacity");
        }

        auto it = assemblies_.find(fragment.fragment_id);
        if (it == assemblies_.end()) {
            if (assemblies_.size() >= kIdsAppMaxInFlightFragments) {
                throw std::invalid_argument("ids_socket_pair_messages: too many in-flight fragments");
            }
            const std::uint64_t max_bytes =
                static_cast<std::uint64_t>(fragment.fragment_count) * kIdsAppFragmentSliceCapacity;
            if (max_bytes > kIdsSocketPairMaxFrame) {
                throw std::invalid_argument("ids_socket_pair_messages: reassembled size exceeds 1 MiB");
            }
            Assembly assembly;
            assembly.count = fragment.fragment_count;
            assembly.slices.resize(fragment.fragment_count);
            assembly.present.assign(fragment.fragment_count, false);
            it = assemblies_.emplace(fragment.fragment_id, std::move(assembly)).first;
        } else if (it->second.count != fragment.fragment_count) {
            throw std::invalid_argument("ids_socket_pair_messages: fragment_count mismatch");
        }

        Assembly& assembly = it->second;
        assembly.slices[fragment.fragment_index] = fragment.payload;
        assembly.present[fragment.fragment_index] = true;

        if (!std::all_of(assembly.present.begin(), assembly.present.end(), [](bool ok) { return ok; })) {
            return std::nullopt;
        }

        std::size_t total_size = 0;
        for (const auto& slice : assembly.slices) {
            total_size += slice.size();
        }
        if (total_size < kIdsSocketPairHeaderLength || total_size > kIdsSocketPairMaxFrame) {
            throw std::invalid_argument("ids_socket_pair_messages: reassembled frame size out of range");
        }

        std::vector<std::uint8_t> joined;
        joined.reserve(total_size);
        for (const auto& slice : assembly.slices) {
            joined.insert(joined.end(), slice.begin(), slice.end());
        }
        assemblies_.erase(it);

        IdsSocketPairFrame raw;
        raw.command = joined[0];
        raw.body.assign(joined.begin() + static_cast<std::ptrdiff_t>(kIdsSocketPairHeaderLength),
                        joined.end());
        IdsAppMessage decoded = decode_ids_app_message(raw);
        if (decoded.kind == IdsAppMessageKind::Fragment) {
            throw std::invalid_argument("ids_socket_pair_messages: nested fragments are forbidden");
        }
        return decoded;
    } catch (...) {
        reset();
        throw;
    }
}

void IdsSocketPairFragmentReassembler::reset() {
    assemblies_.clear();
}

}  // namespace aw
