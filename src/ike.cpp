#include "aw/ike.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kIkeHeaderLength = 28;
constexpr std::size_t kSpiLength = 8;
constexpr std::size_t kGenericPayloadHeaderLength = 4;
constexpr std::uint8_t kCriticalBitMask = 0x80;
constexpr std::uint8_t kValidHeaderFlagsMask = 0x28;
constexpr std::uint8_t kRequiredIkeMajorVersion = 2;
constexpr std::size_t kMaxPayloadCount = 64;
constexpr std::size_t kMaxPacketSize = 65535;
constexpr std::size_t kMaxPayloadChainSize = kMaxPacketSize - kIkeHeaderLength;  // 65507
constexpr std::size_t kMaxPayloadBodySize = 65535 - kGenericPayloadHeaderLength;  // 65531
constexpr std::uint8_t kPayloadTypeSK = 46;
constexpr std::uint8_t kPayloadTypeSKF = 53;

constexpr bool is_encrypted_payload_type(std::uint8_t payload_type) noexcept {
    return payload_type == kPayloadTypeSK || payload_type == kPayloadTypeSKF;
}

constexpr std::uint16_t read_be16(std::span<const std::uint8_t> bytes, std::size_t offset) noexcept {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(bytes[offset]) << 8) |
        static_cast<std::uint16_t>(bytes[offset + 1]));
}

constexpr std::uint32_t read_be32(std::span<const std::uint8_t> bytes, std::size_t offset) noexcept {
    return (static_cast<std::uint32_t>(bytes[offset]) << 24) |
           (static_cast<std::uint32_t>(bytes[offset + 1]) << 16) |
           (static_cast<std::uint32_t>(bytes[offset + 2]) << 8) |
           static_cast<std::uint32_t>(bytes[offset + 3]);
}

void write_be16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>(value & 0xFFu));
}

void write_be32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    out.push_back(static_cast<std::uint8_t>((value >> 24) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((value >> 16) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>(value & 0xFFu));
}

void cleanse_vector(std::vector<std::uint8_t>& buf) noexcept {
    if (!buf.empty()) {
        OPENSSL_cleanse(buf.data(), buf.size());
    }
}

void cleanse_payloads(std::vector<IkePayload>& payloads) noexcept {
    for (auto& payload : payloads) {
        cleanse_vector(payload.body);
    }
}

}  // namespace

std::vector<std::uint8_t> encode_ike_header(
    std::span<const std::uint8_t> initiator_spi,
    std::span<const std::uint8_t> responder_spi,
    std::uint8_t next_payload,
    std::uint8_t version,
    std::uint8_t exchange_type,
    std::uint8_t flags,
    std::uint32_t message_id,
    std::span<const std::uint8_t> payload_bytes) {
    if (initiator_spi.size() != kSpiLength || responder_spi.size() != kSpiLength) {
        throw std::invalid_argument("IKEv2 SPI must be exactly 8 bytes");
    }
    if ((flags & ~kValidHeaderFlagsMask) != 0) {
        throw std::invalid_argument("IKEv2 header contains unsupported flags");
    }
    if ((version >> 4) != kRequiredIkeMajorVersion) {
        throw std::invalid_argument("IKEv2 major version must be 2");
    }
    if (payload_bytes.size() > kMaxPayloadChainSize) {
        throw std::invalid_argument("IKEv2 payload chain exceeds maximum packet length");
    }

    const std::uint32_t total_length =
        static_cast<std::uint32_t>(kIkeHeaderLength + payload_bytes.size());

    std::vector<std::uint8_t> packet;
    packet.reserve(total_length);
    packet.insert(packet.end(), initiator_spi.begin(), initiator_spi.end());
    packet.insert(packet.end(), responder_spi.begin(), responder_spi.end());
    packet.push_back(next_payload);
    packet.push_back(version);
    packet.push_back(exchange_type);
    packet.push_back(flags);
    write_be32(packet, message_id);
    write_be32(packet, total_length);
    packet.insert(packet.end(), payload_bytes.begin(), payload_bytes.end());
    return packet;
}

IkeHeader decode_ike_header(std::span<const std::uint8_t> packet) {
    if (packet.size() < kIkeHeaderLength || packet.size() > kMaxPacketSize) {
        throw std::invalid_argument("IKEv2 packet length out of bounds");
    }

    const std::uint8_t version = packet[17];
    if ((version >> 4) != kRequiredIkeMajorVersion) {
        throw std::invalid_argument("IKEv2 major version must be 2");
    }

    const std::uint8_t flags = packet[19];
    if ((flags & ~kValidHeaderFlagsMask) != 0) {
        throw std::invalid_argument("IKEv2 header contains unsupported flags");
    }

    const std::uint32_t length = read_be32(packet, 24);
    if (length != packet.size()) {
        throw std::invalid_argument("IKEv2 header length does not match packet size");
    }

    IkeHeader header;
    header.initiator_spi.assign(packet.begin(), packet.begin() + kSpiLength);
    header.responder_spi.assign(packet.begin() + kSpiLength, packet.begin() + 2 * kSpiLength);
    header.next_payload = packet[16];
    header.version = version;
    header.exchange_type = packet[18];
    header.flags = flags;
    header.message_id = read_be32(packet, 20);
    header.length = length;
    return header;
}

std::vector<std::uint8_t> encode_ike_packet(
    std::span<const std::uint8_t> initiator_spi,
    std::span<const std::uint8_t> responder_spi,
    std::uint8_t next_payload,
    std::uint8_t version,
    std::uint8_t exchange_type,
    std::uint8_t flags,
    std::uint32_t message_id,
    std::span<const std::uint8_t> payload_bytes) {
    return encode_ike_header(
        initiator_spi, responder_spi, next_payload, version,
        exchange_type, flags, message_id, payload_bytes);
}

std::vector<IkePayload> parse_ike_payload_chain(
    std::uint8_t first_payload_type,
    std::span<const std::uint8_t> payload_bytes) {
    if (payload_bytes.size() > kMaxPayloadChainSize) {
        throw std::invalid_argument("IKEv2 payload chain exceeds maximum size");
    }

    std::vector<IkePayload> parsed;
    std::size_t offset = 0;
    std::uint8_t current_type = first_payload_type;

    try {
        while (current_type != 0) {
            if (parsed.size() >= kMaxPayloadCount) {
                throw std::invalid_argument("IKEv2 payload chain exceeds maximum payload count");
            }
            if (payload_bytes.size() - offset < kGenericPayloadHeaderLength) {
                throw std::invalid_argument("Truncated IKEv2 generic payload header");
            }

            const std::uint8_t next_type = payload_bytes[offset];
            const std::uint8_t flags = payload_bytes[offset + 1];
            const std::uint16_t payload_length = read_be16(payload_bytes, offset + 2);

            if ((flags & ~kCriticalBitMask) != 0) {
                throw std::invalid_argument("IKEv2 payload header has non-zero reserved bits");
            }
            if (payload_length < kGenericPayloadHeaderLength ||
                payload_length > payload_bytes.size() - offset) {
                throw std::invalid_argument("Invalid IKEv2 payload length");
            }

            const std::size_t body_offset = offset + kGenericPayloadHeaderLength;
            const std::size_t body_length = payload_length - kGenericPayloadHeaderLength;

            IkePayload entry;
            entry.next_payload = next_type;
            entry.critical = (flags & kCriticalBitMask) != 0;
            entry.payload_type = current_type;
            entry.body.assign(
                payload_bytes.begin() + static_cast<std::ptrdiff_t>(body_offset),
                payload_bytes.begin() + static_cast<std::ptrdiff_t>(body_offset + body_length));

            offset += payload_length;
            parsed.push_back(std::move(entry));

            if (is_encrypted_payload_type(current_type)) {
                if (offset != payload_bytes.size()) {
                    throw std::invalid_argument("Trailing bytes after SK/SKF payload");
                }
                break;
            }

            current_type = next_type;
        }

        if (offset != payload_bytes.size()) {
            throw std::invalid_argument("Trailing bytes after end of IKEv2 payload chain");
        }
    } catch (...) {
        cleanse_payloads(parsed);
        throw;
    }

    return parsed;
}

std::vector<std::uint8_t> encode_ike_payload_chain(
    std::span<const IkePayload> payloads) {
    if (payloads.size() > kMaxPayloadCount) {
        throw std::invalid_argument("IKEv2 payload chain exceeds maximum payload count");
    }

    std::size_t total_size = 0;
    for (std::size_t i = 0; i < payloads.size(); ++i) {
        const auto& payload = payloads[i];
        if (payload.payload_type == 0) {
            throw std::invalid_argument("IKEv2 payload_type must be non-zero");
        }
        if (payload.body.size() > kMaxPayloadBodySize) {
            throw std::invalid_argument("IKEv2 payload body exceeds maximum size");
        }
        if (is_encrypted_payload_type(payload.payload_type) && i + 1 != payloads.size()) {
            throw std::invalid_argument("SK/SKF must be the final outer payload");
        }
        const std::size_t encoded_len = kGenericPayloadHeaderLength + payload.body.size();
        if (encoded_len > kMaxPayloadChainSize - total_size) {
            throw std::invalid_argument("Encoded IKEv2 payload chain exceeds maximum size");
        }
        total_size += encoded_len;
    }

    std::vector<std::uint8_t> encoded;
    encoded.reserve(total_size);
    try {
        for (std::size_t i = 0; i < payloads.size(); ++i) {
            const auto& payload = payloads[i];
            const std::uint8_t wire_next = is_encrypted_payload_type(payload.payload_type)
                ? payload.next_payload
                : ((i + 1 < payloads.size()) ? payloads[i + 1].payload_type : 0);
            const std::uint8_t wire_flags = payload.critical ? kCriticalBitMask : 0x00;
            const std::uint16_t wire_len =
                static_cast<std::uint16_t>(kGenericPayloadHeaderLength + payload.body.size());

            encoded.push_back(wire_next);
            encoded.push_back(wire_flags);
            write_be16(encoded, wire_len);
            encoded.insert(encoded.end(), payload.body.begin(), payload.body.end());
        }
    } catch (...) {
        cleanse_vector(encoded);
        throw;
    }

    return encoded;
}

IkePacket decode_ike_packet(std::span<const std::uint8_t> packet) {
    IkeHeader header = decode_ike_header(packet);
    std::vector<IkePayload> payloads =
        parse_ike_payload_chain(header.next_payload, packet.subspan(kIkeHeaderLength));

    IkePacket decoded;
    decoded.initiator_spi = std::move(header.initiator_spi);
    decoded.responder_spi = std::move(header.responder_spi);
    decoded.next_payload = header.next_payload;
    decoded.version = header.version;
    decoded.exchange_type = header.exchange_type;
    decoded.flags = header.flags;
    decoded.message_id = header.message_id;
    decoded.payloads = std::move(payloads);
    return decoded;
}

}  // namespace aw
