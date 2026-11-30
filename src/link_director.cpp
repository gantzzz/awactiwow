#include "aw/link_director.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace aw {
namespace {

constexpr std::uint8_t kLinkDirectorVersion = 2;
constexpr std::size_t kMaxTlvValueLength = 255;
constexpr std::size_t kMaxTlvCount = 32;

[[nodiscard]] std::uint16_t read_u16_be(std::span<const std::uint8_t> src) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(src[0]) << 8) |
                                      static_cast<std::uint16_t>(src[1]));
}

void write_u16_be(std::uint8_t* dst, std::uint16_t value) noexcept {
    dst[0] = static_cast<std::uint8_t>((value >> 8) & 0xffu);
    dst[1] = static_cast<std::uint8_t>(value & 0xffu);
}

void write_u64_be(std::uint8_t* dst, std::uint64_t value) noexcept {
    for (std::size_t i = 0; i < 8; ++i) {
        dst[i] = static_cast<std::uint8_t>((value >> ((7 - i) * 8)) & 0xffu);
    }
}

[[nodiscard]] std::optional<std::string_view> lookup_known_type_name(std::uint8_t type) noexcept {
    switch (type) {
    case 0x01:
        return "Hello";
    case 0x02:
        return "UpdateWiFiAddressIPv6";
    case 0x03:
        return "UpdateWiFiAddressIPv4";
    case 0x04:
        return "UpdateWiFiSignature";
    case 0x05:
        return "PreferWiFi";
    case 0x06:
        return "DeviceLinkState";
    case 0x07:
        return "PreferWiFiAck";
    case 0x08:
        return "ForceWoW";
    case 0x09:
        return "UpdateAWDLAddressIPv6";
    case 0x0a:
        return "AWDLReachable";
    case 0x0b:
        return "RequestFlags";
    case 0x0c:
        return "NetInfo";
    case 0x0d:
        return "LinkUpgrade";
    case 0x0e:
        return "DeviceThermalPressureLevel";
    case 0x0f:
        return "CountryCode";
    case 0x10:
        return "DNSProxy";
    case 0x11:
        return "DNSProxyUpdate";
    case 0x12:
        return "DiscoveryProxy";
    case 0x13:
        return "DiscoveryProxyUpdate";
    case 0x14:
        return "ApplicationServiceEndpointsRequest";
    case 0x15:
        return "ApplicationServiceEndpointsResponse";
    case 0x16:
        return "DevicePluggedIn";
    case 0x17:
        return "TLSIdentitySPKI";
    case 0xff:
        return "Test";
    default:
        return std::nullopt;
    }
}

void append_hex_byte(std::string& out, std::uint8_t byte) {
    static constexpr char kHexDigits[] = "0123456789abcdef";
    out.push_back(kHexDigits[(byte >> 4) & 0x0fu]);
    out.push_back(kHexDigits[byte & 0x0fu]);
}

}  // namespace

std::uint64_t link_director_sequence_seed() {
    const auto wall_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
    const auto elapsed_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                std::chrono::steady_clock::now().time_since_epoch())
                                .count();
    const std::int64_t seed =
        static_cast<std::int64_t>(wall_ms) * 1000 - (static_cast<std::int64_t>(elapsed_ns) / 2000);
    if (seed <= 0) {
        throw std::invalid_argument("LinkDirector sequence seed must be positive");
    }
    return static_cast<std::uint64_t>(seed);
}

std::vector<std::uint8_t> encode_link_director_message_with_value(
    std::uint64_t identifier, int type, std::span<const std::uint8_t> value) {
    if (identifier == 0) {
        throw std::invalid_argument("LinkDirector identifier must be non-zero");
    }
    if (type < 0 || type > 255) {
        throw std::invalid_argument("LinkDirector message type out of uint8_t range");
    }
    const auto type_byte = static_cast<std::uint8_t>(type);
    if (!lookup_known_type_name(type_byte).has_value()) {
        throw std::invalid_argument("unknown LinkDirector message type");
    }
    if (value.size() > kMaxTlvValueLength) {
        throw std::invalid_argument("LinkDirector TLV value exceeds 255 bytes");
    }

    const std::uint16_t tlv_total_len =
        static_cast<std::uint16_t>(kLinkDirectorTlvHeaderLength + value.size());
    std::vector<std::uint8_t> out(kLinkDirectorHeaderLength + tlv_total_len, 0);
    out[0] = kLinkDirectorVersion;
    out[1] = 0;
    write_u16_be(out.data() + 2, tlv_total_len);
    // bytes 4..7 remain zeroed
    write_u64_be(out.data() + 8, identifier);

    out[16] = type_byte;
    write_u16_be(out.data() + 17, static_cast<std::uint16_t>(value.size()));
    std::copy(value.begin(), value.end(), out.data() + 19);
    return out;
}

std::vector<std::uint8_t> encode_link_director_message(std::uint64_t identifier, int type) {
    if (type == kLinkDirectorHello) {
        return encode_link_director_message_with_value(identifier, type, {});
    }
    if (type == kLinkDirectorDeviceLinkState) {
        const std::uint8_t scalable = kLinkDirectorBluetoothScalable;
        return encode_link_director_message_with_value(
            identifier, type, std::span<const std::uint8_t>(&scalable, 1));
    }
    throw std::invalid_argument("encode_link_director_message only supports Hello (1) or DeviceLinkState (6)");
}

std::string describe_link_director_message(std::span<const std::uint8_t> data) {
    if (data.size() < kLinkDirectorHeaderLength + kLinkDirectorTlvHeaderLength) {
        throw std::invalid_argument("LinkDirector message shorter than minimum 19 bytes");
    }
    if (data[0] != kLinkDirectorVersion || data[1] != 0) {
        throw std::invalid_argument("LinkDirector message has invalid version or reserved byte");
    }
    for (std::size_t i = 4; i < 8; ++i) {
        if (data[i] != 0) {
            throw std::invalid_argument("LinkDirector reserved zero bytes are non-zero");
        }
    }

    const std::size_t tlv_total_len = read_u16_be(data.subspan(2, 2));
    if (tlv_total_len != data.size() - kLinkDirectorHeaderLength) {
        throw std::invalid_argument("LinkDirector tlv_total_length does not match payload size");
    }

    std::string entries;
    std::size_t pos = kLinkDirectorHeaderLength;
    std::size_t count = 0;
    bool any_redacted = false;

    while (pos < data.size()) {
        if (count >= kMaxTlvCount) {
            throw std::invalid_argument("LinkDirector message exceeds maximum of 32 TLVs");
        }
        if (data.size() - pos < kLinkDirectorTlvHeaderLength) {
            throw std::invalid_argument("LinkDirector truncated TLV header");
        }

        const std::uint8_t type = data[pos];
        const std::size_t len = read_u16_be(data.subspan(pos + 1, 2));
        pos += kLinkDirectorTlvHeaderLength;
        if (data.size() - pos < len) {
            throw std::invalid_argument("LinkDirector truncated TLV value");
        }
        const auto value = data.subspan(pos, len);
        pos += len;

        if (count > 0) {
            entries += ", ";
        }
        const std::string_view name = lookup_known_type_name(type).value_or("Unknown");
        entries += "{type=" + std::to_string(type) + " ";
        entries += name;
        entries += " length=" + std::to_string(len);
        if (len == 0) {
            entries += " value=-}";
        } else if (len == 1) {
            entries += " value=";
            append_hex_byte(entries, value[0]);
            entries += "}";
        } else if (len == 2) {
            entries += " value=";
            append_hex_byte(entries, value[0]);
            append_hex_byte(entries, value[1]);
            entries += "}";
        } else {
            entries += "}";
            any_redacted = true;
        }
        ++count;
    }

    std::string out = "version=2 tlvBytes=" + std::to_string(tlv_total_len) +
                      " tlvCount=" + std::to_string(count) +
                      " entries=[" + entries + "]";
    if (any_redacted) {
        out += "; identifier/value bytes logged=false";
    }
    return out;
}

}  // namespace aw
