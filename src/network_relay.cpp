#include "aw/network_relay.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kIpv6HeaderLength = 40;
constexpr std::size_t kMinIpv4HeaderLength = 20;
constexpr std::uint8_t kIpv6NextHeaderTcp = 6;
constexpr std::uint8_t kIpv6NextHeaderEsp = 50;
constexpr std::uint8_t kDefaultHopLimit = 64;

[[nodiscard]] std::uint16_t read_be16(std::span<const std::uint8_t> data, std::size_t offset) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[offset]) << 8U) |
                                      static_cast<std::uint16_t>(data[offset + 1U]));
}

[[nodiscard]] std::uint16_t internet_checksum(std::span<const std::uint8_t> data) noexcept {
    std::uint32_t sum = 0;
    std::size_t i = 0;
    while (i + 1U < data.size()) {
        sum += read_be16(data, i);
        i += 2U;
    }
    if (i < data.size()) {
        sum += static_cast<std::uint32_t>(data[i]) << 8U;
    }
    while ((sum >> 16U) != 0U) {
        sum = (sum & 0xffffU) + (sum >> 16U);
    }
    return static_cast<std::uint16_t>(~sum & 0xffffU);
}

[[nodiscard]] std::array<std::uint8_t, 2> known_header_check(std::uint8_t type,
                                                             std::uint16_t payload_length) noexcept {
    return {
        static_cast<std::uint8_t>(((payload_length >> 8U) & 0xffU) ^ (type >> 4U)),
        static_cast<std::uint8_t>((payload_length & 0xffU) ^ ((type << 4U) & 0xffU)),
    };
}

[[nodiscard]] bool is_internet_checksum_type(std::uint8_t type) noexcept {
    return type >= kNetworkRelayPadN && type <= kNetworkRelayControl;
}

[[nodiscard]] bool is_known_ipv6_type(std::uint8_t type) noexcept {
    return type >= kNetworkRelayKnownIpv6Esp && type <= kNetworkRelayKnownIpv6EspClassCEct0;
}

[[nodiscard]] bool is_valid_framed_type(std::uint8_t type) noexcept {
    return is_internet_checksum_type(type) || is_known_ipv6_type(type);
}

[[nodiscard]] bool is_valid_ipv6(std::span<const std::uint8_t> packet) noexcept {
    if (packet.size() < kIpv6HeaderLength) {
        return false;
    }
    if (((packet[0] & 0xf0U) >> 4U) != 6U) {
        return false;
    }
    const std::size_t declared_payload = read_be16(packet, 4);
    return declared_payload == packet.size() - kIpv6HeaderLength;
}

[[nodiscard]] bool is_valid_ipv4(std::span<const std::uint8_t> packet) noexcept {
    if (packet.size() < kMinIpv4HeaderLength) {
        return false;
    }
    if (((packet[0] & 0xf0U) >> 4U) != 4U) {
        return false;
    }
    const std::size_t ihl = static_cast<std::size_t>(packet[0] & 0x0fU);
    if (ihl < 5U || ihl * 4U > packet.size()) {
        return false;
    }
    const std::size_t total_len = read_be16(packet, 2);
    return total_len == packet.size();
}

[[nodiscard]] bool is_valid_ip_packet(std::span<const std::uint8_t> packet) noexcept {
    if (packet.empty()) {
        return false;
    }
    const std::uint8_t version = static_cast<std::uint8_t>((packet[0] & 0xf0U) >> 4U);
    if (version == 6U) {
        return is_valid_ipv6(packet);
    }
    if (version == 4U) {
        return is_valid_ipv4(packet);
    }
    return false;
}

[[nodiscard]] std::array<std::uint8_t, 16> to_class_c(std::span<const std::uint8_t, 16> class_d) noexcept {
    std::array<std::uint8_t, 16> out{};
    std::copy(class_d.begin(), class_d.end(), out.begin());
    out[8] = 0x00;
    out[9] = 0x0c;
    return out;
}

[[nodiscard]] std::vector<std::uint8_t> build_ipv6_packet(
    std::uint8_t traffic_class, std::uint32_t flow_label, std::uint8_t next_header, std::uint8_t hop_limit,
    std::span<const std::uint8_t, 16> source, std::span<const std::uint8_t, 16> destination,
    std::span<const std::uint8_t> upper_payload) {
    if (upper_payload.size() > 0xffffU) {
        throw std::invalid_argument("IPv6 upper-layer payload exceeds 65535 bytes");
    }
    const std::uint16_t upper_len = static_cast<std::uint16_t>(upper_payload.size());
    std::vector<std::uint8_t> packet;
    packet.reserve(kIpv6HeaderLength + upper_payload.size());

    packet.push_back(static_cast<std::uint8_t>(0x60U | ((traffic_class >> 4U) & 0x0fU)));
    packet.push_back(static_cast<std::uint8_t>(((traffic_class << 4U) & 0xf0U) |
                                               ((flow_label >> 16U) & 0x0fU)));
    packet.push_back(static_cast<std::uint8_t>((flow_label >> 8U) & 0xffU));
    packet.push_back(static_cast<std::uint8_t>(flow_label & 0xffU));
    packet.push_back(static_cast<std::uint8_t>((upper_len >> 8U) & 0xffU));
    packet.push_back(static_cast<std::uint8_t>(upper_len & 0xffU));
    packet.push_back(next_header);
    packet.push_back(hop_limit);
    packet.insert(packet.end(), source.begin(), source.end());
    packet.insert(packet.end(), destination.begin(), destination.end());
    packet.insert(packet.end(), upper_payload.begin(), upper_payload.end());

    if (!is_valid_ipv6(packet)) {
        throw std::invalid_argument("reconstructed IPv6 packet is invalid");
    }
    return packet;
}

[[nodiscard]] std::vector<std::uint8_t> reconstruct_known_ipv6(
    std::uint8_t type, std::span<const std::uint8_t> payload, std::span<const std::uint8_t, 16> source_class_d,
    std::span<const std::uint8_t, 16> destination_class_d) {
    const std::uint8_t tc = (type == kNetworkRelayKnownIpv6EspEct0 || type == kNetworkRelayKnownIpv6TcpEct0 ||
                             type == kNetworkRelayKnownIpv6EspClassCEct0)
                                ? 2U
                                : 0U;
    const std::uint8_t nh =
        (type == kNetworkRelayKnownIpv6Tcp || type == kNetworkRelayKnownIpv6TcpEct0) ? kIpv6NextHeaderTcp
                                                                                     : kIpv6NextHeaderEsp;

    if (type == kNetworkRelayKnownIpv6EspClassC || type == kNetworkRelayKnownIpv6EspClassCEct0) {
        const auto src_c = to_class_c(source_class_d);
        const auto dst_c = to_class_c(destination_class_d);
        return build_ipv6_packet(tc, 0U, nh, kDefaultHopLimit, src_c, dst_c, payload);
    }
    return build_ipv6_packet(tc, 0U, nh, kDefaultHopLimit, source_class_d, destination_class_d, payload);
}

void read_bytes(std::span<const std::uint8_t> payload, std::size_t& offset, std::span<std::uint8_t> dst) {
    if (offset > payload.size() || dst.size() > payload.size() - offset) {
        throw std::invalid_argument("truncated 6LoWPAN IPHC payload");
    }
    std::copy_n(payload.begin() + static_cast<std::ptrdiff_t>(offset), dst.size(), dst.begin());
    offset += dst.size();
}

[[nodiscard]] std::uint8_t read_byte(std::span<const std::uint8_t> payload, std::size_t& offset) {
    if (offset >= payload.size()) {
        throw std::invalid_argument("truncated 6LoWPAN IPHC payload");
    }
    return payload[offset++];
}

void cleanse_frames(std::vector<NetworkRelayFrame>& frames) noexcept {
    for (auto& frame : frames) {
        if (!frame.payload.empty()) {
            OPENSSL_cleanse(frame.payload.data(), frame.payload.size());
        }
        if (!frame.ip_packet.empty()) {
            OPENSSL_cleanse(frame.ip_packet.data(), frame.ip_packet.size());
        }
    }
    frames.clear();
}

}  // namespace

std::vector<std::uint8_t> encode_network_relay_frame(std::uint8_t type, std::span<const std::uint8_t> payload) {
    if (type == kNetworkRelayPad0) {
        if (!payload.empty()) {
            throw std::invalid_argument("Pad0 frame must have empty payload");
        }
        return {kNetworkRelayPad0};
    }

    if (!is_valid_framed_type(type)) {
        throw std::invalid_argument("unsupported NetworkRelay frame type");
    }
    if (payload.size() > 0xffffU) {
        throw std::invalid_argument("NetworkRelay payload exceeds 65535 bytes");
    }

    if (type == kNetworkRelayPadN) {
        if (std::any_of(payload.begin(), payload.end(), [](std::uint8_t b) { return b != 0U; })) {
            throw std::invalid_argument("PadN frame payload must be all zeroes");
        }
    } else if (type == kNetworkRelayUncompressedIp) {
        if (!is_valid_ip_packet(payload)) {
            throw std::invalid_argument("UncompressedIp frame payload is not a valid IP packet");
        }
    }

    const std::uint16_t len = static_cast<std::uint16_t>(payload.size());
    std::vector<std::uint8_t> frame;
    frame.reserve(3U + payload.size() + 2U);
    frame.push_back(type);
    frame.push_back(static_cast<std::uint8_t>((len >> 8U) & 0xffU));
    frame.push_back(static_cast<std::uint8_t>(len & 0xffU));
    frame.insert(frame.end(), payload.begin(), payload.end());

    if (is_internet_checksum_type(type)) {
        const std::uint16_t csum = internet_checksum(frame);
        frame.push_back(static_cast<std::uint8_t>((csum >> 8U) & 0xffU));
        frame.push_back(static_cast<std::uint8_t>(csum & 0xffU));
    } else {
        const auto check = known_header_check(type, len);
        frame.push_back(check[0]);
        frame.push_back(check[1]);
    }
    return frame;
}

std::vector<std::uint8_t> reconstruct_lowpan_ipv6(
    std::span<const std::uint8_t> payload, std::span<const std::uint8_t, 16> source_class_d,
    std::span<const std::uint8_t, 16> destination_class_d) {
    if (payload.size() < 3U || (payload[0] & 0xe0U) != 0x60U) {
        throw std::invalid_argument("invalid 6LoWPAN IPHC dispatch");
    }

    const std::uint8_t first = payload[0];
    const std::uint8_t second = payload[1];

    const std::uint8_t tf = static_cast<std::uint8_t>((first >> 3U) & 0x03U);
    const bool nh = (first & 0x04U) != 0U;
    const std::uint8_t hlim = static_cast<std::uint8_t>(first & 0x03U);

    const bool cid = (second & 0x80U) != 0U;
    const bool sac = (second & 0x40U) != 0U;
    const std::uint8_t sam = static_cast<std::uint8_t>((second >> 4U) & 0x03U);
    const bool m = (second & 0x08U) != 0U;
    const bool dac = (second & 0x04U) != 0U;
    const std::uint8_t dam = static_cast<std::uint8_t>(second & 0x03U);

    std::uint8_t traffic_class = 0;
    std::uint8_t next_header = 0;
    std::uint8_t hop_limit = 0;
    std::array<std::uint8_t, 16> source{};
    std::array<std::uint8_t, 16> destination{};
    std::size_t offset = 2U;

    if (tf == 3U && !nh && hlim == 1U && !cid && second == 0x1bU) {
        if (payload.size() < 12U) {
            throw std::invalid_argument("truncated 6LoWPAN link-local multicast packet");
        }
        next_header = payload[2];
        source[0] = 0xfe;
        source[1] = 0x80;
        std::copy_n(payload.begin() + 3, 8, source.begin() + 8);
        destination[0] = 0xff;
        destination[1] = 0x02;
        destination[15] = payload[11];
        hop_limit = 1U;
        offset = 12U;
        return build_ipv6_packet(0U, 0U, next_header, hop_limit, source, destination,
                                 payload.subspan(offset));
    }

    if (tf == 2U) {
        traffic_class = read_byte(payload, offset);
    } else if (tf == 3U) {
        traffic_class = 0U;
    } else {
        throw std::invalid_argument("unsupported 6LoWPAN IPHC TF encoding");
    }

    if (nh) {
        throw std::invalid_argument("6LoWPAN NHC next-header compression is not supported");
    }
    next_header = read_byte(payload, offset);

    switch (hlim) {
        case 1U:
            hop_limit = 1U;
            break;
        case 2U:
            hop_limit = 64U;
            break;
        case 3U:
            hop_limit = 255U;
            break;
        case 0U:
        default:
            hop_limit = read_byte(payload, offset);
            break;
    }

    if (second == 0x33U) {
        std::copy(source_class_d.begin(), source_class_d.end(), source.begin());
        std::copy(destination_class_d.begin(), destination_class_d.end(), destination.begin());
    } else if (second == 0x66U) {
        std::copy(source_class_d.begin(), source_class_d.end(), source.begin());
        std::copy(destination_class_d.begin(), destination_class_d.end(), destination.begin());
        std::array<std::uint8_t, 4> inline_bytes{};
        read_bytes(payload, offset, inline_bytes);
        source[8] = inline_bytes[0];
        source[9] = inline_bytes[1];
        destination[8] = inline_bytes[2];
        destination[9] = inline_bytes[3];
    } else if (second == 0x30U) {
        std::copy(destination_class_d.begin(), destination_class_d.end(), destination.begin());
        read_bytes(payload, offset, source);
    } else if (second == 0x03U) {
        std::copy(source_class_d.begin(), source_class_d.end(), source.begin());
        read_bytes(payload, offset, destination);
    } else if (!m && !sac && !dac && sam == 0U && dam == 0U) {
        read_bytes(payload, offset, destination);
        read_bytes(payload, offset, source);
    } else {
        if (!sac) {
            if (sam == 0U) {
                read_bytes(payload, offset, source);
            } else if (sam == 1U) {
                source[0] = 0xfe;
                source[1] = 0x80;
                read_bytes(payload, offset, std::span<std::uint8_t>(source.data() + 8, 8));
            } else if (sam == 2U) {
                source[0] = 0xfe;
                source[1] = 0x80;
                source[11] = 0xff;
                source[12] = 0xfe;
                read_bytes(payload, offset, std::span<std::uint8_t>(source.data() + 14, 2));
            } else {
                std::copy(source_class_d.begin(), source_class_d.end(), source.begin());
            }
        } else {
            std::copy(source_class_d.begin(), source_class_d.end(), source.begin());
            if (sam == 1U && payload.size() - offset >= 8U) {
                read_bytes(payload, offset, std::span<std::uint8_t>(source.data() + 8, 8));
            } else if (sam == 2U && payload.size() - offset >= 2U) {
                read_bytes(payload, offset, std::span<std::uint8_t>(source.data() + 14, 2));
            }
        }

        if (!m) {
            if (!dac) {
                if (dam == 0U) {
                    read_bytes(payload, offset, destination);
                } else if (dam == 1U) {
                    destination[0] = 0xfe;
                    destination[1] = 0x80;
                    read_bytes(payload, offset, std::span<std::uint8_t>(destination.data() + 8, 8));
                } else if (dam == 2U) {
                    destination[0] = 0xfe;
                    destination[1] = 0x80;
                    destination[11] = 0xff;
                    destination[12] = 0xfe;
                    read_bytes(payload, offset, std::span<std::uint8_t>(destination.data() + 14, 2));
                } else {
                    std::copy(destination_class_d.begin(), destination_class_d.end(), destination.begin());
                }
            } else {
                std::copy(destination_class_d.begin(), destination_class_d.end(), destination.begin());
                if (dam == 1U && payload.size() - offset >= 8U) {
                    read_bytes(payload, offset, std::span<std::uint8_t>(destination.data() + 8, 8));
                } else if (dam == 2U && payload.size() - offset >= 2U) {
                    read_bytes(payload, offset, std::span<std::uint8_t>(destination.data() + 14, 2));
                }
            }
        } else {
            if (!dac) {
                if (dam == 0U) {
                    read_bytes(payload, offset, destination);
                } else if (dam == 1U) {
                    std::array<std::uint8_t, 6> mcast{};
                    read_bytes(payload, offset, mcast);
                    destination[0] = 0xff;
                    destination[1] = mcast[0];
                    std::copy_n(mcast.begin() + 1, 5, destination.begin() + 11);
                } else if (dam == 2U) {
                    std::array<std::uint8_t, 4> mcast{};
                    read_bytes(payload, offset, mcast);
                    destination[0] = 0xff;
                    destination[1] = mcast[0];
                    std::copy_n(mcast.begin() + 1, 3, destination.begin() + 13);
                } else {
                    destination[0] = 0xff;
                    destination[1] = 0x02;
                    destination[15] = read_byte(payload, offset);
                }
            } else {
                if (dam == 0U) {
                    std::array<std::uint8_t, 7> mcast{};
                    read_bytes(payload, offset, mcast);
                    destination[0] = 0xff;
                    std::copy_n(mcast.begin(), 3, destination.begin() + 1);
                    std::copy_n(mcast.begin() + 3, 4, destination.begin() + 12);
                } else {
                    destination[0] = 0xff;
                    destination[1] = 0x02;
                    if (offset < payload.size()) {
                        destination[15] = payload[offset++];
                    }
                }
            }
        }
    }

    return build_ipv6_packet(traffic_class, 0U, next_header, hop_limit, source, destination,
                             payload.subspan(offset));
}

std::vector<std::uint8_t> encode_best_ipv6(
    std::span<const std::uint8_t> ipv6_packet, std::span<const std::uint8_t, 16> source_class_d,
    std::span<const std::uint8_t, 16> destination_class_d) {
    if (!is_valid_ipv6(ipv6_packet)) {
        throw std::invalid_argument("encode_best_ipv6 requires a valid IPv6 packet");
    }

    const std::uint8_t tc = static_cast<std::uint8_t>(((ipv6_packet[0] & 0x0fU) << 4U) |
                                                      ((ipv6_packet[1] & 0xf0U) >> 4U));
    const std::uint32_t flow_label = (static_cast<std::uint32_t>(ipv6_packet[1] & 0x0fU) << 16U) |
                                     (static_cast<std::uint32_t>(ipv6_packet[2]) << 8U) |
                                     static_cast<std::uint32_t>(ipv6_packet[3]);
    const std::uint8_t next_header = ipv6_packet[6];
    const std::uint8_t hop_limit = ipv6_packet[7];

    const auto src = ipv6_packet.subspan<8, 16>();
    const auto dst = ipv6_packet.subspan<24, 16>();
    const auto upper = ipv6_packet.subspan(kIpv6HeaderLength);

    if (flow_label == 0U && hop_limit == kDefaultHopLimit && (tc == 0U || tc == 2U)) {
        const bool match_d = std::equal(src.begin(), src.end(), source_class_d.begin()) &&
                             std::equal(dst.begin(), dst.end(), destination_class_d.begin());
        if (next_header == kIpv6NextHeaderTcp && match_d) {
            return encode_network_relay_frame(
                tc == 2U ? kNetworkRelayKnownIpv6TcpEct0 : kNetworkRelayKnownIpv6Tcp, upper);
        }
        if (next_header == kIpv6NextHeaderEsp) {
            const auto src_c = to_class_c(source_class_d);
            const auto dst_c = to_class_c(destination_class_d);
            const bool match_c = std::equal(src.begin(), src.end(), src_c.begin()) &&
                                 std::equal(dst.begin(), dst.end(), dst_c.begin());
            if (match_c) {
                return encode_network_relay_frame(
                    tc == 2U ? kNetworkRelayKnownIpv6EspClassCEct0 : kNetworkRelayKnownIpv6EspClassC, upper);
            }
            if (match_d) {
                return encode_network_relay_frame(
                    tc == 2U ? kNetworkRelayKnownIpv6EspEct0 : kNetworkRelayKnownIpv6Esp, upper);
            }
        }
    }

    return encode_network_relay_frame(kNetworkRelayUncompressedIp, ipv6_packet);
}

NetworkRelayDecoder::NetworkRelayDecoder(std::span<const std::uint8_t, 16> source_class_d,
                                         std::span<const std::uint8_t, 16> destination_class_d)
    : has_context_(true) {
    std::copy(source_class_d.begin(), source_class_d.end(), source_.begin());
    std::copy(destination_class_d.begin(), destination_class_d.end(), destination_.begin());
}

NetworkRelayDecoder::~NetworkRelayDecoder() {
    if (!buffer_.empty()) {
        OPENSSL_cleanse(buffer_.data(), buffer_.size());
    }
    OPENSSL_cleanse(source_.data(), source_.size());
    OPENSSL_cleanse(destination_.data(), destination_.size());
}

void NetworkRelayDecoder::fail() noexcept {
    if (!buffer_.empty()) {
        OPENSSL_cleanse(buffer_.data(), buffer_.size());
        buffer_.clear();
    }
    poisoned_ = true;
}

void NetworkRelayDecoder::require_usable() const {
    if (poisoned_) {
        throw std::logic_error("NetworkRelayDecoder is poisoned");
    }
}

std::size_t NetworkRelayDecoder::buffered() const {
    require_usable();
    return buffer_.size();
}

std::vector<NetworkRelayFrame> NetworkRelayDecoder::push(std::span<const std::uint8_t> bytes) {
    require_usable();

    if (bytes.size() > kNetworkRelayMaxBufferedBytes ||
        buffer_.size() > kNetworkRelayMaxBufferedBytes - bytes.size()) {
        fail();
        throw std::invalid_argument("NetworkRelayDecoder buffer limit exceeded");
    }

    buffer_.insert(buffer_.end(), bytes.begin(), bytes.end());

    std::vector<NetworkRelayFrame> frames;
    std::size_t offset = 0;

    try {
        while (offset < buffer_.size()) {
            const std::uint8_t type = buffer_[offset];
            if (type == kNetworkRelayPad0) {
                frames.push_back(NetworkRelayFrame{kNetworkRelayPad0, {}, {}});
                offset += 1U;
                continue;
            }

            if (!is_valid_framed_type(type)) {
                throw std::invalid_argument("unknown NetworkRelay frame type");
            }

            if (buffer_.size() - offset < 3U) {
                break;
            }

            const std::uint16_t payload_len = read_be16(buffer_, offset + 1U);
            const std::size_t frame_len = 3U + static_cast<std::size_t>(payload_len) + 2U;
            if (buffer_.size() - offset < frame_len) {
                break;
            }

            const std::span<const std::uint8_t> frame_span(buffer_.data() + offset, frame_len);
            if (is_internet_checksum_type(type)) {
                const std::uint16_t expected = internet_checksum(frame_span.first(3U + payload_len));
                const std::uint16_t actual = read_be16(frame_span, 3U + payload_len);
                if (actual != expected) {
                    throw std::invalid_argument("NetworkRelay Internet checksum mismatch");
                }
            } else {
                const auto expected = known_header_check(type, payload_len);
                if (frame_span[3U + payload_len] != expected[0] ||
                    frame_span[4U + payload_len] != expected[1]) {
                    throw std::invalid_argument("NetworkRelay known-header check mismatch");
                }
            }

            const auto payload_span = frame_span.subspan(3U, payload_len);
            NetworkRelayFrame frame{};
            frame.type = type;
            frame.payload.assign(payload_span.begin(), payload_span.end());

            if (type == kNetworkRelayPadN) {
                if (std::any_of(payload_span.begin(), payload_span.end(),
                                [](std::uint8_t b) { return b != 0U; })) {
                    throw std::invalid_argument("NetworkRelay PadN frame contains non-zero byte");
                }
            } else if (type == kNetworkRelayUncompressedIp) {
                if (!is_valid_ip_packet(payload_span)) {
                    throw std::invalid_argument("NetworkRelay UncompressedIp frame is invalid");
                }
                frame.ip_packet = frame.payload;
            } else if (type == kNetworkRelayEncapsulated6lowpan) {
                if (!has_context_) {
                    throw std::invalid_argument("NetworkRelay 6LoWPAN frame requires Class-D context");
                }
                frame.ip_packet = reconstruct_lowpan_ipv6(payload_span, source_, destination_);
            } else if (is_known_ipv6_type(type)) {
                if (!has_context_) {
                    throw std::invalid_argument("NetworkRelay known-header frame requires Class-D context");
                }
                frame.ip_packet = reconstruct_known_ipv6(type, payload_span, source_, destination_);
            }

            frames.push_back(std::move(frame));
            offset += frame_len;
        }
    } catch (...) {
        cleanse_frames(frames);
        fail();
        throw;
    }

    if (offset > 0U) {
        std::vector<std::uint8_t> remaining(buffer_.begin() + static_cast<std::ptrdiff_t>(offset),
                                            buffer_.end());
        OPENSSL_cleanse(buffer_.data(), buffer_.size());
        buffer_ = std::move(remaining);
    }

    return frames;
}

}  // namespace aw
