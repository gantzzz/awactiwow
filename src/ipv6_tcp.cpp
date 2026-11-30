#include "aw/ipv6_tcp.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kIpv6HeaderLength = 40;
constexpr std::size_t kMinTcpHeaderLength = 20;
constexpr std::size_t kMaxTcpHeaderLength = 60;
constexpr std::uint8_t kProtoHopByHop = 0;
constexpr std::uint8_t kProtoTcp = 6;
constexpr std::uint8_t kProtoRouting = 43;
constexpr std::uint8_t kProtoFragment = 44;
constexpr std::uint8_t kProtoAh = 51;
constexpr std::uint8_t kProtoDestOpts = 60;

[[nodiscard]] std::uint16_t read_be16(std::span<const std::uint8_t> data, std::size_t offset) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(data[offset]) << 8U) |
                                      static_cast<std::uint16_t>(data[offset + 1U]));
}

[[nodiscard]] std::uint32_t read_be32(std::span<const std::uint8_t> data, std::size_t offset) noexcept {
    return (static_cast<std::uint32_t>(data[offset]) << 24U) |
           (static_cast<std::uint32_t>(data[offset + 1U]) << 16U) |
           (static_cast<std::uint32_t>(data[offset + 2U]) << 8U) |
           static_cast<std::uint32_t>(data[offset + 3U]);
}

void append_be16(std::vector<std::uint8_t>& out, std::uint16_t v) {
    out.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xffU));
    out.push_back(static_cast<std::uint8_t>(v & 0xffU));
}

void append_be32(std::vector<std::uint8_t>& out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>((v >> 24U) & 0xffU));
    out.push_back(static_cast<std::uint8_t>((v >> 16U) & 0xffU));
    out.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xffU));
    out.push_back(static_cast<std::uint8_t>(v & 0xffU));
}

void write_be16(std::span<std::uint8_t> out, std::size_t offset, std::uint16_t v) noexcept {
    out[offset] = static_cast<std::uint8_t>((v >> 8U) & 0xffU);
    out[offset + 1U] = static_cast<std::uint8_t>(v & 0xffU);
}

[[nodiscard]] std::uint32_t sum_be16_words(std::span<const std::uint8_t> data) noexcept {
    std::uint32_t sum = 0;
    std::size_t i = 0;
    while (i + 1U < data.size()) {
        sum += read_be16(data, i);
        i += 2U;
    }
    if (i < data.size()) {
        sum += static_cast<std::uint32_t>(data[i]) << 8U;
    }
    return sum;
}

[[nodiscard]] std::uint16_t fold_ones_complement(std::uint32_t sum) noexcept {
    while ((sum >> 16U) != 0U) {
        sum = (sum & 0xffffU) + (sum >> 16U);
    }
    return static_cast<std::uint16_t>(sum);
}

[[nodiscard]] std::uint16_t ipv6_tcp_checksum(
    std::span<const std::uint8_t, 16> source, std::span<const std::uint8_t, 16> destination,
    std::span<const std::uint8_t> tcp_segment) noexcept {
    std::uint32_t sum = 0;
    sum += sum_be16_words(source);
    sum += sum_be16_words(destination);
    const std::uint32_t seg_len = static_cast<std::uint32_t>(tcp_segment.size());
    sum += (seg_len >> 16U) & 0xffffU;
    sum += seg_len & 0xffffU;
    sum += kProtoTcp;

    // Sum TCP segment while skipping checksum field at bytes 16..17.
    std::size_t i = 0;
    while (i + 1U < tcp_segment.size()) {
        if (i != 16U) {
            sum += read_be16(tcp_segment, i);
        }
        i += 2U;
    }
    if (i < tcp_segment.size()) {
        sum += static_cast<std::uint32_t>(tcp_segment[i]) << 8U;
    }

    return static_cast<std::uint16_t>(~fold_ones_complement(sum) & 0xffffU);
}

}  // namespace

std::vector<std::uint8_t> encode_ipv6_tcp(
    std::span<const std::uint8_t, 16> source, std::span<const std::uint8_t, 16> destination,
    std::uint16_t source_port, std::uint16_t destination_port, std::uint32_t sequence,
    std::uint32_t acknowledgement, std::uint16_t flags, std::uint16_t window, std::uint16_t urgent,
    std::span<const std::uint8_t> options, std::span<const std::uint8_t> payload) {
    if (source_port == 0U || destination_port == 0U) {
        throw std::invalid_argument("TCP ports must be non-zero");
    }
    if ((flags & ~0x01ffU) != 0U) {
        throw std::invalid_argument("TCP flags contain unsupported bits");
    }
    if (options.size() > 40U || (options.size() & 3U) != 0U) {
        throw std::invalid_argument("TCP options must be 0..40 bytes and 4-byte aligned");
    }
    const std::size_t segment_len = kMinTcpHeaderLength + options.size() + payload.size();
    if (segment_len > 0xffffU) {
        throw std::invalid_argument("IPv6 TCP segment exceeds 65535 bytes");
    }

    std::vector<std::uint8_t> packet;
    packet.reserve(kIpv6HeaderLength + segment_len);

    // IPv6 header (40 bytes)
    packet.push_back(0x60);
    packet.push_back(0x00);
    packet.push_back(0x00);
    packet.push_back(0x00);
    append_be16(packet, static_cast<std::uint16_t>(segment_len));
    packet.push_back(kProtoTcp);
    packet.push_back(64);
    packet.insert(packet.end(), source.begin(), source.end());
    packet.insert(packet.end(), destination.begin(), destination.end());

    // TCP header (20 bytes)
    append_be16(packet, source_port);
    append_be16(packet, destination_port);
    append_be32(packet, sequence);
    append_be32(packet, acknowledgement);
    const std::uint8_t data_offset = static_cast<std::uint8_t>((kMinTcpHeaderLength + options.size()) / 4U);
    packet.push_back(static_cast<std::uint8_t>((data_offset << 4U) | ((flags >> 8U) & 0x01U)));
    packet.push_back(static_cast<std::uint8_t>(flags & 0xffU));
    append_be16(packet, window);
    append_be16(packet, 0U);
    append_be16(packet, urgent);

    packet.insert(packet.end(), options.begin(), options.end());
    packet.insert(packet.end(), payload.begin(), payload.end());

    const std::uint16_t checksum = ipv6_tcp_checksum(
        source, destination, std::span<const std::uint8_t>(packet).subspan(kIpv6HeaderLength));
    write_be16(packet, kIpv6HeaderLength + 16U, checksum);
    return packet;
}

Ipv6TcpSegment decode_ipv6_tcp(std::span<const std::uint8_t> packet, bool verify_checksum) {
    if (packet.size() < kIpv6HeaderLength + kMinTcpHeaderLength) {
        throw std::invalid_argument("IPv6 TCP packet is too short");
    }
    if ((packet[0] & 0xf0U) != 0x60U) {
        throw std::invalid_argument("packet is not IPv6");
    }

    const std::size_t declared_plen = read_be16(packet, 4);
    if (declared_plen > packet.size() - kIpv6HeaderLength) {
        throw std::invalid_argument("IPv6 payload length exceeds packet size");
    }

    Ipv6TcpSegment seg{};
    seg.traffic_class = static_cast<std::uint8_t>(((packet[0] & 0x0fU) << 4U) | ((packet[1] & 0xf0U) >> 4U));
    seg.flow_label = (static_cast<std::uint32_t>(packet[1] & 0x0fU) << 16U) |
                     (static_cast<std::uint32_t>(packet[2]) << 8U) |
                     static_cast<std::uint32_t>(packet[3]);
    seg.hop_limit = packet[7];
    std::copy_n(packet.begin() + 8, 16, seg.source.begin());
    std::copy_n(packet.begin() + 24, 16, seg.destination.begin());

    std::size_t offset = kIpv6HeaderLength;
    const std::size_t end = kIpv6HeaderLength + declared_plen;
    std::uint8_t next_header = packet[6];

    while (next_header != kProtoTcp) {
        std::size_t hdr_len = 0;
        std::uint8_t following = 0;
        if (next_header == kProtoHopByHop || next_header == kProtoRouting || next_header == kProtoDestOpts) {
            if (offset + 2U > end) {
                throw std::invalid_argument("truncated IPv6 extension header");
            }
            following = packet[offset];
            hdr_len = (static_cast<std::size_t>(packet[offset + 1U]) + 1U) * 8U;
        } else if (next_header == kProtoFragment) {
            if (offset + 8U > end) {
                throw std::invalid_argument("truncated IPv6 fragment header");
            }
            following = packet[offset];
            hdr_len = 8U;
        } else if (next_header == kProtoAh) {
            if (offset + 2U > end) {
                throw std::invalid_argument("truncated IPv6 AH header");
            }
            following = packet[offset];
            hdr_len = (static_cast<std::size_t>(packet[offset + 1U]) + 2U) * 4U;
        } else {
            throw std::invalid_argument("IPv6 packet does not carry TCP");
        }
        if (hdr_len < 8U || hdr_len > end - offset) {
            throw std::invalid_argument("invalid IPv6 extension header length");
        }
        next_header = following;
        offset += hdr_len;
    }

    const std::size_t segment_length = end - offset;
    if (segment_length < kMinTcpHeaderLength) {
        throw std::invalid_argument("TCP segment is shorter than 20 bytes");
    }

    const auto tcp = packet.subspan(offset, segment_length);
    const std::size_t tcp_header_length = static_cast<std::size_t>((tcp[12] >> 4U) * 4U);
    if (tcp_header_length < kMinTcpHeaderLength || tcp_header_length > kMaxTcpHeaderLength ||
        tcp_header_length > segment_length) {
        throw std::invalid_argument("invalid TCP data offset");
    }

    seg.source_port = read_be16(tcp, 0);
    seg.destination_port = read_be16(tcp, 2);
    if (seg.source_port == 0U || seg.destination_port == 0U) {
        throw std::invalid_argument("TCP ports must be non-zero");
    }

    seg.sequence = read_be32(tcp, 4);
    seg.acknowledgement = read_be32(tcp, 8);
    seg.flags = static_cast<std::uint16_t>((static_cast<std::uint16_t>(tcp[12] & 0x01U) << 8U) | tcp[13]);
    seg.window = read_be16(tcp, 14);
    const std::uint16_t encoded_checksum = read_be16(tcp, 16);
    seg.urgent = read_be16(tcp, 18);

    if (verify_checksum && encoded_checksum != 0U) {
        const std::uint16_t expected_checksum = ipv6_tcp_checksum(seg.source, seg.destination, tcp);
        if (encoded_checksum != expected_checksum) {
            throw std::invalid_argument("IPv6 TCP checksum mismatch");
        }
    }

    seg.options.assign(tcp.begin() + static_cast<std::ptrdiff_t>(kMinTcpHeaderLength),
                       tcp.begin() + static_cast<std::ptrdiff_t>(tcp_header_length));
    seg.payload.assign(tcp.begin() + static_cast<std::ptrdiff_t>(tcp_header_length), tcp.end());
    return seg;
}

std::vector<std::uint8_t> encode_tcp_mss_option(std::uint16_t maximum_segment_size) {
    if (maximum_segment_size == 0U) {
        throw std::invalid_argument("TCP MSS option must be non-zero");
    }
    return {
        0x02,
        0x04,
        static_cast<std::uint8_t>((maximum_segment_size >> 8U) & 0xffU),
        static_cast<std::uint8_t>(maximum_segment_size & 0xffU),
    };
}

TcpPeerOptions parse_tcp_peer_options(std::span<const std::uint8_t> options) {
    TcpPeerOptions parsed{};
    std::size_t i = 0;
    while (i < options.size()) {
        const std::uint8_t kind = options[i];
        if (kind == 0U) {
            break;
        }
        if (kind == 1U) {
            ++i;
            continue;
        }
        if (i + 1U >= options.size()) {
            break;
        }
        const std::uint8_t len = options[i + 1U];
        if (len < 2U || len > options.size() - i) {
            break;
        }
        if (kind == 3U && len == 3U) {
            parsed.window_scale = static_cast<int>(options[i + 2U]);
        } else if (kind == 4U && len == 2U) {
            parsed.sack_permitted = true;
        } else if (kind == 8U && len == 10U) {
            parsed.timestamp = read_be32(options, i + 2U);
        }
        i += len;
    }
    return parsed;
}

std::vector<std::uint8_t> encode_tcp_syn_ack_options(std::uint16_t maximum_segment_size,
                                                     const TcpPeerOptions& peer, std::uint32_t now) {
    if (maximum_segment_size == 0U) {
        throw std::invalid_argument("TCP MSS option must be non-zero");
    }

    std::vector<std::uint8_t> out = encode_tcp_mss_option(maximum_segment_size);
    if (peer.window_scale >= 0) {
        out.push_back(0x01);
        out.push_back(0x03);
        out.push_back(0x03);
        out.push_back(static_cast<std::uint8_t>(peer.window_scale));
    }
    if (peer.timestamp.has_value()) {
        out.push_back(0x01);
        out.push_back(0x01);
        out.push_back(0x08);
        out.push_back(0x0a);
        append_be32(out, now);
        append_be32(out, *peer.timestamp);
    }
    if (peer.sack_permitted) {
        out.push_back(0x04);
        out.push_back(0x02);
    }
    while ((out.size() & 3U) != 0U) {
        out.push_back(0x00);
    }
    return out;
}

void write_tcp_offload_pseudo_checksum(std::span<std::uint8_t> packet) {
    if (packet.size() < kIpv6HeaderLength + kMinTcpHeaderLength) {
        return;
    }
    std::uint32_t sum = 0;
    sum += sum_be16_words(packet.subspan(8, 16));
    sum += sum_be16_words(packet.subspan(24, 16));
    sum += static_cast<std::uint16_t>(packet.size() - kIpv6HeaderLength);
    sum += kProtoTcp;
    const std::uint16_t pseudo = fold_ones_complement(sum);
    write_be16(packet, kIpv6HeaderLength + 16U, pseudo);
}

}  // namespace aw
