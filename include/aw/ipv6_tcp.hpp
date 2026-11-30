#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace aw {

inline constexpr std::uint16_t kTcpFin = 0x001;
inline constexpr std::uint16_t kTcpSyn = 0x002;
inline constexpr std::uint16_t kTcpRst = 0x004;
inline constexpr std::uint16_t kTcpPsh = 0x008;
inline constexpr std::uint16_t kTcpAck = 0x010;
inline constexpr std::uint16_t kTcpUrg = 0x020;
inline constexpr std::uint16_t kTcpEce = 0x040;
inline constexpr std::uint16_t kTcpCwr = 0x080;
inline constexpr std::uint16_t kTcpNs = 0x100;
inline constexpr std::uint16_t kIdsControlPort = 61315;

struct Ipv6TcpSegment {
    std::uint8_t traffic_class = 0;
    std::uint32_t flow_label = 0;
    std::uint8_t hop_limit = 64;
    std::array<std::uint8_t, 16> source{};
    std::array<std::uint8_t, 16> destination{};
    std::uint16_t source_port = 0;
    std::uint16_t destination_port = 0;
    std::uint32_t sequence = 0;
    std::uint32_t acknowledgement = 0;
    std::uint16_t flags = 0;
    std::uint16_t window = 0;
    std::uint16_t urgent = 0;
    std::vector<std::uint8_t> options;
    std::vector<std::uint8_t> payload;
};

struct TcpPeerOptions {
    int window_scale = -1;
    bool sack_permitted = false;
    std::optional<std::uint32_t> timestamp;
};

// Baseline IPv6/TCP segment. Checksum covers both addresses, the header, options and payload.
[[nodiscard]] std::vector<std::uint8_t> encode_ipv6_tcp(
    std::span<const std::uint8_t, 16> source, std::span<const std::uint8_t, 16> destination, std::uint16_t source_port,
    std::uint16_t destination_port, std::uint32_t sequence, std::uint32_t acknowledgement, std::uint16_t flags,
    std::uint16_t window, std::uint16_t urgent, std::span<const std::uint8_t> options, std::span<const std::uint8_t> payload);

[[nodiscard]] Ipv6TcpSegment decode_ipv6_tcp(std::span<const std::uint8_t> packet, bool verify_checksum = false);

[[nodiscard]] std::vector<std::uint8_t> encode_tcp_mss_option(std::uint16_t maximum_segment_size);
[[nodiscard]] TcpPeerOptions parse_tcp_peer_options(std::span<const std::uint8_t> options);
// TSval is the caller-supplied time. The reference stamps wall-clock milliseconds.
[[nodiscard]] std::vector<std::uint8_t> encode_tcp_syn_ack_options(std::uint16_t maximum_segment_size,
                                                                  const TcpPeerOptions& peer, std::uint32_t now);

// The watch leaves the TCP checksum as the uncomplemented pseudo-header sum.
void write_tcp_offload_pseudo_checksum(std::span<std::uint8_t> packet);

}  // namespace aw
