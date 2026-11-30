#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace aw {

// NetworkRelay stream between the Bluetooth pipe and the IPsec nexus.
// Types 1..5 carry an Internet checksum. Types 100..105 carry Apple's
// two-byte known-header check. Types 100..105 are rebuilt into an IPv6
// header from the Class-D address pair. Type 3 (6LoWPAN) is rebuilt from
// the same pair using the RFC 6282 IPHC forms Apple emits.
inline constexpr std::uint8_t kNetworkRelayPad0 = 0;
inline constexpr std::uint8_t kNetworkRelayPadN = 1;
inline constexpr std::uint8_t kNetworkRelayUncompressedIp = 2;
inline constexpr std::uint8_t kNetworkRelayEncapsulated6lowpan = 3;
inline constexpr std::uint8_t kNetworkRelayIkev2PointToPoint = 4;
inline constexpr std::uint8_t kNetworkRelayControl = 5;
inline constexpr std::uint8_t kNetworkRelayKnownIpv6Esp = 100;
inline constexpr std::uint8_t kNetworkRelayKnownIpv6EspEct0 = 101;
inline constexpr std::uint8_t kNetworkRelayKnownIpv6Tcp = 102;
inline constexpr std::uint8_t kNetworkRelayKnownIpv6TcpEct0 = 103;
inline constexpr std::uint8_t kNetworkRelayKnownIpv6EspClassC = 104;
inline constexpr std::uint8_t kNetworkRelayKnownIpv6EspClassCEct0 = 105;
inline constexpr std::size_t kNetworkRelayMaxBufferedBytes = (0xffffU + 3U + 2U) * 2U;

struct NetworkRelayFrame {
    std::uint8_t type = 0;
    std::vector<std::uint8_t> payload;
    // Set for uncompressed IP and for reconstructed known-header IPv6.
    std::vector<std::uint8_t> ip_packet;
};

[[nodiscard]] std::vector<std::uint8_t> encode_network_relay_frame(
    std::uint8_t type, std::span<const std::uint8_t> payload);

// Rebuilds the IPv6 packet behind a type-3 (6LoWPAN) payload using the
// RFC 6282 IPHC forms Apple emits on the normal path. Address shapes that
// elide a full address project the Class-D context pair instead.
[[nodiscard]] std::vector<std::uint8_t> reconstruct_lowpan_ipv6(
    std::span<const std::uint8_t> payload, std::span<const std::uint8_t, 16> source_class_d,
    std::span<const std::uint8_t, 16> destination_class_d);

// Encodes one IPv6 packet with Apple's fixed known-header templates when the
// shape allows (types 102/103 for TCP, 100/101/104/105 for ESP depending on
// the address pair), falling back to the uncompressed-IP representation.
[[nodiscard]] std::vector<std::uint8_t> encode_best_ipv6(
    std::span<const std::uint8_t> ipv6_packet, std::span<const std::uint8_t, 16> source_class_d,
    std::span<const std::uint8_t, 16> destination_class_d);

// Buffers a byte stream. A checksum, type or limit error poisons the decoder;
// later pushes fail until it is destroyed.
class NetworkRelayDecoder {
public:
    NetworkRelayDecoder() = default;
    NetworkRelayDecoder(std::span<const std::uint8_t, 16> source_class_d,
                        std::span<const std::uint8_t, 16> destination_class_d);
    ~NetworkRelayDecoder();
    NetworkRelayDecoder(const NetworkRelayDecoder&) = delete;
    NetworkRelayDecoder& operator=(const NetworkRelayDecoder&) = delete;

    [[nodiscard]] std::vector<NetworkRelayFrame> push(std::span<const std::uint8_t> bytes);
    [[nodiscard]] std::size_t buffered() const;
    [[nodiscard]] bool poisoned() const noexcept { return poisoned_; }

private:
    void fail() noexcept;
    void require_usable() const;
    std::vector<std::uint8_t> buffer_;
    std::array<std::uint8_t, 16> source_{};
    std::array<std::uint8_t, 16> destination_{};
    bool has_context_ = false;
    bool poisoned_ = false;
};

}  // namespace aw
