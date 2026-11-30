#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace aw {
struct IkeSaInitResponse {
    std::array<std::uint8_t, 8> responder_spi{};
    std::array<std::uint8_t, 32> nonce{};
    std::array<std::uint8_t, 56> public_key{};
};
// Watch childless IKE SA profile. These are wire-level helpers only; callers
// must authenticate the responder before trusting a PIN challenge or identity.
[[nodiscard]] std::vector<std::uint8_t> encode_watch_sa_init(
    std::span<const std::uint8_t, 8> initiator_spi, std::span<const std::uint8_t, 32> nonce,
    std::span<const std::uint8_t, 56> public_key, bool pin_pairing);
[[nodiscard]] IkeSaInitResponse parse_watch_sa_response(
    std::span<const std::uint8_t> packet, std::span<const std::uint8_t, 8> expected_initiator_spi,
    bool pin_pairing);
}  // namespace aw
