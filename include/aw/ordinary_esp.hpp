#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace aw {

struct OrdinaryChildKeys {
    std::array<std::uint8_t, 36> initiator{};
    std::array<std::uint8_t, 36> responder{};
};

struct OrdinaryEspPlaintext {
    std::vector<std::uint8_t> payload;
    std::uint8_t next_header = 0;
    std::uint32_t sequence = 0;
};

// KEYMAT is prf+(SK_d, Ni || Nr). The child SPIs select the SA but are not mixed in.
[[nodiscard]] OrdinaryChildKeys derive_ordinary_child_keys(
    std::span<const std::uint8_t, 64> sk_d, std::span<const std::uint8_t, 32> initiator_nonce,
    std::span<const std::uint8_t, 32> responder_nonce, std::span<const std::uint8_t, 4> initiator_spi,
    std::span<const std::uint8_t, 4> responder_spi);

[[nodiscard]] std::vector<std::uint8_t> encrypt_ordinary_esp(
    std::span<const std::uint8_t, 4> spi, std::span<const std::uint8_t, 36> key_material, std::uint32_t sequence,
    std::span<const std::uint8_t> payload, std::uint8_t next_header);

[[nodiscard]] OrdinaryEspPlaintext decrypt_ordinary_esp(std::span<const std::uint8_t, 4> expected_spi,
                                                       std::span<const std::uint8_t, 36> key_material,
                                                       std::span<const std::uint8_t> packet);

[[nodiscard]] int ordinary_traffic_class(std::uint8_t dscp);

}  // namespace aw
