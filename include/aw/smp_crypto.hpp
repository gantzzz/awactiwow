#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace aw::smp_crypto {

inline constexpr std::size_t aes_value_length = 16;
inline constexpr std::size_t p256_value_length = 32;
inline constexpr std::size_t public_key_length = 64;
inline constexpr std::size_t device_address_length = 7;
inline constexpr std::size_t io_capability_length = 3;

struct F5Result final {
    std::array<std::uint8_t, aes_value_length> mac_key{};
    std::array<std::uint8_t, aes_value_length> ltk{};
};

// All public inputs/outputs are little-endian SMP wire order.
[[nodiscard]] std::array<std::uint8_t, aes_value_length> f4(
    std::span<const std::uint8_t, p256_value_length> u_little_endian,
    std::span<const std::uint8_t, p256_value_length> v_little_endian,
    std::span<const std::uint8_t, aes_value_length> x_little_endian,
    std::uint8_t z);

[[nodiscard]] F5Result f5(
    std::span<const std::uint8_t, p256_value_length> dh_key_little_endian,
    std::span<const std::uint8_t, aes_value_length> n1_little_endian,
    std::span<const std::uint8_t, aes_value_length> n2_little_endian,
    std::span<const std::uint8_t, device_address_length> a1_little_endian,
    std::span<const std::uint8_t, device_address_length> a2_little_endian);

[[nodiscard]] std::array<std::uint8_t, aes_value_length> f6(
    std::span<const std::uint8_t, aes_value_length> mac_key_little_endian,
    std::span<const std::uint8_t, aes_value_length> n1_little_endian,
    std::span<const std::uint8_t, aes_value_length> n2_little_endian,
    std::span<const std::uint8_t, aes_value_length> r_little_endian,
    std::span<const std::uint8_t, io_capability_length> io_capability_little_endian,
    std::span<const std::uint8_t, device_address_length> a1_little_endian,
    std::span<const std::uint8_t, device_address_length> a2_little_endian);

// Identity resolving function (Core Vol 3 Part H 2.2.2). r is the 24-bit
// prand in wire order (least significant byte first); the result is the three
// hash bytes in the same order an advertisement carries them.
[[nodiscard]] std::array<std::uint8_t, 3> ah(
    std::span<const std::uint8_t, aes_value_length> irk_little_endian, std::span<const std::uint8_t, 3> r_little_endian);

}  // namespace aw::smp_crypto
