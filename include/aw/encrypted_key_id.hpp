#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace aw {

inline constexpr std::size_t kEncryptedKeyIdPlaintextLength = 96;
inline constexpr std::size_t kEncryptedKeyIdLength = 144;
inline constexpr std::size_t kEncryptedKeyIdBodyLength = 148;

[[nodiscard]] std::array<std::uint8_t, kEncryptedKeyIdPlaintextLength> encrypted_key_id_plaintext(
    std::span<const std::uint8_t, 16> identity_uuid, std::span<const std::uint8_t, 79> padding);

// HPKE PSK (X25519, HKDF-SHA512, AES-256-GCM). The PSK is the two nonces and
// the PSK id is the two SPIs. Output is the 32-byte encapsulation plus ciphertext.
[[nodiscard]] std::array<std::uint8_t, kEncryptedKeyIdLength> seal_encrypted_key_id(
    std::span<const std::uint8_t, 32> recipient_public, std::string_view service_key_id,
    std::span<const std::uint8_t, 32> initiator_nonce, std::span<const std::uint8_t, 32> responder_nonce,
    std::span<const std::uint8_t, 8> initiator_spi, std::span<const std::uint8_t, 8> responder_spi,
    std::span<const std::uint8_t, kEncryptedKeyIdPlaintextLength> plaintext,
    std::span<const std::uint8_t, 32> ephemeral_private);

[[nodiscard]] std::array<std::uint8_t, 16> open_encrypted_key_id(
    std::span<const std::uint8_t, 32> recipient_private, std::string_view service_key_id,
    std::span<const std::uint8_t, 32> initiator_nonce, std::span<const std::uint8_t, 32> responder_nonce,
    std::span<const std::uint8_t, 8> initiator_spi, std::span<const std::uint8_t, 8> responder_spi,
    std::span<const std::uint8_t, kEncryptedKeyIdLength> sealed, std::span<const std::uint8_t, 16> expected_uuid);

[[nodiscard]] std::array<std::uint8_t, kEncryptedKeyIdBodyLength> encrypted_key_id_body(
    std::span<const std::uint8_t, kEncryptedKeyIdLength> sealed);

}  // namespace aw
