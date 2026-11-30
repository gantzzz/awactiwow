#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace aw {

inline constexpr std::size_t kX448PublicKeyLength = 56;
inline constexpr std::size_t kX448SharedSecretLength = 56;
inline constexpr std::size_t kHmacSha512Length = 64;
inline constexpr std::size_t kAes256KeyLength = 32;
inline constexpr std::size_t kAesGcmTagLength = 16;
inline constexpr std::size_t kAesGcmNonceLength = 12;
inline constexpr std::size_t kPinKeyLength = 32;
inline constexpr std::size_t kSetupBindingLength = 12;
inline constexpr std::size_t kWatchPinIterations = 1'600'000;

struct Aes256GcmCiphertext {
    std::vector<std::uint8_t> ciphertext;
    std::array<std::uint8_t, kAesGcmTagLength> tag{};
};

// HMAC-SHA512 over message with exact key/message bounds validation.
[[nodiscard]] std::array<std::uint8_t, kHmacSha512Length> hmac_sha512(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> message);

// RFC 7296 prf+ using HMAC-SHA512.
[[nodiscard]] std::vector<std::uint8_t> prf_plus_sha512(
    std::span<const std::uint8_t> key,
    std::span<const std::uint8_t> seed,
    std::size_t output_length);

// PBKDF2-HMAC-SHA256 for the watch PIN helper. iterations must be >= 1.
[[nodiscard]] std::vector<std::uint8_t> pbkdf2_hmac_sha256(
    std::span<const std::uint8_t> password,
    std::span<const std::uint8_t> salt,
    std::uint32_t iterations,
    std::size_t output_length);

// The watch profile uses a 6-digit PIN encoded as uint32 big-endian, not six
// ASCII bytes. The returned object contains pairing secrets; the caller must
// protect and wipe all copies. This helper does not authenticate a watch.
struct PinDerivation {
    std::array<std::uint8_t, 44> spake2_seed{};
    std::array<std::uint8_t, 64> ppk{};
};

[[nodiscard]] std::optional<PinDerivation> derive_watch_pin_material(
    std::span<const std::uint8_t> pin_ascii,
    std::span<const std::uint8_t> salt,
    std::span<const std::uint8_t, kSetupBindingLength> setup_binding);

// Raw X448 agreement on fixed-width 56-byte public/private inputs.
[[nodiscard]] std::array<std::uint8_t, kX448SharedSecretLength> x448_shared_secret(
    std::span<const std::uint8_t, kX448PublicKeyLength> private_key,
    std::span<const std::uint8_t, kX448PublicKeyLength> peer_public_key);

// AES-256-GCM with explicit nonce/tag lengths. decrypt_aes_256_gcm returns
// std::nullopt on auth failure and never exposes plaintext on failure.
[[nodiscard]] Aes256GcmCiphertext encrypt_aes_256_gcm(
    std::span<const std::uint8_t, kAes256KeyLength> key,
    std::span<const std::uint8_t, kAesGcmNonceLength> nonce,
    std::span<const std::uint8_t> plaintext,
    std::span<const std::uint8_t> aad = {});

[[nodiscard]] std::optional<std::vector<std::uint8_t>> decrypt_aes_256_gcm(
    std::span<const std::uint8_t, kAes256KeyLength> key,
    std::span<const std::uint8_t, kAesGcmNonceLength> nonce,
    std::span<const std::uint8_t> ciphertext,
    std::span<const std::uint8_t, kAesGcmTagLength> tag,
    std::span<const std::uint8_t> aad = {});

}  // namespace aw
