#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace aw::smp_p256 {
inline constexpr std::size_t kScalarSize = 32;
inline constexpr std::size_t kPublicSize = 64;
using Scalar = std::array<std::uint8_t, kScalarSize>;
using PublicKey = std::array<std::uint8_t, kPublicSize>;

// Bluetooth SMP wire format: each P-256 public coordinate and the derived
// shared secret are 32 bytes, least-significant byte first. The object owns an
// OpenSSL EVP private key; caller must wipe returned shared-secret copies.
class KeyPair final {
public:
    [[nodiscard]] static KeyPair generate();
    // Synthetic tests only: production callers should generate fresh keys.
    [[nodiscard]] static KeyPair for_test_vectors(std::span<const std::uint8_t, kScalarSize> scalar_le);
    ~KeyPair();
    KeyPair(KeyPair&&) noexcept;
    KeyPair& operator=(KeyPair&&) noexcept;
    KeyPair(const KeyPair&) = delete;
    KeyPair& operator=(const KeyPair&) = delete;
    [[nodiscard]] PublicKey public_key() const;
    [[nodiscard]] Scalar shared_secret(std::span<const std::uint8_t, kPublicSize> peer_le) const;
private:
    struct Impl;
    explicit KeyPair(std::unique_ptr<Impl> impl) noexcept;
    std::unique_ptr<Impl> impl_;
};

}  // namespace aw::smp_p256
