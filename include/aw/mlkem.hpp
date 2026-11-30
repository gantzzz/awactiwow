#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace aw::mlkem {

inline constexpr std::size_t kMlKem1024PublicKeyLength = 1568;
inline constexpr std::size_t kMlKem1024CiphertextLength = 1568;
inline constexpr std::size_t kMlKemSharedSecretLength = 32;
inline constexpr std::size_t kMlKemSeedLength = 64;

// Shared-secret and exported-seed copies are sensitive and must be wiped by
// their callers. Decapsulation is not peer authentication.
struct EncapsulationResult {
    std::array<std::uint8_t, kMlKem1024CiphertextLength> ciphertext{};
    std::array<std::uint8_t, kMlKemSharedSecretLength> shared_secret{};
};

class PrivateKey final {
public:
    PrivateKey() = default;
    ~PrivateKey();
    PrivateKey(const PrivateKey&) = delete;
    PrivateKey& operator=(const PrivateKey&) = delete;
    PrivateKey(PrivateKey&& other) noexcept;
    PrivateKey& operator=(PrivateKey&& other) noexcept;

    [[nodiscard]] static std::optional<PrivateKey> generate();
    [[nodiscard]] static std::optional<PrivateKey> from_seed(std::span<const std::uint8_t, kMlKemSeedLength> seed);

    [[nodiscard]] bool valid() const noexcept;
    [[nodiscard]] std::array<std::uint8_t, kMlKem1024PublicKeyLength> public_key() const;
    [[nodiscard]] std::array<std::uint8_t, kMlKemSeedLength> seed() const;
    [[nodiscard]] std::optional<EncapsulationResult> encapsulate() const;
    [[nodiscard]] std::optional<std::array<std::uint8_t, kMlKemSharedSecretLength>> decapsulate(
        std::span<const std::uint8_t, kMlKem1024CiphertextLength> ciphertext) const;

private:
    struct Impl;
    explicit PrivateKey(Impl* impl) noexcept;
    void reset() noexcept;

    Impl* impl_ = nullptr;
};

// Import a 1568-byte peer public key and encapsulate to it. ML-KEM provides
// implicit rejection: a tampered ciphertext can decapsulate to a different
// secret rather than producing an authentication error.
[[nodiscard]] std::optional<EncapsulationResult> encapsulate_to_public_key(
    std::span<const std::uint8_t, kMlKem1024PublicKeyLength> public_key);

}  // namespace aw::mlkem
