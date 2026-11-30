#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace aw::mlkem768 {

inline constexpr std::size_t kPublicKeyLength = 1184;
inline constexpr std::size_t kCiphertextLength = 1088;
inline constexpr std::size_t kSharedSecretLength = 32;
inline constexpr std::size_t kSeedLength = 64;

struct EncapsulationResult {
    std::array<std::uint8_t, kCiphertextLength> ciphertext{};
    std::array<std::uint8_t, kSharedSecretLength> shared_secret{};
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
    [[nodiscard]] static std::optional<PrivateKey> from_seed(std::span<const std::uint8_t, kSeedLength> seed);

    [[nodiscard]] bool valid() const noexcept;
    [[nodiscard]] std::array<std::uint8_t, kPublicKeyLength> public_key() const;
    [[nodiscard]] std::optional<std::array<std::uint8_t, kSharedSecretLength>> decapsulate(
        std::span<const std::uint8_t, kCiphertextLength> ciphertext) const;

private:
    struct Impl;
    explicit PrivateKey(Impl* impl) noexcept;
    void reset() noexcept;
    Impl* impl_ = nullptr;
};

[[nodiscard]] std::optional<EncapsulationResult> encapsulate_to_public_key(
    std::span<const std::uint8_t, kPublicKeyLength> public_key);

}  // namespace aw::mlkem768
