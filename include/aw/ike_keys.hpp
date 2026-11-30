#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <span>

namespace aw {

// Protocol-specific IKE key schedule. The object holds key material and does
// not expose string formatting; callers are responsible for wiping copies
// returned by the individual key accessors. This does not negotiate an SA.
class IkeSaKeys final {
public:
    using Spi = std::array<std::uint8_t, 8>;
    using Nonce = std::array<std::uint8_t, 32>;
    using DigestKey = std::array<std::uint8_t, 64>;
    using EncryptionKey = std::array<std::uint8_t, 36>;

    [[nodiscard]] static std::unique_ptr<IkeSaKeys> from_x448(
        std::span<const std::uint8_t, 56> private_key,
        std::span<const std::uint8_t, 56> peer_public_key,
        const Spi& initiator_spi, const Spi& responder_spi,
        const Nonce& initiator_nonce, const Nonce& responder_nonce);

    // This is an RFC 7296-style rekey for an additional secret exchange,
    // not ML-KEM decapsulation itself.
    [[nodiscard]] std::unique_ptr<IkeSaKeys> after_additional_exchange(
        std::span<const std::uint8_t> shared_secret) const;

    // Fold as HMAC-SHA512(PPK, old_key || 0x01), leaving encryption keys unchanged.
    [[nodiscard]] std::unique_ptr<IkeSaKeys> after_ppk(
        std::span<const std::uint8_t, 64> ppk) const;

    ~IkeSaKeys();
    IkeSaKeys(const IkeSaKeys&) = delete;
    IkeSaKeys& operator=(const IkeSaKeys&) = delete;
    IkeSaKeys(IkeSaKeys&&) = delete;
    IkeSaKeys& operator=(IkeSaKeys&&) = delete;

    [[nodiscard]] const DigestKey& sk_d() const noexcept { return sk_d_; }
    [[nodiscard]] const EncryptionKey& sk_ei() const noexcept { return sk_ei_; }
    [[nodiscard]] const EncryptionKey& sk_er() const noexcept { return sk_er_; }
    [[nodiscard]] const DigestKey& sk_pi() const noexcept { return sk_pi_; }
    [[nodiscard]] const DigestKey& sk_pr() const noexcept { return sk_pr_; }

private:
    IkeSaKeys(const Spi& initiator_spi, const Spi& responder_spi,
              const Nonce& initiator_nonce, const Nonce& responder_nonce);
    void expand(std::span<const std::uint8_t, 64> skeyseed);

    Spi initiator_spi_;
    Spi responder_spi_;
    Nonce initiator_nonce_;
    Nonce responder_nonce_;
    DigestKey sk_d_{};
    EncryptionKey sk_ei_{};
    EncryptionKey sk_er_{};
    DigestKey sk_pi_{};
    DigestKey sk_pr_{};
};

}  // namespace aw
