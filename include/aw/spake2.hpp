#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <utility>

namespace aw {

inline constexpr std::size_t kSpakeScalarLength = 32;
inline constexpr std::size_t kSpakePointLength = 65;
inline constexpr std::size_t kSpakeKeyLength = 32;
using SpakeScalar = std::array<std::uint8_t, kSpakeScalarLength>;
using SpakePoint = std::array<std::uint8_t, kSpakePointLength>;
using SpakeKey = std::array<std::uint8_t, kSpakeKeyLength>;

// CryptoKitPrivate-compatible Apple seed expansion. Returned scalar copies are
// sensitive and must be erased by the caller. Protocol-specific experimental
// primitive only; a successful exchange is not device activation.
[[nodiscard]] std::pair<SpakeScalar, SpakeScalar> derive_spake_legacy_scalars(
    std::span<const std::uint8_t> seed, std::span<const std::uint8_t> salt);

class Spake2Prover final {
public:
    // Creates a new prover with a securely generated nonzero P-256 scalar.
    [[nodiscard]] static Spake2Prover create(
        std::span<const std::uint8_t> seed, std::span<const std::uint8_t> salt,
        std::span<const std::uint8_t> context, std::span<const std::uint8_t> initiator_id,
        std::span<const std::uint8_t> responder_id);

    // Deterministic scalars are for offline known-answer tests only. Never use
    // this factory with reusable or predictable ephemeral scalars in production.
    [[nodiscard]] static Spake2Prover for_test_vectors(
        std::span<const std::uint8_t, kSpakeScalarLength> w0,
        std::span<const std::uint8_t, kSpakeScalarLength> w1,
        std::span<const std::uint8_t, kSpakeScalarLength> ephemeral,
        std::span<const std::uint8_t> context, std::span<const std::uint8_t> initiator_id,
        std::span<const std::uint8_t> responder_id);

    ~Spake2Prover();
    Spake2Prover(Spake2Prover&&) noexcept;
    Spake2Prover& operator=(Spake2Prover&&) noexcept;
    Spake2Prover(const Spake2Prover&) = delete;
    Spake2Prover& operator=(const Spake2Prover&) = delete;

    [[nodiscard]] SpakePoint share() const;
    // One peer share per prover. Invalid inputs consume the object.
    [[nodiscard]] SpakeKey process_peer_share(std::span<const std::uint8_t> peer_share);
    // Returns authenticated shared key only after constant-time confirmation.
    // Failure consumes the object and throws; caller must wipe returned key.
    [[nodiscard]] SpakeKey finish(std::span<const std::uint8_t> peer_confirmation);

private:
    struct Impl;
    explicit Spake2Prover(std::unique_ptr<Impl> impl) noexcept;
    std::unique_ptr<Impl> impl_;
};

// RFC 9383 SPAKE2+ verifier (responder role, w0*N share). Mirrors the prover
// semantics: one peer share, then one confirmation check. Returned keys are
// sensitive and must be wiped by the caller; failed checks consume the object.
class Spake2Verifier final {
public:
    // Creates a new verifier with a securely generated nonzero P-256 scalar.
    [[nodiscard]] static Spake2Verifier create(
        std::span<const std::uint8_t> seed, std::span<const std::uint8_t> salt,
        std::span<const std::uint8_t> context, std::span<const std::uint8_t> initiator_id,
        std::span<const std::uint8_t> responder_id);

    // Deterministic scalars are for offline known-answer tests only.
    [[nodiscard]] static Spake2Verifier for_test_vectors(
        std::span<const std::uint8_t, kSpakeScalarLength> w0,
        std::span<const std::uint8_t, kSpakeScalarLength> w1,
        std::span<const std::uint8_t, kSpakeScalarLength> ephemeral,
        std::span<const std::uint8_t> context, std::span<const std::uint8_t> initiator_id,
        std::span<const std::uint8_t> responder_id);

    ~Spake2Verifier();
    Spake2Verifier(Spake2Verifier&&) noexcept;
    Spake2Verifier& operator=(Spake2Verifier&&) noexcept;
    Spake2Verifier(const Spake2Verifier&) = delete;
    Spake2Verifier& operator=(Spake2Verifier&) = delete;

    [[nodiscard]] SpakePoint share() const;
    // One peer share per verifier. Returns the verifier confirmation to send;
    // invalid inputs consume the object.
    [[nodiscard]] SpakeKey process_peer_share(std::span<const std::uint8_t> peer_share);
    // Returns authenticated shared key only after constant-time confirmation.
    // Failure consumes the object and throws; caller must wipe returned key.
    [[nodiscard]] SpakeKey finish(std::span<const std::uint8_t> peer_confirmation);

private:
    struct Impl;
    explicit Spake2Verifier(std::unique_ptr<Impl> impl) noexcept;
    std::unique_ptr<Impl> impl_;
};

}  // namespace aw
