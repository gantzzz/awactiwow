#pragma once

#include "aw/ike_fragments.hpp"
#include "aw/ike_keys.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace aw {

// Directional crypto state for one IKE SA. No I/O, retransmission scheduling,
// durable nonce persistence or authentication decisions are performed here.
// IVs are monotonic within this channel instance and consumed on failure.
// The caller MUST ensure an outbound key is owned by exactly one channel for
// its lifetime; constructing another channel with the same key risks nonce
// reuse. Drop the SA instead of reconstructing a prior key after process reset.
class IkeProtectedChannel final {
public:
    // Outbound fragments follow the reference control-SA cap. Inbound packets
    // are bounded by the uIKE payload, because the watch sends the ML-KEM
    // response as one SK packet larger than that cap.
    static constexpr std::size_t kPacketLimit = 1280;
    static constexpr std::size_t kInboundPacketLimit = 16640;
    static constexpr std::size_t kMaxPlaintext = IkeFragmentAssembler::kMaxPlaintext;
    using Spi = IkeSaKeys::Spi;
    using Key = IkeSaKeys::EncryptionKey;

    [[nodiscard]] static std::unique_ptr<IkeProtectedChannel> create(
        const Spi& initiator_spi, const Spi& responder_spi,
        std::span<const std::uint8_t, 36> outbound_key,
        std::span<const std::uint8_t, 36> inbound_key);
    // Deterministic nonce selection is only for synthetic tests. The same key
    // and initial counter MUST never be reused in production.
    [[nodiscard]] static std::unique_ptr<IkeProtectedChannel> for_test_vectors(
        const Spi& initiator_spi, const Spi& responder_spi,
        std::span<const std::uint8_t, 36> outbound_key,
        std::span<const std::uint8_t, 36> inbound_key, std::uint64_t initial_counter);

    ~IkeProtectedChannel();
    IkeProtectedChannel(const IkeProtectedChannel&) = delete;
    IkeProtectedChannel& operator=(const IkeProtectedChannel&) = delete;

    [[nodiscard]] std::vector<std::vector<std::uint8_t>> seal(
        std::uint8_t exchange, std::uint32_t message_id, std::uint8_t flags,
        std::uint8_t first_payload, std::span<const std::uint8_t> plaintext);
    // Fragments must belong to this exact expected tuple; the first fragment
    // pins the tuple until assembly. Only authenticated packets are assembled.
    // Returned plaintext is sensitive and must be wiped by the caller.
    [[nodiscard]] std::optional<IkeReassembled> receive(
        std::span<const std::uint8_t> packet, std::uint8_t expected_exchange,
        std::uint32_t expected_message_id, std::uint8_t expected_flags);
    [[nodiscard]] bool poisoned() const noexcept { return poisoned_; }

private:
    IkeProtectedChannel(const Spi& initiator_spi, const Spi& responder_spi,
                        std::span<const std::uint8_t, 36> outbound_key,
                        std::span<const std::uint8_t, 36> inbound_key, std::uint64_t counter);
    [[nodiscard]] std::array<std::uint8_t, 8> next_iv();
    Spi initiator_spi_, responder_spi_;
    Key outbound_key_{}, inbound_key_{};
    std::uint64_t counter_;
    IkeFragmentAssembler fragments_;
    std::optional<std::array<std::uint32_t, 3>> fragment_tuple_;
    bool poisoned_ = false;
};

}  // namespace aw
