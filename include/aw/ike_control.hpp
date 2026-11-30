#pragma once

#include "aw/ike_auth.hpp"
#include "aw/ike_channel.hpp"
#include "aw/ike_keys.hpp"
#include "aw/ike_profile.hpp"
#include "aw/mlkem.hpp"
#include "aw/uike_stream.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace aw {

// Stage progression of the childless control SA initiator. PinRequired means
// a structurally valid, authenticated PIN challenge (C546, method 2) was
// accepted; it does NOT prove physical Watch identity. The NULL AUTH
// transcript check proves key and transcript consistency only, and the
// separate PIN-authenticated SA is where the watch itself is proven.
enum class IkeControlStage {
    SaInit,
    AdditionalKeyExchange,
    Authentication,
    SelectingCode,
    PinRequired,
};

// Initiator side of one childless control IKE SA. Receive consumes uIKE
// framed bytes up to UikeStreamDecoder::kMaxChunkLength and returns framed
// reply packets. Exact retransmissions are answered from a bounded cache.
// Everything else is fail-closed: malformed, conflicting, replayed or
// unauthenticated input throws and leaves the session at the previous stage;
// protected-channel tampering poisons the channel. This SA never sends a
// reset, erase, activation or IDS command, and it does not authenticate the
// peer's device identity.
class IkeControlSession final {
public:
    // Throws when OS randomness is unavailable.
    [[nodiscard]] static std::unique_ptr<IkeControlSession> create();

    ~IkeControlSession();
    IkeControlSession(const IkeControlSession&) = delete;
    IkeControlSession& operator=(const IkeControlSession&) = delete;

    [[nodiscard]] IkeControlStage stage() const noexcept { return stage_; }
    [[nodiscard]] const IkeSaKeys::Spi& initiator_spi() const noexcept { return spi_; }
    // Framed uIKE bytes of the outbound IKE_SA_INIT request.
    [[nodiscard]] std::vector<std::uint8_t> start() const;
    // Runs one already-decoded IKE packet. The caller owns framing, SPI
    // dispatch and retransmission caching.
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> handle_decoded_packet(
        std::span<const std::uint8_t> packet);
    // Input chunk must not exceed UikeStreamDecoder::kMaxChunkLength bytes.
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> receive(
        std::span<const std::uint8_t> bytes);
    [[nodiscard]] bool has_pin_salt() const noexcept { return !pin_salt_.empty(); }
    // Sensitive challenge salt; wiped with the session. Throws before any
    // verified challenge exists.
    [[nodiscard]] const std::vector<std::uint8_t>& pin_salt() const;

private:
    IkeControlSession();

    [[nodiscard]] std::vector<std::vector<std::uint8_t>> dispatch(
        std::span<const std::uint8_t> packet);
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> handle_sa_init(
        std::span<const std::uint8_t> packet);
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> handle_additional_key_exchange(
        std::span<const std::uint8_t> packet);
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> handle_authentication(
        std::span<const std::uint8_t> packet);
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> handle_pin_challenge(
        std::span<const std::uint8_t> packet);

    IkeControlStage stage_ = IkeControlStage::SaInit;
    IkeSaKeys::Spi spi_{};
    IkeSaKeys::Nonce nonce_{};
    std::array<std::uint8_t, 56> secret_{};
    std::vector<std::uint8_t> initial_packet_;
    std::vector<std::uint8_t> peer_packet_;
    IkeSaInitResponse peer_{};
    std::unique_ptr<IkeSaKeys> keys_;
    std::unique_ptr<mlkem::PrivateKey> kem_;
    std::unique_ptr<IkeProtectedChannel> channel_;
    IkeAuthDigest int_i_{};
    IkeAuthDigest int_r_{};
    std::vector<std::uint8_t> pin_salt_;
    UikeStreamDecoder decoder_;
    std::vector<std::pair<std::array<std::uint8_t, 32>, std::vector<std::vector<std::uint8_t>>>> receipts_;
};

}  // namespace aw
