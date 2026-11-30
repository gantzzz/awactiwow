#pragma once

#include "aw/ike_auth.hpp"
#include "aw/ike_channel.hpp"
#include "aw/ike_keys.hpp"
#include "aw/ike_profile.hpp"
#include "aw/mlkem.hpp"
#include "aw/pairing_notify.hpp"
#include "aw/spake2.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace aw {

// Stage progression of the separate mandatory-PPK PIN SA. Authenticated means
// the PIN exchange completed. The next host message is the private notify
// batch, not SMP. NotifiesExchanged means the watch batch was accepted and
// acknowledged. It still does not create a Bluetooth bond.
enum class IkePinStage {
    SaInit,
    AdditionalKeyExchange,
    Share,
    Confirmation,
    Authentication,
    Authenticated,
    NotifyCollecting,
    NotifiesExchanged,
};

// Initiator side of the PIN-authenticated childless SA, created only after a
// verified control PIN challenge. Create derives the PIN material (PBKDF2
// seed, PPK) from the six-digit ASCII code, the verified salt and the setup
// binding; the SPAKE2+ prover proves PIN knowledge. Receive-free design: the
// caller decodes uIKE frames and dispatches by initiator SPI, then calls
// handle_decoded_packet. Everything is fail-closed: malformed, conflicting,
// replayed-conflicting or unauthenticated input throws and leaves the stage
// unchanged; protected-channel tampering poisons the channel. No reset,
// erase, activation or IDS command is ever sent by this SA, and completion
// does not by itself perform device activation.
class IkePinSession final {
public:
    // Throws on non-six-digit input, invalid material or unavailable
    // randomness. Returned object owns derived PIN material and wipes it on
    // destruction.
    [[nodiscard]] static std::unique_ptr<IkePinSession> create(
        std::span<const std::uint8_t> pin_ascii_digits,
        std::span<const std::uint8_t> salt,
        std::span<const std::uint8_t, 12> setup_binding);

    ~IkePinSession();
    IkePinSession(const IkePinSession&) = delete;
    IkePinSession& operator=(const IkePinSession&) = delete;

    [[nodiscard]] IkePinStage stage() const noexcept { return stage_; }
    // Framed uIKE bytes of the outbound IKE_SA_INIT request.
    [[nodiscard]] std::vector<std::uint8_t> start() const;
    [[nodiscard]] const IkeSaKeys::Spi& initiator_spi() const noexcept { return spi_; }
    // Runs one already-decoded IKE packet and returns framed replies.
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> handle_decoded_packet(
        std::span<const std::uint8_t> packet);
    // Sends message id 5 on the authenticated PIN SA. Call only at
    // Authenticated. Returned frames carry key material; do not log them.
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> begin_private_notifies();
    // Resends the Bluetooth OOB key notify (0xC547) as its own informational
    // with message id 6 after the batch exchange, mirroring the live flow
    // before SMP. The Watch confirms it with an empty ACK. Returned frames
    // carry OOB material; do not log them.
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> resend_pairing_oob();
    [[nodiscard]] bool oob_resend_acked() const noexcept { return oob_resend_acked_; }
    // Profile fields only. Null until the watch batch has been accepted.
    // Key and OOB bytes stay inside the session.
    [[nodiscard]] const PeerPairingSummary* peer_notify_summary() const noexcept;
    // Handoff material for the LE Secure Connections start that follows the
    // acknowledged batch. Null until available. The OOB randomizer and key are
    // consumed by the same-process SMP initiator only; do not log or copy them.
    [[nodiscard]] LocalPairingMaterial* local_pairing_material() noexcept { return local_notifies_.get(); }
    [[nodiscard]] const std::vector<std::uint8_t>* peer_bluetooth_oob() const noexcept {
        if (!peer_notifies_ || peer_notifies_->bluetooth_oob.empty()) return nullptr;
        return &peer_notifies_->bluetooth_oob;
    }
    // Ordinary IKE_AUTH peer material: the Watch Class D public keys
    // (NRTLV: Ed25519 then X25519) and its C4AF identity payload (uuid then
    // X25519 public). Null until the batch is accepted.
    [[nodiscard]] const std::vector<std::uint8_t>* peer_class_d_keys() const noexcept {
        if (!peer_notifies_ || peer_notifies_->class_d_keys.empty()) return nullptr;
        return &peer_notifies_->class_d_keys;
    }
    [[nodiscard]] const std::vector<std::uint8_t>* peer_class_c_keys() const noexcept {
        if (!peer_notifies_ || peer_notifies_->class_c_keys.empty()) return nullptr;
        return &peer_notifies_->class_c_keys;
    }
    [[nodiscard]] const std::vector<std::uint8_t>* peer_identity() const noexcept {
        if (!peer_notifies_ || peer_notifies_->identity.empty()) return nullptr;
        return &peer_notifies_->identity;
    }

    // Test-only observation of derived PIN material (never enters logs or
    // snapshots); mirrors the reference crate's test-only accessors.
    [[nodiscard]] const std::array<std::uint8_t, 44>& pin_seed_for_test() const noexcept {
        return seed_;
    }
    [[nodiscard]] const std::array<std::uint8_t, 64>& ppk_for_test() const noexcept {
        return ppk_;
    }

private:
    IkePinSession(std::array<std::uint8_t, 44> seed, std::array<std::uint8_t, 64> ppk);

    [[nodiscard]] std::vector<std::vector<std::uint8_t>> handle_sa_init(
        std::span<const std::uint8_t> packet);
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> handle_additional_key_exchange(
        std::span<const std::uint8_t> packet);
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> handle_share(
        std::span<const std::uint8_t> packet);
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> handle_confirmation(
        std::span<const std::uint8_t> packet);
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> handle_authentication(
        std::span<const std::uint8_t> packet);
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> handle_private_notifies(
        std::span<const std::uint8_t> packet);
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> take_private_notify(
        std::span<const std::uint8_t> packet);
    [[nodiscard]] std::array<std::uint8_t, 64> authentication(bool responder) const;
    [[nodiscard]] std::vector<std::uint8_t> salted_pin_identity() const;

    IkePinStage stage_ = IkePinStage::SaInit;
    IkeSaKeys::Spi spi_{};
    IkeSaKeys::Nonce nonce_{};
    std::array<std::uint8_t, 56> secret_{};
    std::vector<std::uint8_t> initial_packet_;
    std::vector<std::uint8_t> peer_packet_;
    IkeSaInitResponse peer_{};
    std::unique_ptr<IkeSaKeys> keys_;
    std::unique_ptr<mlkem::PrivateKey> kem_;
    std::unique_ptr<IkeProtectedChannel> channel_;
    std::array<std::uint8_t, 44> seed_{};
    std::array<std::uint8_t, 64> ppk_{};
    std::array<std::uint8_t, 4> authentication_{};
    IkeAuthDigest int_i_{};
    IkeAuthDigest int_r_{};
    std::unique_ptr<Spake2Prover> prover_;
    std::array<std::uint8_t, 65> share_i_{};
    std::array<std::uint8_t, 65> share_r_{};
    std::optional<SpakeKey> shared_;
    std::unique_ptr<LocalPairingMaterial> local_notifies_;
    std::optional<DecodedPairingNotifies> peer_notifies_;
    std::vector<std::vector<std::uint8_t>> queued_notifies_;
    std::uint8_t collecting_ = 0;
    bool request_acked_ = false;
    bool watch_request_seen_ = false;
    bool oob_resend_sent_ = false;
    bool oob_resend_acked_ = false;
};

}  // namespace aw
