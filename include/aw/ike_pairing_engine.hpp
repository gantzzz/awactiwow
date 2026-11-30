#pragma once

#include "aw/ike_control.hpp"
#include "aw/ike_pin_session.hpp"
#include "aw/uike_stream.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <utility>
#include <vector>

namespace aw {

enum class IkePairingStage {
    ControlSaInit,
    ControlKeyExchange,
    ControlAuthentication,
    SelectingCode,
    PinRequired,
    DerivingPin,
    PinSaInit,
    PinKeyExchange,
    PinShare,
    PinConfirmation,
    PinAuthentication,
    PinAuthenticated,
    PrivateNotifies,
    PrivateNotifiesExchanged,
};

// Owns the control SA and, after a verified PIN challenge, the separate
// PIN-authenticated SA. Input is chunked uIKE; packets are routed by the
// initiator SPI. Completion does not activate a device or create a Bluetooth
// bond.
class IkePairingEngine final {
public:
    [[nodiscard]] static std::unique_ptr<IkePairingEngine> create(
        std::span<const std::uint8_t, 12> setup_binding);

    ~IkePairingEngine();
    IkePairingEngine(const IkePairingEngine&) = delete;
    IkePairingEngine& operator=(const IkePairingEngine&) = delete;

    [[nodiscard]] IkePairingStage stage() const noexcept;
    [[nodiscard]] std::vector<std::uint8_t> start() const;
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> receive(std::span<const std::uint8_t> bytes);

    // Sensitive challenge. Throws unless the control SA is in PinRequired.
    struct PinChallenge {
        std::vector<std::uint8_t> salt;
        std::array<std::uint8_t, 12> setup{};
        ~PinChallenge();
    };
    [[nodiscard]] PinChallenge prepare_pin();
    // Consumes the six-digit code and returns the framed PIN SA request.
    [[nodiscard]] std::vector<std::uint8_t> finish_pin_derivation(
        std::span<const std::uint8_t> pin_ascii_digits);
    // Framed private-notify request. Requires the PIN SA to be authenticated.
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> begin_private_notifies();
    // Resends the Bluetooth OOB key notify as message id 6 before SMP and
    // reports the Watch confirmation. Frames carry OOB material; do not log.
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> resend_pairing_oob();
    [[nodiscard]] bool oob_resend_acked() const noexcept;
    [[nodiscard]] const PeerPairingSummary* peer_notify_summary() const noexcept;
    // Handoff material for the SMP start after the acknowledged batch.
    [[nodiscard]] LocalPairingMaterial* local_pairing_material() noexcept;
    [[nodiscard]] const std::vector<std::uint8_t>* peer_bluetooth_oob() const noexcept;
    [[nodiscard]] const std::vector<std::uint8_t>* peer_class_d_keys() const noexcept;
    [[nodiscard]] const std::vector<std::uint8_t>* peer_class_c_keys() const noexcept;
    [[nodiscard]] const std::vector<std::uint8_t>* peer_identity() const noexcept;

private:
    explicit IkePairingEngine(std::span<const std::uint8_t, 12> setup_binding);
    std::unique_ptr<IkeControlSession> control_;
    std::unique_ptr<IkePinSession> pin_;
    bool deriving_ = false;
    std::array<std::uint8_t, 12> setup_{};
    UikeStreamDecoder decoder_;
    std::vector<std::pair<std::array<std::uint8_t, 32>, std::vector<std::vector<std::uint8_t>>>> receipts_;
};

}  // namespace aw
