#pragma once

#include "aw/link_encryption.hpp"
#include "aw/oob.hpp"
#include "aw/smp.hpp"
#include "aw/smp_crypto.hpp"
#include "aw/smp_p256.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace aw {

enum class SmpStage {
    AwaitingResponse,
    AwaitingPublicKey,
    AwaitingNonce,
    AwaitingDhKeyCheck,
    AwaitingLinkEncryption,
    AwaitingIdentity,
    AwaitingIdentityAddress,
    Bonded,
};

struct SmpBond {
    std::array<std::uint8_t, 16> long_term_key{};
    std::array<std::uint8_t, 16> peer_identity_resolving_key{};
    std::uint8_t peer_identity_address_type = 0;
    std::array<std::uint8_t, 6> peer_identity_address{};
    std::uint8_t encryption_key_size = 0;
};

// Initiator side of the LE Secure Connections OOB bond. The caller supplies
// already-decoded SMP PDUs and H4 HCI events. Bonded means the DHKey check,
// LE link encryption and peer identity were accepted. This object does not
// open a controller and does not activate a watch.
class SmpSession final {
public:
    struct LocalIdentity {
        std::uint8_t address_type = 0;
        std::array<std::uint8_t, 6> address{};
        std::array<std::uint8_t, 16> identity_resolving_key{};
    };

    [[nodiscard]] static std::unique_ptr<SmpSession> create(
        smp_p256::KeyPair local_key,
        std::span<const std::uint8_t, AppleLeScOobData::value_length> local_oob_randomizer,
        AppleLeScOobData::Value peer_oob_randomizer,
        AppleLeScOobData::Value peer_oob_confirmation,
        LocalIdentity local_identity,
        std::uint8_t peer_connection_address_type,
        std::span<const std::uint8_t, 6> peer_connection_address);

    ~SmpSession();
    SmpSession(const SmpSession&) = delete;
    SmpSession& operator=(const SmpSession&) = delete;

    [[nodiscard]] SmpStage stage() const noexcept { return stage_; }
    [[nodiscard]] std::vector<std::uint8_t> pairing_request() const;
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> handle(std::span<const std::uint8_t> pdu);
    [[nodiscard]] std::vector<std::uint8_t> start_link_encryption(std::uint16_t handle);
    void observe_controller(std::span<const std::uint8_t> h4_event);
    [[nodiscard]] bool bonded() const noexcept { return stage_ == SmpStage::Bonded; }
    [[nodiscard]] const SmpBond& bond() const;
    [[nodiscard]] const BluetoothSmpCodec::PairingFeatures& pairing_response() const;

private:
    SmpSession(smp_p256::KeyPair local_key, LocalIdentity local_identity,
               std::uint8_t peer_connection_address_type,
               std::span<const std::uint8_t, 6> peer_connection_address);
    [[nodiscard]] std::array<std::uint8_t, 7> typed_address(
        std::span<const std::uint8_t, 6> address, std::uint8_t type) const;

    SmpStage stage_ = SmpStage::AwaitingResponse;
    smp_p256::KeyPair local_key_;
    std::array<std::uint8_t, 16> local_oob_randomizer_{};
    std::array<std::uint8_t, 16> peer_oob_randomizer_{};
    std::array<std::uint8_t, 16> peer_oob_confirmation_{};
    LocalIdentity local_identity_{};
    std::uint8_t peer_connection_address_type_ = 0;
    std::array<std::uint8_t, 6> peer_connection_address_{};
    BluetoothSmpCodec::PairingFeatures response_{};
    std::array<std::uint8_t, 64> peer_public_key_{};
    std::array<std::uint8_t, 16> local_nonce_{};
    std::array<std::uint8_t, 16> peer_nonce_{};
    std::array<std::uint8_t, 16> mac_key_{};
    std::array<std::uint8_t, 16> pending_ltk_{};
    LeLinkEncryption link_;
    std::optional<SmpBond> bond_;
};

}  // namespace aw
