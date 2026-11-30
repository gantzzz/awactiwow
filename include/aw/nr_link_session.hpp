#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "aw/nr_link_prelude.hpp"
#include "aw/setup_cursor.hpp"

namespace aw {

// Per-link, non-durable NRLinkBluetooth prelude state mirroring the reference
// NrLinkBluetoothSession. The companion advertises state 13 with zero flags,
// which selects the recovered ordinary IPsec path instead of CompanionAPL/TLS.
// A reconnect creates a new session and runs role election again.
class NrLinkSession final {
public:
    struct Negotiated {
        RelayRole local_role = RelayRole::none;
        NrLinkPairingState used_state = NrLinkPairingState::invalid;
        std::uint16_t remote_flags = 0;
        std::string joint_uuid_hash;
    };

    ~NrLinkSession();
    NrLinkSession(const NrLinkSession&) = delete;
    NrLinkSession& operator=(const NrLinkSession&) = delete;
    NrLinkSession(NrLinkSession&&) noexcept = default;
    NrLinkSession& operator=(NrLinkSession&&) noexcept = default;

    // The whole UUID wins or loses the role election: all-0x00 bytes ask for
    // the initiator side, all-0xFF for the responder side. A half-zero UUID
    // could flip the inner address projection on reconnect.
    [[nodiscard]] static NrLinkSession fresh_initiator_preferred();
    [[nodiscard]] static NrLinkSession paired_initiator_preferred();
    [[nodiscard]] static NrLinkSession fresh_responder_preferred();
    [[nodiscard]] static NrLinkSession paired_with_preferred_role(
        RelayRole preferred_role,
        NrLinkPairingState pairing_state = NrLinkPairingState::modern_pairing_key_confirmation);
    [[nodiscard]] static NrLinkSession with_local_uuid_for_test(const NrLinkUuid& uuid);

    [[nodiscard]] std::vector<std::uint8_t> outbound_prelude() const;
    [[nodiscard]] Negotiated accept_remote_prelude(std::span<const std::uint8_t> encoded);
    [[nodiscard]] RelayRole local_role() const;

private:
    NrLinkSession(NrLinkUuid uuid, NrLinkPairingState state);
    void require_prelude_ready() const;

    NrLinkUuid uuid_{};
    NrLinkPairingState local_state_ = NrLinkPairingState::modern_pairing_key_confirmation;
    std::vector<std::uint8_t> prelude_;
    bool negotiated_ = false;
    RelayRole role_ = RelayRole::none;
};

}  // namespace aw
