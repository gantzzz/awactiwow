#include "aw/nr_link_session.hpp"

#include <algorithm>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <openssl/crypto.h>

namespace aw {
namespace {

constexpr std::uint16_t kSupportedRemoteFlagsMask =
    kNrLinkPreludeFlagCompanionApl | kNrLinkPreludeFlagUsesTls;

[[nodiscard]] NrLinkUuid make_filled_uuid(std::uint8_t byte_value) noexcept {
    NrLinkUuid uuid{};
    uuid.fill(byte_value);
    return uuid;
}

}  // namespace

NrLinkSession::NrLinkSession(NrLinkUuid uuid, NrLinkPairingState state)
    : uuid_(uuid), local_state_(state), prelude_(encode_nr_link_prelude(state, uuid, 0)) {}

NrLinkSession::~NrLinkSession() {
    OPENSSL_cleanse(uuid_.data(), uuid_.size());
    if (!prelude_.empty()) {
        OPENSSL_cleanse(prelude_.data(), prelude_.size());
    }
}

NrLinkSession NrLinkSession::fresh_initiator_preferred() {
    return NrLinkSession(make_filled_uuid(0x00), NrLinkPairingState::modern_pairing_key_confirmation);
}

NrLinkSession NrLinkSession::paired_initiator_preferred() {
    return NrLinkSession(make_filled_uuid(0x00), NrLinkPairingState::has_completed_pairing);
}

NrLinkSession NrLinkSession::fresh_responder_preferred() {
    return NrLinkSession(make_filled_uuid(0xff), NrLinkPairingState::modern_pairing_key_confirmation);
}

NrLinkSession NrLinkSession::paired_with_preferred_role(RelayRole preferred_role,
                                                          NrLinkPairingState pairing_state) {
    if (preferred_role != RelayRole::initiator && preferred_role != RelayRole::responder) {
        throw std::invalid_argument("preferred_role must be initiator or responder");
    }
    const std::uint8_t fill = (preferred_role == RelayRole::initiator) ? 0x00 : 0xff;
    return NrLinkSession(make_filled_uuid(fill), pairing_state);
}

NrLinkSession NrLinkSession::with_local_uuid_for_test(const NrLinkUuid& uuid) {
    return NrLinkSession(uuid, NrLinkPairingState::modern_pairing_key_confirmation);
}

void NrLinkSession::require_prelude_ready() const {
    if (negotiated_) {
        throw std::logic_error("NRLinkSession is already negotiated");
    }
}

std::vector<std::uint8_t> NrLinkSession::outbound_prelude() const {
    require_prelude_ready();
    return prelude_;
}

RelayRole NrLinkSession::local_role() const {
    if (!negotiated_) {
        throw std::logic_error("NRLinkSession has not been negotiated yet");
    }
    return role_;
}

NrLinkSession::Negotiated NrLinkSession::accept_remote_prelude(std::span<const std::uint8_t> encoded) {
    require_prelude_ready();

    const NrLinkPrelude remote = parse_nr_link_prelude(encoded);
    if (remote.version != kNrLinkPreludeVersion) {
        throw std::invalid_argument("unsupported NRLink prelude version");
    }
    if (remote.state != NrLinkPairingState::modern_pairing_key_confirmation &&
        remote.state != NrLinkPairingState::has_completed_pairing) {
        throw std::invalid_argument("remote NRLink pairing state must be 13 or 20");
    }
    if (!nr_link_states_bilaterally_compatible(local_state_, remote.state)) {
        throw std::invalid_argument("remote NRLink pairing state is not bilaterally compatible");
    }
    if ((remote.flags & ~kSupportedRemoteFlagsMask) != 0) {
        throw std::invalid_argument("unsupported NRLink prelude flags");
    }
    if (remote.uses_tls()) {
        throw std::invalid_argument("NRLink prelude with uses_tls flag is not supported");
    }

    const RelayRole elected_role = elect_nr_link_role(uuid_, remote.uuid);
    const NrLinkPairingState used_state = reconcile_nr_link_states(local_state_, remote.state);
    std::string joint_hash = joint_nr_link_uuid_hash(uuid_, remote.uuid);

    role_ = elected_role;
    negotiated_ = true;

    return Negotiated{
        .local_role = elected_role,
        .used_state = used_state,
        .remote_flags = remote.flags,
        .joint_uuid_hash = std::move(joint_hash),
    };
}

}  // namespace aw
