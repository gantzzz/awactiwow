#include "aw/nr_link_bootstrap.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

#include <openssl/crypto.h>

namespace aw {
namespace {

constexpr std::uint16_t kTerminusLinkServiceId = 0x0002;
constexpr std::uint8_t kTerminusLinkServiceType = 1;
constexpr std::uint8_t kTerminusLinkServiceFlags = 1;
constexpr std::uint16_t kMinDynamicRemoteCid = 0x0040;
constexpr std::string_view kTerminusLinkServiceName = "com.apple.terminusLink";

[[nodiscard]] CompanionLinkServiceRecord make_terminus_link_service_record() {
    CompanionLinkServiceRecord record;
    record.service_id = kTerminusLinkServiceId;
    record.service_type = kTerminusLinkServiceType;
    record.name.assign(kTerminusLinkServiceName.begin(), kTerminusLinkServiceName.end());
    record.name.push_back(0);
    record.flags = kTerminusLinkServiceFlags;
    return record;
}

void wipe_vector(std::vector<std::uint8_t>& buf) noexcept {
    if (!buf.empty()) {
        OPENSSL_cleanse(buf.data(), buf.size());
        buf.clear();
    }
}

}  // namespace

BtClNormalLinkHandoff BtClNormalLinkHandoff::begin(std::uint8_t peer_version,
                                                  bool link_encryption_confirmed) {
    return BtClNormalLinkHandoff(peer_version, link_encryption_confirmed);
}

BtClNormalLinkHandoff::BtClNormalLinkHandoff(std::uint8_t peer_version,
                                             bool link_encryption_confirmed)
    : peer_version_(peer_version),
      service_(make_terminus_link_service_record()),
      requester_local_cid_(kCompanionLinkTerminusLinkCid),
      phase_(Phase::ready_to_advertise) {
    if (peer_version == 0) {
        throw std::invalid_argument("BT_CL peer_version must be non-zero");
    }
    if (!link_encryption_confirmed) {
        throw std::logic_error("BT_CL normal link handoff requires confirmed link encryption");
    }
}

std::vector<std::uint8_t> BtClNormalLinkHandoff::advertise() {
    if (phase_ != Phase::ready_to_advertise || advertised_) {
        throw std::logic_error("BT_CL normal link handoff cannot advertise in current phase");
    }
    advertised_ = true;
    phase_ = Phase::waiting_for_common_services;
    const auto payload = encode_companionlink_service_added(service_);
    return encode_companionlink_pdu(peer_version_, kCompanionLinkServiceAddedOpcode, payload);
}

std::vector<std::uint8_t> BtClNormalLinkHandoff::accept_common_services(
    std::span<const std::uint8_t> common_services_encoded) {
    if (phase_ != Phase::waiting_for_common_services) {
        throw std::logic_error("BT_CL normal link handoff is not waiting for COMMON_SERVICES");
    }
    const auto pdu = decode_companionlink_pdu(peer_version_, common_services_encoded);
    if (pdu.opcode != kCompanionLinkCommonServicesOpcode) {
        throw std::invalid_argument("expected CompanionLink COMMON_SERVICES opcode (0x02)");
    }
    const auto service_ids = decode_companionlink_common_services(pdu.payload);
    if (service_ids.size() != 1 || service_ids[0] != service_.service_id) {
        throw std::invalid_argument("COMMON_SERVICES must contain exact service list {0x0002}");
    }

    phase_ = Phase::waiting_for_accept_channel;
    return encode_companionlink_create_channel(requester_local_cid_, service_.service_id);
}

void BtClNormalLinkHandoff::accept_channel(std::span<const std::uint8_t> accept_channel_encoded) {
    if (phase_ != Phase::waiting_for_accept_channel) {
        throw std::logic_error("BT_CL normal link handoff is not waiting for ACCEPT_CHANNEL");
    }
    const auto accepted = decode_companionlink_accept_channel(accept_channel_encoded);
    if (accepted.status != 0 || accepted.service_id != service_.service_id ||
        accepted.remote_cid < kMinDynamicRemoteCid) {
        throw std::invalid_argument("invalid CompanionLink ACCEPT_CHANNEL parameters");
    }

    responder_local_cid_ = accepted.remote_cid;
    phase_ = Phase::pipe_open;
}

void BtClNormalLinkHandoff::require_open() const {
    if (phase_ != Phase::pipe_open) {
        throw std::logic_error("BT_CL normal link handoff pipe is not open");
    }
}

std::uint16_t BtClNormalLinkHandoff::requester_local_cid() const {
    require_open();
    return requester_local_cid_;
}

std::uint16_t BtClNormalLinkHandoff::responder_local_cid() const {
    require_open();
    return responder_local_cid_;
}

NrLinkPipeBootstrap::PreludeHandoff::PreludeHandoff(std::unique_ptr<ErtmSession> transport,
                                                    RelayRole local_role,
                                                    std::vector<std::uint8_t> local_prelude,
                                                    std::vector<std::uint8_t> remote_prelude)
    : transport_(std::move(transport)),
      local_role_(local_role),
      local_prelude_(std::move(local_prelude)),
      remote_prelude_(std::move(remote_prelude)) {}

NrLinkPipeBootstrap::PreludeHandoff::~PreludeHandoff() {
    close();
}

NrLinkPipeBootstrap::PreludeHandoff::PreludeHandoff(PreludeHandoff&& other) noexcept
    : transport_(std::move(other.transport_)),
      local_role_(other.local_role_),
      local_prelude_(std::move(other.local_prelude_)),
      remote_prelude_(std::move(other.remote_prelude_)),
      consumed_(other.consumed_),
      closed_(other.closed_) {
    other.local_role_ = RelayRole::none;
    other.consumed_ = true;
    other.closed_ = true;
}

void NrLinkPipeBootstrap::PreludeHandoff::require_open() const {
    if (closed_ || consumed_) {
        throw std::logic_error("PreludeHandoff is closed or already consumed");
    }
}

RelayRole NrLinkPipeBootstrap::PreludeHandoff::local_role() const {
    require_open();
    return local_role_;
}

std::vector<std::uint8_t> NrLinkPipeBootstrap::PreludeHandoff::local_prelude() const {
    require_open();
    return local_prelude_;
}

std::vector<std::uint8_t> NrLinkPipeBootstrap::PreludeHandoff::remote_prelude() const {
    require_open();
    return remote_prelude_;
}

std::unique_ptr<ErtmSession> NrLinkPipeBootstrap::PreludeHandoff::take_transport() {
    require_open();
    consumed_ = true;
    return std::move(transport_);
}

void NrLinkPipeBootstrap::PreludeHandoff::close() noexcept {
    closed_ = true;
    wipe_vector(local_prelude_);
    wipe_vector(remote_prelude_);
    transport_.reset();
}

NrLinkPipeBootstrap::NrLinkPipeBootstrap(BtClNormalLinkHandoff handoff, NrLinkSession session)
    : handoff_(std::move(handoff)), session_(std::move(session)) {
    if (handoff_.phase() != BtClNormalLinkHandoff::Phase::pipe_open) {
        throw std::logic_error("NrLinkPipeBootstrap requires handoff in pipe_open phase");
    }
    local_prelude_ = session_.outbound_prelude();
    transport_ = std::make_unique<ErtmSession>(
        handoff_.requester_local_cid(), handoff_.responder_local_cid(), handoff_.fcs_enabled());
}

NrLinkPipeBootstrap::~NrLinkPipeBootstrap() {
    close();
}

NrLinkPipeBootstrap NrLinkPipeBootstrap::begin(BtClNormalLinkHandoff handoff) {
    return NrLinkPipeBootstrap(std::move(handoff), NrLinkSession::fresh_initiator_preferred());
}

NrLinkPipeBootstrap NrLinkPipeBootstrap::begin_paired(BtClNormalLinkHandoff handoff,
                                                      RelayRole preferred_role,
                                                      NrLinkPairingState pairing_state) {
    return NrLinkPipeBootstrap(
        std::move(handoff), NrLinkSession::paired_with_preferred_role(preferred_role, pairing_state));
}

NrLinkPipeBootstrap NrLinkPipeBootstrap::with_session_for_test(BtClNormalLinkHandoff handoff,
                                                               NrLinkSession session) {
    return NrLinkPipeBootstrap(std::move(handoff), std::move(session));
}

void NrLinkPipeBootstrap::require_attached() const {
    if (closed_ || detached_ || !transport_) {
        throw std::logic_error("NrLinkPipeBootstrap is closed or detached");
    }
}

void NrLinkPipeBootstrap::require_negotiated() const {
    if (!inbound_accepted_) {
        throw std::logic_error("NrLinkPipeBootstrap has not negotiated remote prelude yet");
    }
}

std::vector<std::uint8_t> NrLinkPipeBootstrap::build_outbound_prelude_frame() {
    require_attached();
    if (outbound_built_ || inbound_accepted_) {
        throw std::logic_error("outbound prelude frame already built or inbound already accepted");
    }
    auto frame = transport_->send_information(local_prelude_);
    outbound_built_ = true;
    return frame;
}

ErtmInboundResult NrLinkPipeBootstrap::accept_peer_control_frame(
    std::span<const std::uint8_t> ertm_payload) {
    require_attached();
    if (!outbound_built_) {
        throw std::logic_error("cannot accept peer control frame before outbound prelude is built");
    }
    const auto decoded = decode_l2cap_ertm_frame(
        handoff_.requester_local_cid(), ertm_payload, handoff_.fcs_enabled());
    if (!decoded.supervisory) {
        throw std::invalid_argument("expected supervisory ERTM frame in accept_peer_control_frame");
    }
    return transport_->accept(ertm_payload);
}

NrLinkSession::Negotiated NrLinkPipeBootstrap::accept_inbound_prelude_frame(
    std::span<const std::uint8_t> ertm_payload) {
    require_attached();
    if (!outbound_built_ || inbound_accepted_) {
        throw std::logic_error("invalid state for accept_inbound_prelude_frame");
    }

    try {
        const auto decoded = decode_l2cap_ertm_frame(
            handoff_.requester_local_cid(), ertm_payload, handoff_.fcs_enabled());
        if (decoded.supervisory || decoded.sar != 0 || decoded.tx_sequence != 0) {
            throw std::invalid_argument("inbound prelude must be an unsegmented TxSeq=0 ERTM I-frame");
        }

        const auto result = transport_->accept(ertm_payload);
        if (result.delivered_sdu.size() != 1 || !result.outbound_frames.empty()) {
            throw std::invalid_argument(
                "inbound prelude ERTM frame must deliver exactly 1 SDU with no outbound frames");
        }

        auto negotiated = session_.accept_remote_prelude(result.delivered_sdu[0]);
        remote_prelude_ = result.delivered_sdu[0];
        remote_request_sequence_ = static_cast<int>(decoded.request_sequence);
        inbound_accepted_ = true;
        return negotiated;
    } catch (...) {
        close();
        throw;
    }
}

std::vector<std::uint8_t> NrLinkPipeBootstrap::build_remote_prelude_acknowledgement_frame() {
    require_attached();
    require_negotiated();
    if (acknowledgement_built_) {
        throw std::logic_error("remote prelude acknowledgement frame already built");
    }
    acknowledgement_built_ = true;
    return transport_->build_receiver_ready();
}

std::uint8_t NrLinkPipeBootstrap::next_outbound_tx_sequence() const {
    require_attached();
    return transport_->next_tx_sequence();
}

std::uint8_t NrLinkPipeBootstrap::next_expected_remote_tx_sequence() const {
    require_attached();
    return transport_->expected_remote_tx_sequence();
}

int NrLinkPipeBootstrap::remote_request_sequence() const {
    return remote_request_sequence_;
}

bool NrLinkPipeBootstrap::outbound_prelude_acknowledged() const {
    require_attached();
    return outbound_built_ && transport_->outstanding_count() == 0;
}

NrLinkPipeBootstrap::PreludeHandoff NrLinkPipeBootstrap::detach() {
    require_attached();
    require_negotiated();
    if (!acknowledgement_built_) {
        throw std::logic_error("cannot detach before building remote prelude acknowledgement");
    }

    const std::size_t outstanding = transport_->outstanding_count();
    const auto oldest = transport_->oldest_unacknowledged_sequence();
    const bool valid_unacked =
        (outstanding == 0) || (outstanding == 1 && oldest.has_value() && *oldest == 0);
    if (transport_->next_tx_sequence() != 1 ||
        transport_->expected_remote_tx_sequence() != 1 ||
        !valid_unacked) {
        throw std::logic_error("ERTM transport state invalid for prelude handoff detach");
    }

    PreludeHandoff handoff(std::move(transport_), session_.local_role(),
                           std::move(local_prelude_), std::move(remote_prelude_));
    detached_ = true;
    local_prelude_.clear();
    remote_prelude_.clear();
    return handoff;
}

void NrLinkPipeBootstrap::close() noexcept {
    closed_ = true;
    wipe_vector(local_prelude_);
    wipe_vector(remote_prelude_);
    transport_.reset();
}

}  // namespace aw
