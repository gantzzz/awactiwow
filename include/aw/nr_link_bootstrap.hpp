#pragma once

#include <cstdint>
#include <memory>
#include <span>
#include <vector>

#include "aw/ertm_session.hpp"
#include "aw/framing.hpp"
#include "aw/nr_link_session.hpp"

namespace aw {

// BT_CL control-plane handoff from the pairing pipe to the primary encrypted
// com.apple.terminusLink pipe. The service is advertised exactly once:
// watchOS 26.2 bluetoothd stores the first remote service record for a
// service ID or name and rejects later duplicates, so there is no retry
// interval; late watch registration re-enumerates the stored record and
// results in COMMON_SERVICES without a retransmit.
class BtClNormalLinkHandoff final {
public:
    enum class Phase {
        ready_to_advertise,
        waiting_for_common_services,
        waiting_for_accept_channel,
        pipe_open,
    };

    [[nodiscard]] static BtClNormalLinkHandoff begin(
        std::uint8_t peer_version, bool link_encryption_confirmed);

    [[nodiscard]] std::vector<std::uint8_t> advertise();
    // Consumes the watch's full COMMON_SERVICES PDU and emits the full
    // CREATE_CHANNEL PDU.
    [[nodiscard]] std::vector<std::uint8_t> accept_common_services(
        std::span<const std::uint8_t> common_services_encoded);
    // Commits the watch's full ACCEPT_CHANNEL PDU.
    void accept_channel(std::span<const std::uint8_t> accept_channel_encoded);

    [[nodiscard]] Phase phase() const noexcept { return phase_; }
    [[nodiscard]] bool advertised() const noexcept { return advertised_; }
    [[nodiscard]] std::uint16_t requester_local_cid() const;
    [[nodiscard]] std::uint16_t responder_local_cid() const;
    [[nodiscard]] bool ertm_enabled() const noexcept { return true; }
    [[nodiscard]] bool fcs_enabled() const noexcept { return false; }

private:
    BtClNormalLinkHandoff(std::uint8_t peer_version, bool link_encryption_confirmed);
    void require_open() const;

    std::uint8_t peer_version_ = 0;
    CompanionLinkServiceRecord service_;
    std::uint16_t requester_local_cid_ = kCompanionLinkTerminusLinkCid;
    Phase phase_ = Phase::ready_to_advertise;
    bool advertised_ = false;
    std::uint16_t responder_local_cid_ = 0;
};

// ERTM framing for the first bidirectional payload on the normal
// com.apple.terminusLink channel. The 38-byte TERMINUS prelude is the ERTM
// SDU itself; the NetworkRelay/uIKE type-0x04 envelope starts only after the
// bootstrap has negotiated state and the ordinary-IKE role.
class NrLinkPipeBootstrap final {
public:
    class PreludeHandoff final {
    public:
        ~PreludeHandoff();
        PreludeHandoff(PreludeHandoff&&) noexcept;
        PreludeHandoff& operator=(PreludeHandoff&&) noexcept = delete;
        PreludeHandoff(const PreludeHandoff&) = delete;

        [[nodiscard]] RelayRole local_role() const;
        [[nodiscard]] std::vector<std::uint8_t> local_prelude() const;
        [[nodiscard]] std::vector<std::uint8_t> remote_prelude() const;
        [[nodiscard]] std::unique_ptr<ErtmSession> take_transport();
        void close() noexcept;

    private:
        friend class NrLinkPipeBootstrap;
        PreludeHandoff(std::unique_ptr<ErtmSession> transport, RelayRole local_role,
                       std::vector<std::uint8_t> local_prelude,
                       std::vector<std::uint8_t> remote_prelude);
        void require_open() const;

        std::unique_ptr<ErtmSession> transport_;
        RelayRole local_role_ = RelayRole::none;
        std::vector<std::uint8_t> local_prelude_;
        std::vector<std::uint8_t> remote_prelude_;
        bool consumed_ = false;
        bool closed_ = false;
    };

    ~NrLinkPipeBootstrap();
    NrLinkPipeBootstrap(const NrLinkPipeBootstrap&) = delete;
    NrLinkPipeBootstrap& operator=(const NrLinkPipeBootstrap&) = delete;

    [[nodiscard]] static NrLinkPipeBootstrap begin(BtClNormalLinkHandoff handoff);
    [[nodiscard]] static NrLinkPipeBootstrap begin_paired(
        BtClNormalLinkHandoff handoff,
        RelayRole preferred_role = RelayRole::initiator,
        NrLinkPairingState pairing_state =
            NrLinkPairingState::modern_pairing_key_confirmation);
    [[nodiscard]] static NrLinkPipeBootstrap with_session_for_test(
        BtClNormalLinkHandoff handoff, NrLinkSession session);

    [[nodiscard]] std::vector<std::uint8_t> build_outbound_prelude_frame();
    [[nodiscard]] NrLinkSession::Negotiated accept_inbound_prelude_frame(
        std::span<const std::uint8_t> ertm_payload);
    // A standalone RR that acknowledges the peer's TxSeq-zero prelude. The
    // first ordinary-IKE I-frame would carry the same ReqSeq, but the
    // explicit acknowledgement also covers the responder role where no
    // immediate information frame exists.
    [[nodiscard]] std::vector<std::uint8_t> build_remote_prelude_acknowledgement_frame();
    // Consumes only ERTM supervisory traffic while waiting for the peer to
    // acknowledge our retained TxSeq-zero prelude.
    [[nodiscard]] ErtmInboundResult accept_peer_control_frame(
        std::span<const std::uint8_t> ertm_payload);

    [[nodiscard]] std::uint8_t next_outbound_tx_sequence() const;
    [[nodiscard]] std::uint8_t next_expected_remote_tx_sequence() const;
    [[nodiscard]] int remote_request_sequence() const;
    [[nodiscard]] bool outbound_prelude_acknowledged() const;
    // The local TxSeq-zero frame may remain retained: the peer may
    // acknowledge it by piggybacking ReqSeq one on its first ordinary
    // I-frame rather than sending a standalone RR.
    [[nodiscard]] PreludeHandoff detach();
    void close() noexcept;

private:
    NrLinkPipeBootstrap(BtClNormalLinkHandoff handoff, NrLinkSession session);
    void require_negotiated() const;
    void require_attached() const;

    BtClNormalLinkHandoff handoff_;
    NrLinkSession session_;
    std::vector<std::uint8_t> local_prelude_;
    std::unique_ptr<ErtmSession> transport_;
    std::vector<std::uint8_t> remote_prelude_;
    bool outbound_built_ = false;
    bool inbound_accepted_ = false;
    bool acknowledgement_built_ = false;
    bool detached_ = false;
    bool closed_ = false;
    int remote_request_sequence_ = -1;
};

}  // namespace aw
