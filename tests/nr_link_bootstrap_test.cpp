#include "aw/framing.hpp"
#include "aw/nr_link_bootstrap.hpp"
#include "aw/nr_link_prelude.hpp"
#include "aw/nr_link_session.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <type_traits>
#include <vector>

namespace {
int failures = 0;

void check(bool value, std::string_view message) {
    if (!value) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

bool rejected(auto&& call) {
    try {
        if constexpr (std::is_void_v<std::invoke_result_t<decltype(call)>>) {
            call();
        } else {
            const auto unused = call();
            (void)unused;
        }
        return false;
    } catch (const std::invalid_argument&) {
        return true;
    }
}

bool rejected_logic(auto&& call) {
    try {
        if constexpr (std::is_void_v<std::invoke_result_t<decltype(call)>>) {
            call();
        } else {
            const auto unused = call();
            (void)unused;
        }
        return false;
    } catch (const std::logic_error&) {
        return true;
    }
}

std::vector<std::uint8_t> hex(std::string_view text) {
    std::vector<std::uint8_t> output;
    int high = -1;
    for (const char character : text) {
        if (character == ' ') {
            continue;
        }
        const int value = character <= '9' ? character - '0'
                          : character <= 'f' ? character - 'a' + 10
                                             : character - 'A' + 10;
        if (high < 0) {
            high = value;
        } else {
            output.push_back(static_cast<std::uint8_t>((high << 4) | value));
            high = -1;
        }
    }
    return output;
}

aw::NrLinkUuid uuid_of(std::span<const std::uint8_t> bytes) {
    aw::NrLinkUuid uuid{};
    std::copy_n(bytes.begin(), std::min(bytes.size(), uuid.size()), uuid.begin());
    return uuid;
}

aw::BtClNormalLinkHandoff open_normal_pipe() {
    auto handoff = aw::BtClNormalLinkHandoff::begin(0x0b, true);
    (void)handoff.advertise();
    (void)handoff.accept_common_services(hex("02 03 00 01 02 00"));
    handoff.accept_channel(hex("04 05 00 00 02 00 42 00"));
    return handoff;
}
}  // namespace

int main() {
    {
        auto handoff = aw::BtClNormalLinkHandoff::begin(0x0b, true);
        const auto service_added = handoff.advertise();
        check(service_added ==
                  hex("05 1c 00 02 00 01 17 63 6f 6d 2e 61 70 70 6c 65 2e 74 65 72 6d 69 6e "
                      "75 73 4c 69 6e 6b 00 01"),
              "exact terminusLink service added");
        check(handoff.phase() ==
                  aw::BtClNormalLinkHandoff::Phase::waiting_for_common_services,
              "phase waits for common services");
        check(handoff.advertised(), "advertise flag is set");
        check(rejected_logic([&] { (void)handoff.advertise(); }),
              "the service is advertised exactly once");

        const auto create = handoff.accept_common_services(hex("02 03 00 01 02 00"));
        check(create == hex("03 04 00 41 00 02 00"), "exact create channel");
        handoff.accept_channel(hex("04 05 00 00 02 00 42 00"));
        check(handoff.phase() == aw::BtClNormalLinkHandoff::Phase::pipe_open, "pipe opens");
        check(handoff.requester_local_cid() == 0x0041 &&
                  handoff.responder_local_cid() == 0x0042,
              "negotiated cid pair");
        check(handoff.ertm_enabled() && !handoff.fcs_enabled(), "ertm without fcs");
    }

    {
        check(rejected_logic([] { return aw::BtClNormalLinkHandoff::begin(0x0b, false); }),
              "negotiation before link encryption rejects");
        auto handoff = aw::BtClNormalLinkHandoff::begin(0x0b, true);
        check(rejected_logic(
                  [&] { (void)handoff.accept_common_services(hex("02 03 00 01 02 00")); }),
              "common services outside advertisement rejects");
        (void)handoff.advertise();
        check(rejected([&] { (void)handoff.accept_common_services(hex("02 03 00 01 01 00")); }),
              "a different service set rejects");
        const auto create = handoff.accept_common_services(hex("02 03 00 01 02 00"));
        check(create == hex("03 04 00 41 00 02 00"), "create after the rejected probe");
        check(rejected_logic([&] { (void)handoff.advertise(); }), "no re-advertisement");
        check(rejected([&] { handoff.accept_channel(hex("04 05 00 03 02 00 00 00")); }),
              "a rejected accept status fails closed");
    }

    {
        auto handoff = open_normal_pipe();
        const auto local_uuid =
            uuid_of(hex("80 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"));
        const auto remote_uuid =
            uuid_of(hex("7f ff ff ff ff ff ff ff ff ff ff ff ff ff ff ff"));
        auto bootstrap = aw::NrLinkPipeBootstrap::with_session_for_test(
            std::move(handoff), aw::NrLinkSession::with_local_uuid_for_test(local_uuid));

        const auto outbound = bootstrap.build_outbound_prelude_frame();
        auto decoded_outbound = aw::decode_l2cap_ertm_frame(0x0042, outbound, false);
        check(!decoded_outbound.supervisory && decoded_outbound.tx_sequence == 0 &&
                  decoded_outbound.request_sequence == 0,
              "outbound prelude rides a TxSeq-zero I-frame");
        check(decoded_outbound.information ==
                  aw::encode_nr_link_prelude_fresh_modern(local_uuid, false, false),
              "outbound sdu is the raw prelude");

        const auto inbound = aw::encode_l2cap_ertm_information_frame(
            0x0041, 0, 1, aw::encode_nr_link_prelude_fresh_modern(remote_uuid, true, false),
            false);
        const auto negotiated = bootstrap.accept_inbound_prelude_frame(inbound);
        check(negotiated.local_role == aw::RelayRole::responder, "larger local uuid responds");
        check(bootstrap.next_outbound_tx_sequence() == 1, "outbound advances to 1");
        check(bootstrap.next_expected_remote_tx_sequence() == 1, "remote advances to 1");
        check(bootstrap.remote_request_sequence() == 1, "remote request sequence kept");
        check(bootstrap.outbound_prelude_acknowledged(), "inbound ReqSeq one acks the prelude");

        const auto acknowledgement = bootstrap.build_remote_prelude_acknowledgement_frame();
        auto decoded_ack = aw::decode_l2cap_ertm_frame(0x0042, acknowledgement, false);
        check(decoded_ack.supervisory && decoded_ack.supervisory_function == 0 &&
                  decoded_ack.request_sequence == 1,
              "standalone RR acknowledges the remote prelude");

        auto detached = bootstrap.detach();
        check(detached.local_role() == aw::RelayRole::responder, "handoff carries the role");
        auto transport = detached.take_transport();
        detached.close();
        bootstrap.close();

        const auto next = transport->send_information(hex("04 03 02 01"));
        auto decoded_next = aw::decode_l2cap_ertm_frame(0x0042, next, false);
        check(decoded_next.tx_sequence == 1 && decoded_next.request_sequence == 1,
              "ordinary traffic follows the prelude on the same scheduler");
    }

    {
        auto handoff = open_normal_pipe();
        aw::NrLinkUuid local{};
        aw::NrLinkUuid remote{};
        remote[15] = 1;
        auto bootstrap = aw::NrLinkPipeBootstrap::with_session_for_test(
            std::move(handoff), aw::NrLinkSession::with_local_uuid_for_test(local));
        (void)bootstrap.build_outbound_prelude_frame();
        (void)bootstrap.accept_inbound_prelude_frame(aw::encode_l2cap_ertm_information_frame(
            0x0041, 0, 0, aw::encode_nr_link_prelude_fresh_modern(remote, false, false),
            false));
        check(!bootstrap.outbound_prelude_acknowledged(), "no invented acknowledgement");
        check(bootstrap.remote_request_sequence() == 0, "remote request sequence stays zero");
        check(rejected_logic([&] { (void)bootstrap.detach(); }),
              "detach without an acknowledgement rejects");

        (void)bootstrap.build_remote_prelude_acknowledgement_frame();
        auto detached = bootstrap.detach();
        auto transport = detached.take_transport();
        check(transport->outstanding_count() == 1 &&
                  transport->oldest_unacknowledged_sequence() == std::uint8_t{0},
              "the local TxSeq-zero frame stays retained");

        auto result = transport->accept(aw::encode_l2cap_ertm_information_frame(
            0x0041, 1, 1, hex("09 08 07"), false));
        check(result.delivered_sdu.size() == 1 && result.delivered_sdu.front() == hex("09 08 07"),
              "the first ordinary I-frame delivers");
        check(transport->outstanding_count() == 0, "piggybacked ReqSeq one acks the prelude");
        check(transport->expected_remote_tx_sequence() == 2, "remote sequence advances");
        detached.close();
    }

    {
        auto handoff = open_normal_pipe();
        aw::NrLinkUuid local{};
        aw::NrLinkUuid remote{};
        remote[15] = 1;
        auto bootstrap = aw::NrLinkPipeBootstrap::with_session_for_test(
            std::move(handoff), aw::NrLinkSession::with_local_uuid_for_test(local));
        (void)bootstrap.build_outbound_prelude_frame();

        const auto peer_ack = aw::encode_l2cap_ertm_receiver_ready(0x0041, 1, false, false);
        auto control = bootstrap.accept_peer_control_frame(peer_ack);
        check(control.delivered_sdu.empty() && control.outbound_frames.empty(),
              "standalone RR delivers nothing");

        (void)bootstrap.accept_inbound_prelude_frame(aw::encode_l2cap_ertm_information_frame(
            0x0041, 0, 1, aw::encode_nr_link_prelude_fresh_modern(remote, false, false),
            false));
        check(bootstrap.outbound_prelude_acknowledged(), "the standalone RR acked the prelude");
        (void)bootstrap.build_remote_prelude_acknowledgement_frame();
        auto detached = bootstrap.detach();
        detached.close();
    }

    {
        auto handoff = open_normal_pipe();
        auto bootstrap = aw::NrLinkPipeBootstrap::with_session_for_test(
            std::move(handoff), aw::NrLinkSession::with_local_uuid_for_test(aw::NrLinkUuid{}));
        (void)bootstrap.build_outbound_prelude_frame();
        check(rejected([&] {
                  (void)bootstrap.accept_inbound_prelude_frame(
                      aw::encode_l2cap_ertm_receiver_ready(0x0041, 1, false, false));
              }),
              "a supervisory first frame rejects");
    }

    {
        auto handoff = open_normal_pipe();
        auto bootstrap_13 = aw::NrLinkPipeBootstrap::begin_paired(
            std::move(handoff), aw::RelayRole::initiator,
            aw::NrLinkPairingState::modern_pairing_key_confirmation);
        const auto frame_13 = bootstrap_13.build_outbound_prelude_frame();
        auto decoded_13 = aw::decode_l2cap_ertm_frame(0x0042, frame_13, false);
        check(decoded_13.information.size() == aw::kNrLinkPreludeExactLength &&
                  decoded_13.information[8] == 0x01 && decoded_13.information[9] == 0x0d,
              "paired bootstrap emits state 13");
        bootstrap_13.close();

        auto handoff_2 = open_normal_pipe();
        auto bootstrap_20 = aw::NrLinkPipeBootstrap::begin_paired(
            std::move(handoff_2), aw::RelayRole::initiator,
            aw::NrLinkPairingState::has_completed_pairing);
        const auto frame_20 = bootstrap_20.build_outbound_prelude_frame();
        auto decoded_20 = aw::decode_l2cap_ertm_frame(0x0042, frame_20, false);
        check(decoded_20.information[9] == 0x14, "paired bootstrap honors the custom state");
        bootstrap_20.close();
    }

    if (failures == 0) std::cout << "nr link bootstrap ok\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
