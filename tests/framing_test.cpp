#include "aw/framing.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
using Bytes = std::vector<std::uint8_t>;
int failures = 0;
void check(bool value, std::string_view message) {
    if (!value) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}
template <typename Callback>
void rejects(Callback callback, std::string_view message) {
    try {
        callback();
        check(false, message);
    } catch (const std::invalid_argument&) {
    }
}
}  // namespace

int main() {
    const Bytes crc_data{0x09, 0x00, 0x07, 0x03, 0x00, 0x00, 0x04, 0x00, 0x00, 0xfb, 0xff};
    check(aw::l2cap_ertm_crc16(crc_data) == 0x09ba, "ERTM CRC vector");
    const Bytes empty_uike{0x04, 0x00, 0x00, 0xfb, 0xff};
    check(aw::encode_uike_packet({}) == empty_uike, "empty uIKE vector");
    const Bytes uike = aw::encode_uike_packet(Bytes{1, 2, 3});
    check(uike == Bytes({0x04, 0x00, 0x03, 0x01, 0x02, 0x03, 0xf6, 0xfb}), "odd uIKE vector");
    check(aw::decode_uike_packet(uike) == Bytes({1, 2, 3}), "uIKE round trip");
    check(aw::encode_uike_packet(Bytes{0xde, 0xad}) == Bytes({0x04, 0x00, 0x02, 0xde, 0xad, 0x4c, 0x21}),
          "even uIKE vector");
    auto bad = uike;
    bad.back() ^= 1;
    rejects([&] { (void)aw::decode_uike_packet(bad); }, "bad uIKE checksum");
    bad = uike;
    bad[1] ^= 1;
    rejects([&] { (void)aw::decode_uike_packet(bad); }, "bad uIKE length");
    rejects([] { (void)aw::decode_uike_packet(Bytes{4}); }, "short uIKE frame");
    rejects([] { (void)aw::encode_uike_packet(Bytes(65536)); }, "oversized uIKE");

    const auto frame = aw::encode_l2cap_ertm_information_frame(0x0307, 0, 0, empty_uike, true);
    check(frame == Bytes({0x00, 0x00, 0x04, 0x00, 0x00, 0xfb, 0xff, 0xba, 0x09}), "ERTM I-frame vector");
    const auto parsed = aw::decode_l2cap_ertm_frame(0x0307, frame, true);
    check(!parsed.supervisory && parsed.fcs_present && parsed.fcs == 0x09ba && parsed.information == empty_uike,
          "ERTM I-frame parse");
    const auto no_fcs = aw::encode_l2cap_ertm_information_frame(0x0307, 0, 0, empty_uike, false);
    check(no_fcs == Bytes({0, 0, 4, 0, 0, 0xfb, 0xff}), "ERTM no-FCS vector");
    check(!aw::decode_l2cap_ertm_frame(0x0307, no_fcs, false).fcs_present, "ERTM no-FCS parse");
    rejects([&] { (void)aw::decode_l2cap_ertm_frame(0x0040, frame, true); }, "wrong CID changes FCS");
    bad = frame;
    bad[2] ^= 1;
    rejects([&] { (void)aw::decode_l2cap_ertm_frame(0x0307, bad, true); }, "bad ERTM FCS");
    rejects([] { (void)aw::decode_l2cap_ertm_frame(0, Bytes{1}, false); }, "short ERTM");
    rejects([] { (void)aw::encode_l2cap_ertm_information_frame(0, 64, 0, {}, false); }, "bad ERTM sequence");
    rejects([] { (void)aw::encode_l2cap_ertm_information_frame(0, 0, 0, Bytes(65534), false); }, "oversized ERTM");
    rejects([] { (void)aw::decode_l2cap_ertm_frame(0, Bytes{1, 0, 7}, false); }, "supervisory extra payload");
    const auto rr = aw::encode_l2cap_ertm_receiver_ready(0x0307, 1, false, true);
    check(rr == Bytes({0x01, 0x01, 0x30, 0xa0}), "ERTM receiver ready vector");
    check(aw::decode_l2cap_ertm_frame(0x0307, rr, true).request_sequence == 1, "ERTM receiver ready parse");

    const auto version = aw::encode_companionlink_version_info(11, 0x00001521);
    check(version == Bytes({0x09, 0x05, 0x0b, 0x21, 0x15, 0x00, 0x00}), "CompanionLink version vector");
    check(aw::decode_companionlink_version_info(version).features == 0x00001521, "CompanionLink version parse");
    const auto create = aw::encode_companionlink_create_channel(0x0040, 0x0001);
    check(create == Bytes({0x03, 0x04, 0x00, 0x40, 0x00, 0x01, 0x00}), "create channel vector");
    const auto decoded_create = aw::decode_companionlink_create_channel(create);
    check(decoded_create.local_cid == 0x0040 && decoded_create.service_id == 1, "create channel parse");
    const auto accept = aw::encode_companionlink_accept_channel(0, 1, 0x0107);
    check(accept == Bytes({0x04, 0x05, 0x00, 0x00, 0x01, 0x00, 0x07, 0x01}), "accept channel vector");
    const auto decoded_accept = aw::decode_companionlink_accept_channel(accept);
    check(decoded_accept.status == 0 && decoded_accept.service_id == 1 && decoded_accept.remote_cid == 0x0107,
          "accept channel parse");
    rejects([] { (void)aw::encode_companionlink_create_channel(0x003f, 1); }, "invalid dynamic CID");
    rejects([] { (void)aw::decode_companionlink_accept_channel(Bytes{4, 5}); }, "truncated accept");
    rejects([] { (void)aw::decode_companionlink_version_info(Bytes{9, 4, 0, 0, 0, 0, 0}); }, "invalid version header");

    check(aw::encode_companionlink_pdu(7, aw::kCompanionLinkCreateChannelOpcode, Bytes{1, 2, 3, 4}) ==
              Bytes({0x03, 0x04, 1, 2, 3, 4}),
          "version 7 keeps the short header");
    check(aw::encode_companionlink_pdu(8, aw::kCompanionLinkCreateChannelOpcode, Bytes{1, 2, 3, 4}) ==
              Bytes({0x03, 0x04, 0x00, 1, 2, 3, 4}),
          "version 8 switches to the wide header");
    check(aw::encode_companionlink_pdu(8, aw::kCompanionLinkVersionInfoOpcode, Bytes{1, 2, 3, 4, 5}) ==
              Bytes({0x09, 0x05, 1, 2, 3, 4, 5}),
          "version info always keeps the short header");
    check(aw::decode_companionlink_pdu(aw::kCompanionLinkCurrentVersion,
                                       Bytes({0x03, 0x05, 0x00, 1, 2, 3, 4})).payload == Bytes({0x00, 1, 2, 3, 4}),
          "legacy short-header tolerance re-parses a mismatching wide PDU");
    rejects([] {
        (void)aw::decode_companionlink_pdu(aw::kCompanionLinkCurrentVersion,
                                           Bytes({0x03, 0x04, 0x00, 1, 2, 3, 4, 5}));
    }, "trailing CompanionLink bytes are rejected");

    const Bytes terminus_pairing_name = {'c', 'o', 'm', '.', 'a', 'p', 'p', 'l', 'e', '.', 't', 'e', 'r', 'm',
                                         'i', 'n', 'u', 's', 'P', 'a', 'i', 'r', 'i', 'n', 'g', '\0'};
    check(terminus_pairing_name.size() == 26, "terminusPairing name length");
    const aw::CompanionLinkServiceRecord terminus_pairing{1, 1, terminus_pairing_name, 1};
    const Bytes remote_services_body =
        aw::encode_companionlink_remote_services(std::span<const aw::CompanionLinkServiceRecord>(&terminus_pairing, 1));
    const auto remote_services = aw::encode_companionlink_pdu(
        aw::kCompanionLinkCurrentVersion, aw::kCompanionLinkRemoteServicesOpcode, remote_services_body);
    Bytes expected_remote{0x01, 0x21, 0x00, 0x01, 0x1f, 0x01, 0x00, 0x01, 0x1a};
    expected_remote.insert(expected_remote.end(), terminus_pairing_name.begin(), terminus_pairing_name.end());
    expected_remote.push_back(0x01);
    check(remote_services == expected_remote, "remote services terminus vector");
    const auto decoded_remote =
        aw::decode_companionlink_pdu(aw::kCompanionLinkCurrentVersion, remote_services);
    const auto decoded_records = aw::decode_companionlink_remote_services(decoded_remote.payload);
    check(decoded_remote.opcode == aw::kCompanionLinkRemoteServicesOpcode && decoded_records.size() == 1 &&
              decoded_records[0].service_id == 1 && decoded_records[0].service_type == 1 &&
              decoded_records[0].name == terminus_pairing_name && decoded_records[0].flags == 1,
          "remote services round trip");
    rejects([&] { (void)aw::decode_companionlink_remote_services(Bytes({0x02})); },
          "remote services record length is missing");
    rejects([&] {
        (void)aw::decode_companionlink_remote_services(Bytes({0x01, 0x05, 0x01, 0x00, 0x01, 0x00}));
    }, "remote services trailing bytes are rejected");

    const std::uint16_t common_id = 2;
    const auto common_services = aw::encode_companionlink_pdu(
        aw::kCompanionLinkCurrentVersion, aw::kCompanionLinkCommonServicesOpcode,
        aw::encode_companionlink_common_services(std::span<const std::uint16_t>(&common_id, 1)));
    check(common_services == Bytes({0x02, 0x03, 0x00, 0x01, 0x02, 0x00}), "common services vector");
    const auto decoded_common = aw::decode_companionlink_pdu(
        aw::kCompanionLinkCurrentVersion, Bytes({0x02, 0x03, 0x00, 0x01, 0x02, 0x00}));
    const auto decoded_ids = aw::decode_companionlink_common_services(decoded_common.payload);
    check(decoded_ids.size() == 1 && decoded_ids[0] == 2, "common services parse");

    const Bytes terminus_link_name = {'c', 'o', 'm', '.', 'a', 'p', 'p', 'l', 'e', '.', 't', 'e', 'r', 'm', 'i',
                                      'n', 'u', 's', 'L', 'i', 'n', 'k', '\0'};
    check(terminus_link_name.size() == 23, "terminusLink name length");
    const aw::CompanionLinkServiceRecord terminus_link{2, 1, terminus_link_name, 1};
    const auto service_added = aw::encode_companionlink_pdu(
        aw::kCompanionLinkCurrentVersion, aw::kCompanionLinkServiceAddedOpcode,
        aw::encode_companionlink_service_added(terminus_link));
    Bytes expected_added{0x05, 0x1c, 0x00, 0x02, 0x00, 0x01, 0x17};
    expected_added.insert(expected_added.end(), terminus_link_name.begin(), terminus_link_name.end());
    expected_added.push_back(0x01);
    check(service_added == expected_added, "service added terminusLink vector");
    const auto decoded_added = aw::decode_companionlink_pdu(aw::kCompanionLinkCurrentVersion, service_added);
    const auto added_record = aw::decode_companionlink_service_added(decoded_added.payload);
    check(added_record.service_id == 2 && added_record.service_type == 1 && added_record.name == terminus_link_name &&
              added_record.flags == 1,
          "service added round trip");
    const auto service_removed = aw::encode_companionlink_pdu(
        aw::kCompanionLinkCurrentVersion, aw::kCompanionLinkServiceRemovedOpcode,
        aw::encode_companionlink_service_removed(2));
    check(service_removed == Bytes({0x06, 0x02, 0x00, 0x02, 0x00}), "service removed vector");
    const auto decoded_removed = aw::decode_companionlink_pdu(aw::kCompanionLinkCurrentVersion, service_removed);
    check(aw::decode_companionlink_service_removed(decoded_removed.payload) == 2,
          "service removed round trip");
    rejects([&] { (void)aw::decode_companionlink_service_removed(Bytes({0x02})); },
            "short service removed is rejected");

    const auto remove_confirmation = aw::encode_companionlink_pdu(
        aw::kCompanionLinkCurrentVersion, aw::kCompanionLinkRemoveConfirmationOpcode,
        aw::encode_companionlink_remove_confirmation(1, 0));
    check(remove_confirmation == Bytes({0x07, 0x03, 0x00, 0x01, 0x00, 0x00}), "remove confirmation vector");
    const auto decoded_confirmation =
        aw::decode_companionlink_pdu(aw::kCompanionLinkCurrentVersion, remove_confirmation);
    const auto parsed_confirmation = aw::decode_companionlink_remove_confirmation(decoded_confirmation.payload);
    check(parsed_confirmation.service_id == 1 && parsed_confirmation.status == 0,
          "remove confirmation round trip");
    if (failures == 0) {
        std::cout << "Framing tests passed\n";
    }
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
