#include "aw/ipv6_tcp.hpp"
#include "aw/ipv6_tcp_stream.hpp"
#include "aw/ids_socket_pair_messages.hpp"
#include "aw/nano_setup.hpp"
#include "aw/pbbridge.hpp"
#include "aw/registry_class_d.hpp"
#include "aw/registry_properties.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// Fake-watch coverage for the initial NanoRegistry exchange (milestone E):
// the watch side decodes the host's Check, snapshot (fragmented over a
// window-limited TCP lane), type-4 poll and dump, and the host answers the
// E2a post-commit messages. Nothing here touches hardware.

namespace {

int failures = 0;

void check(bool value, std::string_view message) {
    if (!value) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

aw::RegistryPropertyValue text_value(std::string text) {
    aw::RegistryPropertyValue value;
    value.string_value = std::move(text);
    return value;
}

aw::RegistryPropertyValue int64_value(std::int64_t number, bool unsigned_flag) {
    aw::RegistryPropertyValue value;
    aw::RegistryNumberValue number_value;
    number_value.int64_value = number;
    if (unsigned_flag) {
        number_value.has_is_unsigned = true;
        number_value.is_unsigned = true;
    }
    value.number_value = number_value;
    return value;
}

const std::array<std::uint8_t, 6> kPhoneAddress{0xD5, 0xE2, 0x04, 0x11, 0x21, 0xC6};
const std::array<std::uint8_t, 16> kAndroid{0xfd, 0x74, 0x65, 0x72, 0x6d, 0x6e, 0x75, 0x73,
                                            0x00, 0x0c, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15};
const std::array<std::uint8_t, 16> kWatch{0xfd, 0x74, 0x65, 0x72, 0x6d, 0x6e, 0x75, 0x73,
                                          0x00, 0x0c, 0x20, 0x11, 0x12, 0x13, 0x14, 0x15};
constexpr std::string_view kLaneD = "idstest/localdelivery/UTunDelivery-Default-Urgent-D";
constexpr std::string_view kLaneC = "idstest/localdelivery/UTunDelivery-Default-Urgent-C";

aw::IdsSocketPairFrame frame_from(std::span<const std::uint8_t> bytes) {
    aw::IdsSocketPairFrame frame;
    frame.command = bytes[0];
    frame.body.assign(bytes.begin() + aw::kIdsSocketPairHeaderLength, bytes.end());
    return frame;
}

std::vector<std::uint8_t> concat(const std::vector<std::vector<std::uint8_t>>& parts) {
    std::vector<std::uint8_t> joined;
    for (const auto& part : parts) joined.insert(joined.end(), part.begin(), part.end());
    return joined;
}

// The Watch dump mirrors the live shape: identity facts plus enough filler
// properties that the frame needs fragmentation (live dump ~9.9 KiB).
std::vector<std::uint8_t> watch_dump_payload() {
    aw::RegistrySnapshot snapshot;
    snapshot.complete = true;
    snapshot.properties.push_back({"productType", text_value("Watch7,18")});
    snapshot.properties.push_back({"modelNumber", text_value("A2986")});
    snapshot.properties.push_back({"chipID", int64_value(0x8302, true)});
    snapshot.properties.push_back(
        {"capabilities", aw::make_uuid_set({std::string(aw::kNanoPairingSessionCapability),
                                            "36a0eb23-6cf0-4b3a-9d34-2a2ba34d1c31"})});
    snapshot.properties.push_back({"preferredLanguages", int64_value(0, false)});
    snapshot.properties.push_back({"currentUserLocale", text_value("en_US")});
    for (int index = 0; index < 34; ++index) {
        snapshot.properties.push_back(
            {"Extra" + std::to_string(index), text_value(std::string(250, static_cast<char>('a' + index % 26)))});
    }
    return aw::encode_registry_snapshot(snapshot);
}

aw::IdsAppMessage wrap(std::uint16_t protobuf_type, std::string topic, std::uint32_t sequence,
                       std::uint32_t uuid_tail, std::vector<std::uint8_t> payload) {
    aw::IdsAppMessage message;
    message.kind = aw::IdsAppMessageKind::Protobuf;
    message.protobuf_type = protobuf_type;
    message.sequence = sequence;
    message.stream_id = 1;
    message.flags = aw::kIdsAppFlagHasTopic;
    message.message_uuid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEFFFF" + [&] {
        std::string tail = std::to_string(1000 + uuid_tail);
        return tail.substr(tail.size() - 4);
    }();
    message.topic = std::move(topic);
    message.payload = std::move(payload);
    return message;
}

void test_full_nano_exchange() {
    aw::NanoInitialSetup setup;
    const auto start = setup.start(25);
    check(start.size() == 1 && start[0].type == aw::NanoSetupAction::Type::send_compat_check,
          "the host starts with the Class-D Check");

    // 1. The Check travels as an app message on the class-D lane; the Watch
    // decodes it exactly as the reference decoder does.
    const auto check_payload = aw::encode_pairing_mode_request(
        aw::pairing_mode_runtime(aw::RegistryPairingMode::check, 25));
    const auto check_frame = aw::encode_ids_app_message(wrap(aw::kRegistryPairingModeType,
                                                             std::string(aw::kNanoClassDTopic), 0, 0, check_payload));
    {
        const auto decoded = aw::decode_ids_app_message(frame_from(check_frame));
        check(decoded.kind == aw::IdsAppMessageKind::Protobuf && decoded.protobuf_type == aw::kRegistryPairingModeType &&
                  decoded.topic == aw::kNanoClassDTopic,
              "the Watch sees the Check as a class-D PairingMode message");
        const auto request = aw::decode_pairing_mode_request(decoded.payload);
        check(request.mode == aw::RegistryPairingMode::check && request.watch_protocol == 25,
              "the Check carries state 1 and the runtime pairing version");
    }

    // The Watch answers with an Alloy ACK; the host matches it by sequence.
    setup.note_sent(aw::NanoSetupAction::Type::send_compat_check, 0);
    {
        const auto ack_frame = aw::encode_ids_ack(0, false);
        const auto ack = aw::decode_ids_app_message(frame_from(ack_frame));
        check(ack.kind == aw::IdsAppMessageKind::Ack && ack.sequence == 0,
              "the Watch ACK decodes with the Check sequence");
        const auto actions = setup.on_ack(std::string(kLaneD), ack.sequence);
        check(actions.size() == 1 && actions[0].type == aw::NanoSetupAction::Type::send_phone_snapshot,
              "the Check ACK releases the phone snapshot");
    }

    // 2. The phone snapshot crosses a window-limited lane: the first wave is
    // bounded by the peer window (the live run-28 stall), the rest follows
    // once the window reopens.
    const auto snapshot_payload = aw::encode_phone_full_snapshot(kPhoneAddress, 1794591552731ULL);
    const auto snapshot_frame =
        aw::encode_ids_app_message(wrap(aw::kRegistryPropertiesChanged, std::string(aw::kNanoClassCTopic), 1, 1, snapshot_payload));
    const auto fragments = aw::fragment_ids_frame(11, snapshot_frame);
    check(fragments.size() >= 2, "the snapshot frame needs at least two fragments");
    const auto lane_bytes = concat(fragments);

    auto phone = aw::TcpStream::established(kAndroid, kWatch, 49154, 61314, 1000, 7000);
    const auto watch_ack = [](std::uint32_t acknowledgement, std::uint16_t window) {
        return aw::encode_ipv6_tcp(kWatch, kAndroid, 61314, 49154, 7000, acknowledgement, aw::kTcpAck, window, 0, {}, {});
    };
    static_cast<void>(phone.accept(watch_ack(1000, 1500)));
    std::vector<std::uint8_t> delivered;
    const auto append_payloads = [&](const std::vector<std::vector<std::uint8_t>>& packets) {
        for (const auto& packet : packets) {
            const auto segment = aw::decode_ipv6_tcp(packet);
            delivered.insert(delivered.end(), segment.payload.begin(), segment.payload.end());
        }
    };
    append_payloads(phone.send(lane_bytes));
    check(delivered.size() == 1500, "the first wave is bounded by the peer window");
    std::size_t rounds = 0;
    while (delivered.size() < lane_bytes.size() && rounds < 8) {
        ++rounds;
        const std::uint16_t window = (rounds % 2 == 1) ? 9000 : 1500;
        const auto next = phone.accept(watch_ack(1000 + static_cast<std::uint32_t>(delivered.size()), window));
        append_payloads(next.outbound);
    }
    check(delivered == lane_bytes, "the full fragmented snapshot crosses the windowed lane in order");

    // The Watch reassembles the fragments and sees the intact message.
    aw::IdsSocketPairFragmentReassembler reassembler;
    std::optional<aw::IdsAppMessage> assembled;
    std::size_t offset = 0;
    while (offset + aw::kIdsSocketPairHeaderLength <= delivered.size()) {
        const std::size_t length = (static_cast<std::size_t>(delivered[offset + 1]) << 24) |
                                   (static_cast<std::size_t>(delivered[offset + 2]) << 16) |
                                   (static_cast<std::size_t>(delivered[offset + 3]) << 8) |
                                   static_cast<std::size_t>(delivered[offset + 4]);
        const std::size_t total = aw::kIdsSocketPairHeaderLength + length;
        if (offset + total > delivered.size()) break;
        const auto decoded = aw::decode_ids_app_message(frame_from(std::span(delivered).subspan(offset, total)));
        check(decoded.kind == aw::IdsAppMessageKind::Fragment, "the Watch sees fragment frames");
        assembled = reassembler.accept(decoded);
        offset += total;
    }
    check(offset == delivered.size() && assembled.has_value(), "the Watch reassembles the snapshot");
    check(assembled->topic == aw::kNanoClassCTopic && assembled->protobuf_type == aw::kRegistryPropertiesChanged &&
              assembled->payload == snapshot_payload,
          "the reassembled snapshot keeps topic, type and payload");

    // The Watch ACKs the snapshot sequence; the host sends the type-4 poll.
    setup.note_sent(aw::NanoSetupAction::Type::send_phone_snapshot, 1);
    {
        const auto ack = aw::decode_ids_app_message(frame_from(aw::encode_ids_ack(1, false)));
        const auto actions = setup.on_ack(std::string(kLaneC), ack.sequence);
        check(actions.size() == 1 && actions[0].type == aw::NanoSetupAction::Type::send_property_request,
              "the snapshot ACK releases the type-4 poll");
    }

    // 3. The type-4 poll reaches the Watch; the Watch answers with its dump
    // (fragmented, matching the live ~9.9 KiB shape).
    {
        const auto request_frame = aw::encode_ids_app_message(
            wrap(aw::kRegistryPropertyRequest, std::string(aw::kNanoClassCTopic), 2, 2, {}));
        const auto decoded = aw::decode_ids_app_message(frame_from(request_frame));
        check(decoded.protobuf_type == aw::kRegistryPropertyRequest && decoded.payload.empty(),
              "the Watch decodes the empty type-4 poll");
    }
    const auto dump = watch_dump_payload();
    const auto dump_frame =
        aw::encode_ids_app_message(wrap(aw::kRegistryPropertiesChanged, std::string(aw::kNanoClassCTopic), 7, 3, dump));
    check(dump_frame.size() > aw::kIdsAppFragmentFrameLimit, "the Watch dump needs fragmentation");
    aw::IdsSocketPairFragmentReassembler dump_reassembler;
    std::optional<aw::IdsAppMessage> dump_message;
    for (const auto& part : aw::fragment_ids_frame(7, dump_frame)) {
        dump_message = dump_reassembler.accept(aw::decode_ids_app_message(frame_from(part)));
    }
    check(dump_message.has_value(), "the Watch dump reassembles");
    const auto actions = setup.on_message(std::string(kLaneC), *dump_message);
    check(actions.size() == 2 &&
              actions[0].type == aw::NanoSetupAction::Type::send_compat_check &&
              actions[0].compat_state == aw::kNanoCompatConfigure, "the dump releases the Configure");
    check(actions.size() == 2 && actions[1].type == aw::NanoSetupAction::Type::transport_complete &&
              setup.transport_complete() && setup.identity_validated() && !setup.rejected(),
          "the exchange completes with a validated identity");
    const auto& identity = setup.identity();
    check(identity.product_type == "Watch7,18" && identity.model_number == "A2986" &&
              identity.has_chip_id && identity.chip_id == 0x8302 && identity.pairing_session_capability,
          "the Watch identity facts are recorded");
}

void test_post_commit_messages() {
    const auto normal =
        aw::decode_pairing_mode_request(aw::encode_pairing_mode_request(aw::pairing_mode_runtime(aw::RegistryPairingMode::normal, 25)));
    check(normal.mode == aw::RegistryPairingMode::normal, "PairingMode Normal carries state 4");

    aw::PbBridgeMessage tz;
    tz.kind = aw::PbBridgeKind::computed_time_zone;
    tz.text = "Europe/Belgrade";
    const auto tz_decoded = aw::decode_pbbridge(aw::PbBridgeKind::computed_time_zone, aw::encode_pbbridge(tz));
    check(tz_decoded.text == "Europe/Belgrade", "ComputedTimeZone round-trips the host time zone");

    aw::PbBridgeMessage permit;
    permit.kind = aw::PbBridgeKind::can_begin_activation;
    const auto permit_bytes = aw::encode_pbbridge(permit);
    check(permit_bytes.empty(), "the activation permit is an empty message");
    const auto permit_decoded = aw::decode_pbbridge(aw::PbBridgeKind::can_begin_activation, permit_bytes);
    check(permit_decoded.kind == aw::PbBridgeKind::can_begin_activation, "the permit decodes as canBeginActivation");

    check(static_cast<std::uint16_t>(aw::PbBridgeKind::can_begin_activation) == 11 &&
              static_cast<std::uint16_t>(aw::PbBridgeKind::computed_time_zone) == 111 &&
              static_cast<std::uint16_t>(aw::PbBridgeKind::proxy_activation) == 2,
          "the E2a kinds match the reference constants");
}

}  // namespace

int main() {
    test_full_nano_exchange();
    test_post_commit_messages();
    if (failures != 0) {
        std::cerr << failures << " failure(s)\n";
        return 1;
    }
    std::cout << "fakewatch nano ok\n";
    return 0;
}
