#include "aw/nano_setup.hpp"

#include <array>
#include <cstdint>
#include <initializer_list>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "aw/ids_socket_pair_messages.hpp"
#include "aw/pbbridge.hpp"
#include "aw/nano_registry_data.hpp"
#include "aw/registry_class_d.hpp"
#include "aw/registry_properties.hpp"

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
        const auto unused = call();
        (void)unused;
        return false;
    } catch (const std::invalid_argument&) {
        return true;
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

std::vector<std::uint8_t> watch_snapshot_payload(bool pairing_capability, std::size_t extra_properties = 0) {
    aw::RegistrySnapshot snapshot;
    snapshot.complete = true;
    snapshot.properties.push_back({"productType", text_value("Watch7,18")});
    snapshot.properties.push_back({"modelNumber", text_value("A2986")});
    snapshot.properties.push_back({"chipID", int64_value(0x8302, true)});
    std::vector<std::string> capabilities{"0b75afac-6373-41d2-a4f3-d4c1e9295a07",
                                          "36a0eb23-6cf0-4b3a-9d34-2a2ba34d1c31"};
    if (!pairing_capability) capabilities.erase(capabilities.begin());
    snapshot.properties.push_back({"capabilities", aw::make_uuid_set(capabilities)});
    snapshot.properties.push_back({"preferredLanguages", int64_value(0, false)});
    snapshot.properties.push_back({"currentUserLocale", text_value("en_US")});
    for (std::size_t index = 0; index < extra_properties; ++index) {
        snapshot.properties.push_back({"Extra" + std::to_string(index), int64_value(static_cast<std::int64_t>(index), false)});
    }
    return aw::encode_registry_snapshot(snapshot);
}

aw::IdsAppMessage watch_snapshot_message(std::span<const std::uint8_t> payload) {
    aw::IdsAppMessage message;
    message.kind = aw::IdsAppMessageKind::Protobuf;
    message.protobuf_type = aw::kRegistryPropertiesChanged;
    message.sequence = 7;
    message.stream_id = 1;
    message.flags = aw::kIdsAppFlagHasTopic;
    message.message_uuid = "11111111-2222-3333-4444-555555555555";
    message.topic = std::string(aw::kNanoClassCTopic);
    message.payload.assign(payload.begin(), payload.end());
    return message;
}

void test_uuid_set() {
    const auto value = aw::make_uuid_set({"0B75AFAC-6373-41D2-A4F3-D4C1E9295A07",
                                          "36a0eb23-6cf0-4b3a-9d34-2a2ba34d1c31"});
    check(value.has_is_set && value.is_set, "the UUID set carries the explicit set flag");
    check(value.array_values.size() == 2, "two UUID children");
    check(value.array_values[0].uuid_value.has_value(), "children are UUID values");
    const auto decoded = aw::decode_uuid_set(value);
    check(decoded.has_value() && decoded->size() == 2, "the UUID set decodes");
    check(decoded->count("0b75afac-6373-41d2-a4f3-d4c1e9295a07") == 1,
          "decoded UUIDs are canonical lowercase");
    check(rejected([] { return aw::make_uuid_set({"not-a-uuid"}); }), "non-UUID entries are rejected");
    check(rejected([] {
              return aw::make_uuid_set({"0b75afac-6373-41d2-a4f3-d4c1e9295a07",
                                        "0b75afac-6373-41d2-a4f3-d4c1e9295a07"});
          }),
          "duplicate UUIDs are rejected");
    aw::RegistryPropertyValue plain;
    plain.array_values.push_back({});
    check(!aw::decode_uuid_set(plain).has_value(), "a set without the explicit flag does not decode");
    check(!aw::decode_uuid_set({}).has_value(), "an empty value does not decode as a UUID set");
}

void test_capability_table() {
    check(aw::kPhoneCapabilityUuidCount == 345, "the capability table carries 345 UUIDs");
    check(aw::kPhonePropertyNameCount == 60, "the phone snapshot carries 60 slots");
    std::vector<std::string> uuids;
    for (std::size_t index = 0; index < aw::kPhoneCapabilityUuidCount; ++index) {
        uuids.emplace_back(aw::kPhoneCapabilityUuidStrings[index]);
    }
    const auto decoded = aw::decode_uuid_set(aw::make_uuid_set(uuids));
    check(decoded.has_value() && decoded->size() == 345, "the 345-UUID set round-trips");
    check(decoded->count(std::string(aw::kNanoPairingSessionCapability)) == 1,
          "the pairing-session capability is present");
}

void test_phone_snapshot() {
    const std::uint64_t unix_ms = 1794591552731ULL;
    const auto payload = aw::encode_phone_full_snapshot(kPhoneAddress, unix_ms);
    const auto snapshot = aw::decode_registry_snapshot(payload);
    check(snapshot.complete, "the phone snapshot marks the full set");
    check(snapshot.properties.size() == 60, "the phone snapshot lists 60 slots");
    std::size_t populated = 0;
    const aw::RegistryProperty* bluetooth = nullptr;
    const aw::RegistryProperty* capabilities = nullptr;
    const aw::RegistryProperty* product = nullptr;
    for (const auto& property : snapshot.properties) {
        if (property.value) ++populated;
        if (property.name == "bluetoothMACAddress") bluetooth = &property;
        if (property.name == "capabilities") capabilities = &property;
        if (property.name == "productType") product = &property;
    }
    check(populated == 23, "23 slots carry values, the rest stay absent");
    check(bluetooth != nullptr && bluetooth->value && bluetooth->value->data_value.has_value(),
          "the Bluetooth address is a data value");
    check(bluetooth->value->data_value->size() == 6 &&
              (*bluetooth->value->data_value)[5] == kPhoneAddress[5],
          "the Bluetooth address bytes match");
    check(product != nullptr && product->value && product->value->string_value == "iPhone18,1",
          "the phone productType is iPhone18,1");
    check(capabilities != nullptr && capabilities->value, "capabilities value present");
    const auto decoded = aw::decode_uuid_set(*capabilities->value);
    check(decoded.has_value() && decoded->size() == 345, "the phone capabilities decode to 345 UUIDs");
    check(snapshot.born_on.has_value(), "bornOn present");
    const double expected = static_cast<double>(unix_ms) / 1000.0 - 978307200.0;
    check(snapshot.born_on.has_value() && std::abs(*snapshot.born_on - expected) < 1e-6,
          "bornOn follows the Apple reference epoch");

    const auto response = aw::encode_phone_property_response(kPhoneAddress);
    const auto response_properties = aw::decode_registry_property_response(response);
    check(response_properties.size() == 60, "the type-4 response carries the same MiniStore slots");
}

void test_snapshot_wire_roundtrip() {
    const auto payload = aw::encode_phone_full_snapshot(kPhoneAddress, 1794591552731ULL);
    aw::IdsAppMessage message;
    message.kind = aw::IdsAppMessageKind::Protobuf;
    message.protobuf_type = aw::kRegistryPropertiesChanged;
    message.sequence = 3;
    message.stream_id = 1;
    message.flags = aw::kIdsAppFlagHasTopic;
    message.message_uuid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEFFFF0001";
    message.topic = std::string(aw::kNanoClassCTopic);
    message.payload = payload;
    const auto frame = aw::encode_ids_app_message(message);
    check(frame.size() > aw::kIdsAppFragmentFrameLimit,
          "the phone snapshot frame exceeds the single-frame limit and needs fragmentation");

    const auto parts = aw::fragment_ids_frame(11, frame);
    check(parts.size() >= 2, "the snapshot splits into at least two fragments");
    aw::IdsSocketPairFragmentReassembler reassembler;
    std::optional<aw::IdsAppMessage> assembled;
    for (const auto& part : parts) {
        aw::IdsSocketPairFrame parsed;
        parsed.command = part[0];
        parsed.body.assign(part.begin() + aw::kIdsSocketPairHeaderLength, part.end());
        const auto decoded = aw::decode_ids_app_message(parsed);
        check(decoded.kind == aw::IdsAppMessageKind::Fragment, "each fragment decodes");
        assembled = reassembler.accept(decoded);
    }
    check(assembled.has_value(), "the fragments reassemble");
    check(assembled->topic == aw::kNanoClassCTopic && assembled->protobuf_type == 2,
          "the reassembled message keeps the topic and type");
    const auto snapshot = aw::decode_registry_snapshot(assembled->payload);
    check(snapshot.properties.size() == 60, "the reassembled payload decodes to the full snapshot");
}

void test_compat_request_wire() {
    const auto request = aw::pairing_mode_runtime(aw::RegistryPairingMode::check, 25);
    check(request.mode == aw::RegistryPairingMode::check && request.watch_protocol == 25 &&
              request.phone_protocol_max == 26 && request.phone_protocol_min == 25,
          "the Check carries the runtime watch pairing version");
    const auto encoded = aw::encode_pairing_mode_request(request);
    const auto decoded = aw::decode_pairing_mode_request(encoded);
    check(decoded.mode == aw::RegistryPairingMode::check && decoded.watch_protocol == 25,
          "the Check request round-trips");
    check(rejected([] { return aw::pairing_mode_runtime(aw::RegistryPairingMode::check, 24); }),
          "an out-of-range watch pairing version is rejected");
}

void test_initial_setup_machine() {
    aw::NanoInitialSetup setup;
    const auto start = setup.start(25);
    check(start.size() == 1 && start[0].type == aw::NanoSetupAction::Type::send_compat_check &&
              start[0].compat_state == aw::kNanoCompatCheck && start[0].watch_pairing_version == 25,
          "start emits the Class-D compatibility Check");
    check(setup.start(25).empty(), "a repeated start emits nothing");

    check(setup.on_ack("idstest/localdelivery/UTunDelivery-Default-Urgent-C", 7).empty(),
          "an ACK on the wrong lane does not advance");
    setup.note_sent(aw::NanoSetupAction::Type::send_compat_check, 7);
    const auto after_check =
        setup.on_ack("idstest/localdelivery/UTunDelivery-Default-Urgent-D", 7);
    check(after_check.size() == 1 && after_check[0].type == aw::NanoSetupAction::Type::send_phone_snapshot,
          "the Check ACK releases the phone snapshot");
    check(setup.on_ack("idstest/localdelivery/UTunDelivery-Default-Urgent-D", 7).empty(),
          "a duplicate Check ACK emits nothing");
    setup.note_sent(aw::NanoSetupAction::Type::send_phone_snapshot, 8);
    const auto after_snapshot =
        setup.on_ack("idstest/localdelivery/UTunDelivery-Default-Urgent-C", 8);
    check(after_snapshot.size() == 1 &&
              after_snapshot[0].type == aw::NanoSetupAction::Type::send_property_request,
          "the snapshot ACK releases the type-4 property request");

    const auto payload = watch_snapshot_payload(true, 3);
    const auto message = watch_snapshot_message(payload);
    const auto after_watch = setup.on_message("idstest/localdelivery/UTunDelivery-Default-Urgent-C", message);
    check(after_watch.size() == 2, "the Watch dump emits Configure and completion");
    check(after_watch[0].type == aw::NanoSetupAction::Type::send_compat_check &&
              after_watch[0].compat_state == aw::kNanoCompatConfigure &&
              after_watch[0].watch_pairing_version == 25,
          "Configure carries state 3 and the runtime version");
    check(after_watch[1].type == aw::NanoSetupAction::Type::transport_complete,
          "the transport completes after identity validation");
    check(setup.transport_complete() && setup.identity_validated() && !setup.rejected(),
          "the machine reaches PAIRING_TRANSPORT_COMPLETE");
    const auto& identity = setup.identity();
    check(identity.product_type == "Watch7,18" && identity.model_number == "A2986" &&
              identity.has_chip_id && identity.chip_id == 0x8302 && identity.capability_count == 2 &&
              identity.pairing_session_capability && identity.has_preferred_languages &&
              identity.has_current_user_locale,
          "the validated identity carries the Watch facts");
    check(setup.watch_property_count() == 9, "the Watch dump property count is recorded");
    check(setup.on_message("idstest/localdelivery/UTunDelivery-Default-Urgent-C", message).empty(),
          "a repeated dump emits nothing");

    aw::IdsAppMessage request;
    request.kind = aw::IdsAppMessageKind::Protobuf;
    request.protobuf_type = aw::kRegistryPropertyRequest;
    request.message_uuid = "99999999-8888-7777-6666-555555555555";
    request.topic = std::string(aw::kNanoClassCTopic);
    const auto response_actions = setup.on_message("idstest/localdelivery/UTunDelivery-Default-Urgent-C", request);
    check(response_actions.size() == 1 &&
              response_actions[0].type == aw::NanoSetupAction::Type::send_phone_response &&
              response_actions[0].response_identifier == request.message_uuid,
          "a Watch type-4 request is answered by a property response echoing its identifier");
}

void test_rejection_and_prefix() {
    aw::NanoInitialSetup setup;
    static_cast<void>(setup.start(25));
    const auto rejected_payload = watch_snapshot_payload(false, 1);
    check(setup.on_message("idstest/localdelivery/UTunDelivery-Default-Urgent-C",
                           watch_snapshot_message(rejected_payload))
              .empty(),
          "a snapshot without the pairing-session capability emits nothing");
    check(setup.rejected() && !setup.identity_validated() &&
              setup.rejection_reason().find("pairing-session capability") != std::string::npos,
          "the rejection reason is recorded");

    aw::NanoInitialSetup prefixed;
    static_cast<void>(prefixed.start(25));
    std::vector<std::uint8_t> with_prefix{0x00, 0x00};
    const auto payload = watch_snapshot_payload(true, 2);
    with_prefix.insert(with_prefix.end(), payload.begin(), payload.end());
    auto message = watch_snapshot_message(with_prefix);
    message.kind = aw::IdsAppMessageKind::Data;
    const auto actions = prefixed.on_message("idstest/localdelivery/UTunDelivery-Default-Urgent-C", message);
    check(actions.size() == 2 && prefixed.identity_validated(),
          "a two-byte-prefixed Data dump still decodes (reference prefix tolerance)");

    // Regression: unrecognized/empty NanoRegistry frames must be ignored without poisoning setup.
    aw::NanoInitialSetup tolerant;
    static_cast<void>(tolerant.start(25));
    aw::IdsAppMessage garbage;
    garbage.kind = aw::IdsAppMessageKind::Data;
    garbage.topic = std::string(aw::kNanoClassCTopic);
    garbage.payload = {0xff, 0xfe, 0xfd, 0x00};
    check(tolerant.on_message("idstest/localdelivery/UTunDelivery-Default-Urgent-C", garbage).empty(),
          "unrecognized Data payload produces no actions");
    check(!tolerant.rejected(), "unrecognized Data payload does not poison NanoInitialSetup");

    aw::IdsAppMessage empty_resp;
    empty_resp.kind = aw::IdsAppMessageKind::Protobuf;
    empty_resp.protobuf_type = aw::kRegistryPropertyRequest;
    empty_resp.protobuf_response = true;
    empty_resp.topic = std::string(aw::kNanoClassCTopic);
    check(tolerant.on_message("idstest/localdelivery/UTunDelivery-Default-Urgent-C", empty_resp).empty(),
          "empty property response produces no actions");
    check(!tolerant.rejected(), "empty property response does not poison NanoInitialSetup");

    const auto recovery = tolerant.on_message("idstest/localdelivery/UTunDelivery-Default-Urgent-C",
                                              watch_snapshot_message(watch_snapshot_payload(true, 0)));
    check(recovery.size() == 2 && tolerant.identity_validated() && tolerant.transport_complete() &&
              !tolerant.rejected(),
          "subsequent valid Watch snapshot completes setup after ignored frames");

    // Regression: raw big-endian data_value chipID folds into 64-bit integer even with high bit set or >8 bytes.
    auto make_chip_data_snapshot = [](std::vector<std::uint8_t> chip_bytes) {
        aw::RegistrySnapshot snap;
        snap.complete = true;
        snap.properties.push_back({"productType", text_value("Watch7,18")});
        snap.properties.push_back({"modelNumber", text_value("A2986")});
        aw::RegistryPropertyValue chip_val;
        chip_val.data_value = std::move(chip_bytes);
        snap.properties.push_back({"chipID", std::move(chip_val)});
        snap.properties.push_back(
            {"capabilities", aw::make_uuid_set({"0b75afac-6373-41d2-a4f3-d4c1e9295a07"})});
        return aw::encode_registry_snapshot(snap);
    };
    {
        aw::NanoInitialSetup high_bit;
        static_cast<void>(high_bit.start(25));
        const auto act = high_bit.on_message(
            "idstest/localdelivery/UTunDelivery-Default-Urgent-C",
            watch_snapshot_message(make_chip_data_snapshot({0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x83, 0x02})));
        check(act.size() == 2 && high_bit.identity_validated() &&
                  high_bit.identity().chip_id == static_cast<std::int64_t>(0x8000000000008302ULL),
              "8-byte chipID data_value with high bit set validates");
    }
    {
        aw::NanoInitialSetup wide;
        static_cast<void>(wide.start(25));
        const auto act = wide.on_message(
            "idstest/localdelivery/UTunDelivery-Default-Urgent-C",
            watch_snapshot_message(
                make_chip_data_snapshot({0x12, 0x34, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x83, 0x02})));
        check(act.size() == 2 && wide.identity_validated() && wide.identity().chip_id == 0x8302,
              ">8-byte chipID data_value folds into 64-bit integer");
    }
}

// Live 2026-11-16 17:24: the Watch reports activation success and the phone
// must NOT re-publish its Class-C snapshot in the middle of the activation
// exchange. A late Configure (Class-D PairingMode state=3) used to arm a fresh
// check sequence and mint a second snapshot (the Watch drops a permit that
// crosses it). After transport completion the machine must stay silent.
void test_no_snapshot_after_transport_complete() {
    aw::NanoInitialSetup setup;
    static_cast<void>(setup.start(25));
    setup.note_sent(aw::NanoSetupAction::Type::send_compat_check, 1);
    const auto after_check = setup.on_ack("idstest/localdelivery/UTunDelivery-Default-Urgent-D", 1);
    check(after_check.size() == 1 && after_check[0].type == aw::NanoSetupAction::Type::send_phone_snapshot,
          "the Check ACK releases the snapshot");
    setup.note_sent(aw::NanoSetupAction::Type::send_phone_snapshot, 2);
    static_cast<void>(setup.on_ack("idstest/localdelivery/UTunDelivery-Default-Urgent-C", 2));

    const auto payload = watch_snapshot_payload(true, 2);
    const auto message = watch_snapshot_message(payload);
    const auto actions = setup.on_message("idstest/localdelivery/UTunDelivery-Default-Urgent-C", message);
    check(actions.size() == 2 && actions[1].type == aw::NanoSetupAction::Type::transport_complete,
          "the Watch dump completes the transport");
    check(setup.transport_complete(), "the transport is complete");

    // A late Configure arrives while the activation exchange is running.
    setup.note_sent(aw::NanoSetupAction::Type::send_compat_check, 9);
    check(setup.on_ack("idstest/localdelivery/UTunDelivery-Default-Urgent-D", 9).empty(),
          "a late Configure never re-arms a snapshot after transport completion");
    check(setup.on_snapshot_ack_timeout().empty(),
          "no snapshot fallback fires after transport completion");

    // PBBridge shares the Class-C lane and must never be decoded as a registry
    // dump (live 16:03: type 3/11/20 frames were fed to the nano decoder).
    check(!aw::nano_topic_is_registry(std::string(aw::kPbBridgeService)),
          "the PBBridge service is not a NanoRegistry topic");
}

void test_allocator_and_lane_helpers() {
    aw::IdsAppMessageAllocator allocator;
    const auto first = allocator.next_message();
    const auto second = allocator.next_message();
    check(first.sequence == 0 && second.sequence == 1, "the shared sequence counter starts at zero");
    check(aw::is_canonical_uuid(first.message_uuid) && first.message_uuid != second.message_uuid,
          "each message carries a fresh canonical UUID");
    check(first.peer_response_identifier.empty(), "regular messages carry no peer-response identifier");
    const auto ack = allocator.next_app_ack_for_identifier("11111111-2222-3333-4444-555555555555");
    check(ack.sequence == 2 && ack.peer_response_identifier == "11111111-2222-3333-4444-555555555555",
          "the AppAck allocator shares the same counter");
    check(!aw::nano_lane_is_class_c("idstest/localdelivery/UTunDelivery-Default-Urgent-D"),
          "the Urgent-D lane is not class C");
    check(aw::nano_lane_is_class_d("idstest/localdelivery/UTunDelivery-Default-Urgent-D"),
          "the Urgent-D lane is class D");
    check(aw::nano_topic_is_registry(std::string(aw::kNanoClassCTopic)) &&
              !aw::nano_topic_is_registry("com.apple.private.alloy.pbbridge"),
          "registry topics are recognized");
}

void test_snapshot_ack_fallback() {
    aw::NanoInitialSetup fallback;
    static_cast<void>(fallback.start(25));
    fallback.note_sent(aw::NanoSetupAction::Type::send_compat_check, 5);
    check(fallback.on_ack("idstest/localdelivery/UTunDelivery-Default-Urgent-D", 5).size() == 1,
          "the fallback scenario reaches the snapshot");
    fallback.note_sent(aw::NanoSetupAction::Type::send_phone_snapshot, 6);
    const auto forced = fallback.on_snapshot_ack_timeout();
    check(forced.size() == 1 && forced[0].type == aw::NanoSetupAction::Type::send_property_request,
          "a quiet snapshot ACK still leaves the type-4 poll");
    check(fallback.on_snapshot_ack_timeout().empty(), "the fallback fires once");
    check(fallback.on_ack("idstest/localdelivery/UTunDelivery-Default-Urgent-C", 6).empty(),
          "a late snapshot ACK adds no duplicate poll");

    aw::NanoInitialSetup normal;
    static_cast<void>(normal.start(25));
    normal.note_sent(aw::NanoSetupAction::Type::send_compat_check, 7);
    static_cast<void>(normal.on_ack("idstest/localdelivery/UTunDelivery-Default-Urgent-D", 7));
    normal.note_sent(aw::NanoSetupAction::Type::send_phone_snapshot, 8);
    check(normal.on_ack("idstest/localdelivery/UTunDelivery-Default-Urgent-C", 8).size() == 1,
          "the acknowledged snapshot releases the poll");
    check(normal.on_snapshot_ack_timeout().empty(), "an acknowledged snapshot needs no fallback");
}

}  // namespace

int main() {
    test_uuid_set();
    test_capability_table();
    test_phone_snapshot();
    test_snapshot_wire_roundtrip();
    test_compat_request_wire();
    test_initial_setup_machine();
    test_rejection_and_prefix();
    test_snapshot_ack_fallback();
    test_no_snapshot_after_transport_complete();
    test_allocator_and_lane_helpers();
    if (failures != 0) {
        std::cerr << failures << " failure(s)\n";
        return 1;
    }
    std::cout << "nano setup ok\n";
    return 0;
}
