#include "aw/ids_envelope.hpp"
#include "aw/pbbridge.hpp"

#include <iostream>
#include <string>
#include <string_view>

namespace {
int failures = 0;

void check(bool value, std::string_view message) {
    if (!value) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

int hex_value(char value) {
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}

std::vector<std::uint8_t> hex(std::string_view text) {
    std::vector<std::uint8_t> out;
    int high = -1;
    for (char value : text) {
        if (value == ' ') continue;
        const int nibble = hex_value(value);
        if (nibble < 0) return {};
        if (high < 0) high = nibble;
        else {
            out.push_back(static_cast<std::uint8_t>((high << 4) | nibble));
            high = -1;
        }
    }
    return out;
}

const std::string kUuid = "00112233-4455-6677-8899-aabbccddeeff";

aw::IdsProtobufMessage sample(std::uint8_t flags, std::optional<std::string> topic, std::vector<std::uint8_t> payload,
                              std::uint16_t type, bool response) {
    aw::IdsProtobufMessage message;
    message.sequence = 0x11223344;
    message.stream_id = 7;
    message.flags = flags;
    message.message_uuid = kUuid;
    message.topic = std::move(topic);
    message.protobuf_type = type;
    message.response = response;
    message.payload = std::move(payload);
    return message;
}
}  // namespace

int main() {
    const auto wire = hex(
        "03 00 00 00 3e "
        "01 02 03 04 12 34 00 "
        "00 00 00 00 "
        "00 00 00 24 "
        "30 30 31 31 32 32 33 33 2d 34 34 35 35 2d 36 36 37 37 2d 38 38 39 39 2d 61 61 62 62 63 63 64 64 65 65 66 66 "
        "45 67 00 01 "
        "00 00 00 03 aa bb cc");
    aw::IdsProtobufMessage plain;
    plain.sequence = 0x01020304;
    plain.stream_id = 0x1234;
    plain.message_uuid = kUuid;
    plain.protobuf_type = 0x4567;
    plain.response = true;
    plain.payload = {0xaa, 0xbb, 0xcc};
    check(aw::encode_ids_protobuf(plain) == wire, "protobuf field order");
    const auto decoded = aw::decode_ids_protobuf(wire);
    check(decoded.protobuf_type == 0x4567 && decoded.response && decoded.payload == plain.payload, "decoded payload");
    check(!decoded.topic && !decoded.expiry_seconds && !decoded.peer_response_identifier, "optional fields stay empty");

    const auto native4 = hex(
        "030000006e11223344000715000000000000002430303131323233332d343435352d363637372d383839392d616162626363646465656666"
        "0000002f636f6d2e6170706c652e707269766174652e616c6c6f792e626c7565746f6f74687265676973747279636c6173736300040000"
        "00000000");
    const auto native5 = hex(
        "030000007611223344000715000000000000002430303131323233332d343435352d363637372d383839392d616162626363646465656666"
        "00000029636f6d2e6170706c652e707269766174652e616c6c6f792e626c7565746f6f74687265676973747279000500000000000e08ac"
        "021100000000000020401800");
    const auto flags = static_cast<std::uint8_t>(aw::kIdsFlagExpectsPeerResponse | aw::kIdsFlagWantsAppAck | aw::kIdsFlagHasTopic);
    const auto class_c = sample(flags, "com.apple.private.alloy.bluetoothregistryclassc", {}, 4, false);
    const auto registry = sample(flags, "com.apple.private.alloy.bluetoothregistry",
                                 hex("08ac021100000000000020401800"), 5, false);
    check(aw::encode_ids_protobuf(class_c) == native4, "native type 4");
    check(aw::encode_ids_protobuf(registry) == native5, "native type 5");
    check(aw::decode_ids_protobuf(native5).topic == registry.topic, "native topic");

    aw::PbBridgeMessage permit;
    permit.kind = aw::PbBridgeKind::can_begin_activation;
    auto wrapped = sample(aw::kIdsFlagHasTopic, std::string(aw::kPbBridgeService), aw::encode_pbbridge(permit),
                          static_cast<std::uint16_t>(permit.kind), false);
    const auto back = aw::decode_ids_protobuf(aw::encode_ids_protobuf(wrapped));
    const auto inner = aw::decode_pbbridge(static_cast<aw::PbBridgeKind>(back.protobuf_type), back.payload);
    check(back.topic == aw::kPbBridgeService && inner.kind == permit.kind, "PBBridge rides inside the envelope");

    plain.flags = aw::kIdsFlagHasTopic;
    bool rejected = false;
    try {
        const auto unused = aw::encode_ids_protobuf(plain);
        (void)unused;
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    check(rejected, "topic flag without a topic is rejected");

    bool short_frame = false;
    try {
        const auto unused = aw::decode_ids_protobuf(hex("03 00000001"));
        (void)unused;
    } catch (const std::invalid_argument&) {
        short_frame = true;
    }
    check(short_frame, "truncated frame is rejected");

    if (failures != 0) {
        std::cerr << failures << " failure(s)\n";
        return 1;
    }
    std::cout << "ids envelope ok\n";
    return 0;
}
