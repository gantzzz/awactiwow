#include "aw/bplist.hpp"
#include "aw/timesync.hpp"

#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>

namespace {
int failures = 0;
void check(bool ok, std::string_view name) {
    if (!ok) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}

const aw::BplistValue* entry(const aw::BplistValue& root, std::string_view key) {
    for (const auto& item : root.dictionary) {
        if (item.key == key) return &item.value;
    }
    return nullptr;
}

std::int64_t integer_of(const aw::BplistValue& root, std::string_view key) {
    const auto* value = entry(root, key);
    if (value == nullptr || value->type != aw::BplistValue::Type::integer) return -1;
    return value->integer;
}

double real_of(const aw::BplistValue& root, std::string_view key) {
    const auto* value = entry(root, key);
    if (value == nullptr) return -1.0;
    if (value->type == aw::BplistValue::Type::real) return value->real;
    if (value->type == aw::BplistValue::Type::integer) return static_cast<double>(value->integer);
    return -1.0;
}

std::vector<std::uint8_t> request_dictionary(std::vector<aw::BplistValue::Entry> entries) {
    return aw::encode_bplist(aw::BplistValue::make_dictionary(std::move(entries)));
}
}  // namespace

int main() {
    const auto request_state = request_dictionary({{"kTMLSLinkMsgKey", aw::BplistValue::make_integer(6)}});
    check(aw::timesync_message_type(request_state) == 6, "the request-state message type is decoded");
    const std::vector<std::uint8_t> malformed{0x00, 0x01, 0x02};
    check(aw::timesync_message_type(malformed) == -1, "a malformed payload has no message type");

    // Live watchOS 23S303 answer set: msg 12, msg 7, msg 4 (106/66/152 bytes).
    const auto replies = aw::timesync_request_state_replies("Europe/Belgrade");
    check(replies.size() == 3, "request-state is answered with three dictionaries");
    if (replies.size() == 3) {
        const auto automatic = aw::decode_bplist(replies[0]);
        check(integer_of(automatic, "kTMLSLinkMsgKey") == 12, "msg 12 carries the automatic-time key");
        const auto* enabled = entry(automatic, "kTMLSLinkAutomaticTimeEnabledKey");
        check(enabled != nullptr && enabled->type == aw::BplistValue::Type::boolean && enabled->boolean,
              "automatic time is enabled");
        const auto acknowledgement = aw::decode_bplist(replies[1]);
        check(integer_of(acknowledgement, "kTMLSLinkMsgKey") == 7, "msg 7 is the request acknowledgement");
        const auto source = aw::decode_bplist(replies[2]);
        check(integer_of(source, "kTMLSLinkMsgKey") == 4, "msg 4 carries the source and time zone");
        const auto* name = entry(source, "kTMLSLinkSourceKey");
        check(name != nullptr && name->type == aw::BplistValue::Type::string && name->string == "TMLSSourceDevice",
              "the source is TMLSSourceDevice");
        const auto* zone = entry(source, "kTMLSLinkTimeZoneKey");
        check(zone != nullptr && zone->type == aw::BplistValue::Type::string && zone->string == "Europe/Belgrade",
              "the host time zone identifier is echoed");
        for (const auto& reply : replies) {
            check(reply.size() > 8 && std::string(reply.begin(), reply.begin() + 8) == "bplist00",
                  "every answer is a binary property list");
        }
    }

    // A Watch kTMLSLinkMsgKey=8 sample: 1.0 s of mach time, 7000.5 remote RTC,
    // 0.25 s of uncertainty. now = 2 s keeps the sample inside the 300 s window.
    const auto conversion_request = request_dictionary({
        {"kTMLSLinkMsgKey", aw::BplistValue::make_integer(8)},
        {"kTMLSLinkRemoteMachKey", aw::BplistValue::make_integer(1000000000LL)},
        {"kTMLSLinkRTCKey", aw::BplistValue::make_real(7000.5)},
        {"kTMLSLinkUncertaintyKey", aw::BplistValue::make_real(0.25)},
    });
    check(aw::timesync_message_type(conversion_request) == 8, "the Bluetooth-time conversion type is decoded");
    const auto conversion = aw::timesync_clock_conversion_replies(conversion_request, 1700000000000LL, 2000000000LL);
    check(conversion.size() == 2, "a conversion sample is answered with msg 9 and msg 1");
    if (conversion.size() == 2) {
        const auto round_trip = aw::decode_bplist(conversion[0]);
        check(integer_of(round_trip, "kTMLSLinkMsgKey") == 9, "msg 9 is the conversion response");
        check(real_of(round_trip, "kTMLSLinkRTCKey") == 1.0, "the local sample time is echoed back");
        check(real_of(round_trip, "kTMLSLinkRemoteRTCKey") == 7000.5, "the remote RTC is echoed back");
        check(real_of(round_trip, "kTMLSLinkUncertaintyKey") == 0.251, "the uncertainty gains 1 ms");
        const auto current = aw::decode_bplist(conversion[1]);
        check(integer_of(current, "kTMLSLinkMsgKey") == 1, "msg 1 is the current device time");
        check(real_of(current, "kTMLSLinkTimeKey") == 1700000000.0 - 978307200.0,
              "the current time uses the Apple reference epoch");
        const auto* source = entry(current, "kTMLSLinkSourceKey");
        check(source != nullptr && source->string == "TMLSSourceDevice", "the current time names its source");
    }

    bool rejected = false;
    try {
        (void)aw::timesync_clock_conversion_replies(conversion_request, 1700000000000LL, 4000000000000LL);
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    check(rejected, "a conversion sample older than 300 s is rejected");

    if (failures == 0) std::cout << "timesync ok\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
