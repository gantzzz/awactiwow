#include "aw/timesync.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <limits>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "aw/bplist.hpp"

namespace aw {
namespace {

constexpr std::size_t kMaxTimeZoneBytes = 128;
constexpr std::int64_t kMaxSampleAgeNanos = 300000000000LL;  // 300 seconds
constexpr double kMaxUncertaintySeconds = 60.0;
constexpr double kAppleReferenceEpochUnixSeconds = 978307200.0;  // 2001-01-01T00:00:00Z

[[nodiscard]] const BplistValue* find_dict_value(const BplistValue& dict, std::string_view key) noexcept {
    if (dict.type != BplistValue::Type::dictionary) {
        return nullptr;
    }
    for (const auto& entry : dict.dictionary) {
        if (entry.key == key) {
            return &entry.value;
        }
    }
    return nullptr;
}

[[nodiscard]] std::vector<std::uint8_t> encode_sorted_dict(std::vector<BplistValue::Entry> entries) {
    std::sort(entries.begin(), entries.end(),
              [](const BplistValue::Entry& a, const BplistValue::Entry& b) { return a.key < b.key; });
    return encode_bplist(BplistValue::make_dictionary(std::move(entries)));
}

[[nodiscard]] std::int64_t require_integer(const BplistValue& dict, std::string_view key) {
    const BplistValue* val = find_dict_value(dict, key);
    if (val == nullptr) {
        throw std::invalid_argument(std::string("timesync: missing key ") + std::string(key));
    }
    if (val->type == BplistValue::Type::integer) {
        return val->integer;
    }
    throw std::invalid_argument(std::string("timesync: expected integer for ") + std::string(key));
}

[[nodiscard]] double require_real(const BplistValue& dict, std::string_view key) {
    const BplistValue* val = find_dict_value(dict, key);
    if (val == nullptr) {
        throw std::invalid_argument(std::string("timesync: missing key ") + std::string(key));
    }
    if (val->type == BplistValue::Type::real) {
        return val->real;
    }
    if (val->type == BplistValue::Type::integer) {
        return static_cast<double>(val->integer);
    }
    throw std::invalid_argument(std::string("timesync: expected real for ") + std::string(key));
}

}  // namespace

int timesync_message_type(std::span<const std::uint8_t> payload) {
    if (payload.empty()) {
        return -1;
    }
    try {
        const BplistValue root = decode_bplist(payload);
        const BplistValue* msg = find_dict_value(root, "kTMLSLinkMsgKey");
        if (msg == nullptr) {
            return -1;
        }
        if (msg->type == BplistValue::Type::integer) {
            if (msg->integer < std::numeric_limits<int>::min() ||
                msg->integer > std::numeric_limits<int>::max()) {
                return -1;
            }
            return static_cast<int>(msg->integer);
        }
        if (msg->type == BplistValue::Type::real) {
            if (!std::isfinite(msg->real) ||
                msg->real < static_cast<double>(std::numeric_limits<int>::min()) ||
                msg->real > static_cast<double>(std::numeric_limits<int>::max())) {
                return -1;
            }
            return static_cast<int>(msg->real);
        }
        return -1;
    } catch (...) {
        return -1;
    }
}

std::vector<std::vector<std::uint8_t>> timesync_request_state_replies(const std::string& time_zone) {
    if (time_zone.empty() || time_zone.size() > kMaxTimeZoneBytes) {
        throw std::invalid_argument("timesync: time_zone must be 1..128 bytes");
    }

    std::vector<std::vector<std::uint8_t>> replies;
    replies.reserve(3);

    replies.push_back(encode_sorted_dict({
        {"kTMLSLinkAutomaticTimeEnabledKey", BplistValue::make_boolean(true)},
        {"kTMLSLinkMsgKey", BplistValue::make_integer(static_cast<std::int64_t>(TimeSyncMessage::automatic_time))},
    }));

    replies.push_back(encode_sorted_dict({
        {"kTMLSLinkMsgKey", BplistValue::make_integer(static_cast<std::int64_t>(TimeSyncMessage::request_ack))},
    }));

    replies.push_back(encode_sorted_dict({
        {"kTMLSLinkMsgKey", BplistValue::make_integer(static_cast<std::int64_t>(TimeSyncMessage::source_time_zone))},
        {"kTMLSLinkSourceKey", BplistValue::make_string("TMLSSourceDevice")},
        {"kTMLSLinkTimeZoneKey", BplistValue::make_string(time_zone)},
    }));

    return replies;
}

std::vector<std::vector<std::uint8_t>> timesync_clock_conversion_replies(
    std::span<const std::uint8_t> request, std::int64_t unix_millis, std::int64_t now_nanos) {
    BplistValue root;
    try {
        root = decode_bplist(request);
    } catch (const std::invalid_argument&) {
        throw;
    } catch (const std::exception& ex) {
        throw std::invalid_argument(ex.what());
    }

    if (root.type != BplistValue::Type::dictionary) {
        throw std::invalid_argument("timesync: request root must be a dictionary");
    }

    const BplistValue* msg = find_dict_value(root, "kTMLSLinkMsgKey");
    if (msg == nullptr || msg->type != BplistValue::Type::integer ||
        msg->integer != static_cast<std::int64_t>(TimeSyncMessage::convert_bt_time)) {
        throw std::invalid_argument("timesync: expected kTMLSLinkMsgKey == 8");
    }

    const std::int64_t sample_nanos = require_integer(root, "kTMLSLinkRemoteMachKey");
    const double remote_rtc = require_real(root, "kTMLSLinkRTCKey");
    const double error = require_real(root, "kTMLSLinkUncertaintyKey");

    if (sample_nanos <= 0 || sample_nanos > now_nanos) {
        throw std::invalid_argument("timesync: RemoteMachKey sample timestamp out of range");
    }
    if (now_nanos - sample_nanos > kMaxSampleAgeNanos) {
        throw std::invalid_argument("timesync: RemoteMachKey sample older than 300s");
    }
    if (!std::isfinite(remote_rtc) || remote_rtc <= 0.0) {
        throw std::invalid_argument("timesync: invalid kTMLSLinkRTCKey");
    }
    if (!std::isfinite(error) || error < 0.0 || error > kMaxUncertaintySeconds) {
        throw std::invalid_argument("timesync: kTMLSLinkUncertaintyKey out of range 0..60s");
    }

    std::vector<std::vector<std::uint8_t>> replies;
    replies.reserve(2);

    replies.push_back(encode_sorted_dict({
        {"kTMLSLinkMsgKey", BplistValue::make_integer(static_cast<std::int64_t>(TimeSyncMessage::conversion_response))},
        {"kTMLSLinkRTCKey", BplistValue::make_real(static_cast<double>(sample_nanos) / 1e9)},
        {"kTMLSLinkRemoteRTCKey", BplistValue::make_real(remote_rtc)},
        {"kTMLSLinkUncertaintyKey", BplistValue::make_real(error + 0.001)},
    }));

    replies.push_back(encode_sorted_dict({
        {"kTMLSLinkMsgKey", BplistValue::make_integer(static_cast<std::int64_t>(TimeSyncMessage::current_device_time))},
        {"kTMLSLinkRTCKey", BplistValue::make_real(static_cast<double>(now_nanos) / 1e9)},
        {"kTMLSLinkReliableKey", BplistValue::make_boolean(false)},
        {"kTMLSLinkSourceKey", BplistValue::make_string("TMLSSourceDevice")},
        {"kTMLSLinkTimeKey",
         BplistValue::make_real(static_cast<double>(unix_millis) / 1000.0 - kAppleReferenceEpochUnixSeconds)},
        {"kTMLSLinkUncertaintyKey", BplistValue::make_real(0.1)},
    }));

    return replies;
}

}  // namespace aw
