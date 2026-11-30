#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace aw {

// Apple "timed" TMLSLink dictionaries exchanged on the Nano Class-D
// "timesync" topic. The Watch's timed daemon asks for the link state before
// (and during) the activation fetch; silence here parks the setup UI.
inline constexpr std::string_view kTimeSyncService = "com.apple.private.alloy.timesync";

enum class TimeSyncMessage : int {
    source_time_zone = 4,
    request_state = 6,
    request_ack = 7,
    convert_bt_time = 8,
    conversion_response = 9,
    current_device_time = 1,
    automatic_time = 12,
};

// Returns the kTMLSLinkMsgKey value of an incoming dictionary, or -1.
[[nodiscard]] int timesync_message_type(std::span<const std::uint8_t> payload);

// {automatic time enabled=true, msg=12}, {msg=7}, {msg=4, source, time zone}
// in that order (reference TimeSyncLinkCodec, verified 106/66/152 bytes).
[[nodiscard]] std::vector<std::vector<std::uint8_t>> timesync_request_state_replies(const std::string& time_zone);

// msg 9 (RTC conversion) followed by msg 1 (current device time) for a
// Watch kTMLSLinkMsgKey=8 sample. Throws when the sample is out of bounds.
[[nodiscard]] std::vector<std::vector<std::uint8_t>> timesync_clock_conversion_replies(
    std::span<const std::uint8_t> request, std::int64_t unix_millis, std::int64_t now_nanos);

}  // namespace aw
