#include "aw/ids_policy.hpp"

#include <array>
#include <cstddef>
#include <string>
#include <string_view>

#include "aw/nano_setup.hpp"

namespace aw {
namespace {

constexpr std::array<std::string_view, 8> kCriticalServiceSubstrings = {
    "pbbridge",
    "bluetoothregistry",
    "nano",
    "pairedsync",
    "timesync",
    "idscredentials",
    "activation",
    "accountssync",
};

constexpr std::size_t kPendingSduPressureThreshold = 4;
constexpr std::size_t kOutstandingFramePressureThreshold = 12;

}  // namespace

bool ids_ack_is_critical(std::string_view service, std::string_view utun_lane) {
    for (const std::string_view needle : kCriticalServiceSubstrings) {
        if (service.find(needle) != std::string_view::npos) {
            return true;
        }
    }
    const std::string lane_str(utun_lane);
    return nano_lane_is_class_c(lane_str) || nano_lane_is_class_d(lane_str);
}

bool ids_ack_defers_under_pressure(std::size_t pending_sdus, std::size_t outstanding_frames) {
    return pending_sdus >= kPendingSduPressureThreshold ||
           outstanding_frames >= kOutstandingFramePressureThreshold;
}

}  // namespace aw
