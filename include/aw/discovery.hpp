#pragma once

#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

namespace aw {

struct DiscoveredDevice {
    std::string id;
    std::string name;
    int rssi = 0;
    bool has_rssi = false;
    bool has_setup_beacon = false;
    std::vector<std::uint8_t> setup_data;
};

// Only called on explicit request. It must not connect or change device pairing.
// Throws std::runtime_error on platform errors or an invalid timeout.
std::vector<DiscoveredDevice> scan_for_devices(std::chrono::milliseconds timeout);

}  // namespace aw
