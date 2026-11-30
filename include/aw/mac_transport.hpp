#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace aw {

struct UsbBluetoothCandidate {
    std::uint16_t vendor = 0;
    std::uint16_t product = 0;
    std::string registry_path;
};

// Read-only look at Mac transports. The built-in controller is never claimed.
// USB entries are registry matches only: no device is opened or detached.
struct MacTransportReport {
    bool builtin_usable = false;
    std::string builtin_refusal;
    std::vector<UsbBluetoothCandidate> usb_candidates;
};

[[nodiscard]] MacTransportReport inspect_mac_transports();

}  // namespace aw
