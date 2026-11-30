#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>

namespace aw {

// Public metadata only. A recognized advertisement is not proof of ownership,
// compatibility, pairing, or successful activation.
struct SetupAdvertisement {
    std::uint8_t pairing_strategy;
    std::uint8_t pairing_version;
    std::uint8_t product_major;
    std::uint8_t product_minor;
    std::array<std::uint16_t, 3> system_version;

    [[nodiscard]] std::string product_type() const;
};

// Input is service data after the 16-bit FE25 UUID (as exposed by BlueZ and
// CoreBluetooth), not a complete raw HCI advertising packet.
[[nodiscard]] std::optional<SetupAdvertisement> parse_setup_advertisement(
    std::span<const std::uint8_t> service_data);

}  // namespace aw
