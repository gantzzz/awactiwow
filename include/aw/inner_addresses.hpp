#pragma once

#include "aw/setup_cursor.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <span>

namespace aw {

// The four private NetworkRelay inner IPv6 addresses under
// fd74:6572:6d6e:7573::/80. Class C keeps the Class D host suffix and
// changes prefix byte 9 from 0x0d to 0x0c.
struct InnerAddresses {
    std::array<std::uint8_t, 16> initiator_class_d{};
    std::array<std::uint8_t, 16> responder_class_d{};
    std::array<std::uint8_t, 16> initiator_class_c{};
    std::array<std::uint8_t, 16> responder_class_c{};
};

[[nodiscard]] InnerAddresses make_inner_addresses(std::span<const std::uint8_t, 16> initiator_class_d,
                                                  std::span<const std::uint8_t, 16> responder_class_d);

[[nodiscard]] InnerAddresses inner_addresses_from_authoritative(
    std::span<const std::uint8_t, 16> initiator_class_d, std::span<const std::uint8_t, 16> responder_class_d,
    std::span<const std::uint8_t, 16> initiator_class_c, std::span<const std::uint8_t, 16> responder_class_c);

// fill writes the next 6 host bytes. The two endpoints are retried until they differ.
[[nodiscard]] InnerAddresses generate_inner_addresses(
    const std::function<void(std::span<std::uint8_t, 6>)>& fill);

[[nodiscard]] std::array<std::uint8_t, 16> local_class_d(const InnerAddresses& addresses, RelayRole role);
[[nodiscard]] std::array<std::uint8_t, 16> remote_class_d(const InnerAddresses& addresses, RelayRole role);

}  // namespace aw
