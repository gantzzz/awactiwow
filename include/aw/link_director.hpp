#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace aw {

// watchOS 23S303 NRLinkDirectorMessage v2, carried in IKE notify C60E.
// Hello and the actually established BT_CL Scalable transport only.
inline constexpr int kLinkDirectorHello = 1;
inline constexpr int kLinkDirectorDeviceLinkState = 6;
inline constexpr std::uint8_t kLinkDirectorBluetoothScalable = 1;

inline constexpr std::size_t kLinkDirectorHeaderLength = 16;
inline constexpr std::size_t kLinkDirectorTlvHeaderLength = 3;

// Native sequence seed: boot epoch microseconds minus half of the
// continuous uptime in microseconds.
[[nodiscard]] std::uint64_t link_director_sequence_seed();

// Announcement: version 2, reserved, declared TLV length, zero, identifier,
// type, value length, value (one subtype byte for DeviceLinkState).
[[nodiscard]] std::vector<std::uint8_t> encode_link_director_message(std::uint64_t identifier, int type);

// Announcement with an explicit value for scripted experiments: any type
// from the recovered Watch type map, arbitrary value bytes.
[[nodiscard]] std::vector<std::uint8_t> encode_link_director_message_with_value(
    std::uint64_t identifier, int type, std::span<const std::uint8_t> value);

// Authenticates the fixed header and walks the TLV chain. Returns the
// log-safe description; identifier and value bytes are never included.
[[nodiscard]] std::string describe_link_director_message(std::span<const std::uint8_t> data);

}  // namespace aw
