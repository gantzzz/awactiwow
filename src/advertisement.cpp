#include "aw/advertisement.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>

namespace aw {
namespace {

constexpr std::uint8_t kSetupBeaconSubtype = 0x06U;
constexpr std::uint8_t kSubtypeMask = 0x7FU;
constexpr std::uint8_t kExplicitLengthFlag = 0x80U;
constexpr std::uint8_t kExplicitLengthMask = 0x1FU;
constexpr std::size_t kMinSetupPayloadBytes = 12U;
constexpr std::uint8_t kHeaderSignatureMask = 0xE0U;
constexpr std::uint8_t kHeaderSignatureValue = 0x20U;
constexpr std::uint8_t kRequiredPairingStrategy = 4U;

std::optional<std::span<const std::uint8_t>> extract_beacon_payload(
    std::span<const std::uint8_t> service_data) noexcept {
    if (service_data.empty()) {
        return std::nullopt;
    }

    const std::uint8_t header = service_data[0];
    if ((header & kSubtypeMask) != kSetupBeaconSubtype) {
        return std::nullopt;
    }

    if ((header & kExplicitLengthFlag) == 0U) {
        return service_data.subspan(1U);
    }

    if (service_data.size() < 2U) {
        return std::nullopt;
    }

    const std::size_t declared_length = static_cast<std::size_t>(service_data[1] & kExplicitLengthMask);
    if (declared_length > service_data.size() - 2U) {
        return std::nullopt;
    }

    return service_data.subspan(2U, declared_length);
}

std::uint32_t unpack_system_version(std::span<const std::uint8_t> payload) noexcept {
    return (static_cast<std::uint32_t>(payload[7] & 0x07U) << 29U) |
           (static_cast<std::uint32_t>(payload[8]) << 21U) |
           (static_cast<std::uint32_t>(payload[9]) << 13U) |
           (static_cast<std::uint32_t>(payload[10]) << 5U) |
           static_cast<std::uint32_t>(payload[11] >> 3U);
}

}  // namespace

std::string SetupAdvertisement::product_type() const {
    return "Watch" + std::to_string(product_major) + "," + std::to_string(product_minor);
}

std::optional<SetupAdvertisement> parse_setup_advertisement(
    std::span<const std::uint8_t> service_data) {
    const auto payload_opt = extract_beacon_payload(service_data);
    if (!payload_opt.has_value()) {
        return std::nullopt;
    }

    const auto payload = *payload_opt;
    if (payload.size() < kMinSetupPayloadBytes) {
        return std::nullopt;
    }

    if ((payload[0] & kHeaderSignatureMask) != kHeaderSignatureValue) {
        return std::nullopt;
    }

    if ((payload[11] & 0x07U) != 0U) {
        return std::nullopt;
    }

    const std::uint8_t pairing_strategy = static_cast<std::uint8_t>(payload[1] >> 5U);
    if (pairing_strategy != kRequiredPairingStrategy) {
        return std::nullopt;
    }

    const std::uint8_t pairing_version = static_cast<std::uint8_t>(payload[5] >> 2U);
    const std::uint8_t product_major =
        static_cast<std::uint8_t>(((payload[5] & 0x03U) << 5U) | (payload[6] >> 3U));
    if (product_major == 0U) {
        return std::nullopt;
    }

    const std::uint8_t product_minor =
        static_cast<std::uint8_t>(((payload[6] & 0x07U) << 4U) | (payload[7] >> 4U));

    const std::uint32_t encoded_version = unpack_system_version(payload);

    SetupAdvertisement result{};
    result.pairing_strategy = pairing_strategy;
    result.pairing_version = pairing_version;
    result.product_major = product_major;
    result.product_minor = product_minor;
    result.system_version = {
        static_cast<std::uint16_t>((encoded_version >> 16U) & 0xFFFFU),
        static_cast<std::uint16_t>((encoded_version >> 8U) & 0xFFU),
        static_cast<std::uint16_t>(encoded_version & 0xFFU),
    };
    return result;
}

}  // namespace aw
