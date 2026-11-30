#include "aw/inner_addresses.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <stdexcept>

namespace aw {
namespace {

constexpr std::array<std::uint8_t, 10> kClassDPrefix = {
    0xfd, 0x74, 0x65, 0x72, 0x6d, 0x6e, 0x75, 0x73, 0x00, 0x0d};

constexpr std::array<std::uint8_t, 10> kClassCPrefix = {
    0xfd, 0x74, 0x65, 0x72, 0x6d, 0x6e, 0x75, 0x73, 0x00, 0x0c};

constexpr std::array<std::uint8_t, 6> kSpecialSuffixOne = {0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
constexpr std::array<std::uint8_t, 6> kSpecialSuffixTwo = {0x00, 0x00, 0x00, 0x00, 0x00, 0x02};

[[nodiscard]] bool all_host_words_nonzero(std::span<const std::uint8_t, 6> suffix) noexcept {
    for (std::size_t i = 0; i < 6; i += 2) {
        const std::uint16_t word = static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(suffix[i]) << 8U) |
            static_cast<std::uint16_t>(suffix[i + 1]));
        if (word == 0) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool is_valid_host_suffix(std::span<const std::uint8_t, 6> suffix) noexcept {
    if (all_host_words_nonzero(suffix)) {
        return true;
    }
    return std::equal(suffix.begin(), suffix.end(), kSpecialSuffixOne.begin()) ||
           std::equal(suffix.begin(), suffix.end(), kSpecialSuffixTwo.begin());
}

void validate_class_d_address(std::span<const std::uint8_t, 16> address) {
    if (!std::equal(kClassDPrefix.begin(), kClassDPrefix.end(), address.begin())) {
        throw std::invalid_argument("inner address does not match Class D prefix");
    }
    if (!is_valid_host_suffix(address.last<6>())) {
        throw std::invalid_argument("inner address has invalid host suffix");
    }
}

[[nodiscard]] std::array<std::uint8_t, 16> to_class_c(std::span<const std::uint8_t, 16> class_d) {
    std::array<std::uint8_t, 16> out{};
    std::copy(kClassCPrefix.begin(), kClassCPrefix.end(), out.begin());
    std::copy_n(class_d.begin() + 10, 6, out.begin() + 10);
    return out;
}

[[nodiscard]] std::array<std::uint8_t, 16> build_class_d(std::span<const std::uint8_t, 6> suffix) {
    std::array<std::uint8_t, 16> out{};
    std::copy(kClassDPrefix.begin(), kClassDPrefix.end(), out.begin());
    std::copy(suffix.begin(), suffix.end(), out.begin() + 10);
    return out;
}

}  // namespace

InnerAddresses make_inner_addresses(std::span<const std::uint8_t, 16> initiator_class_d,
                                    std::span<const std::uint8_t, 16> responder_class_d) {
    validate_class_d_address(initiator_class_d);
    validate_class_d_address(responder_class_d);
    if (std::equal(initiator_class_d.begin(), initiator_class_d.end(), responder_class_d.begin())) {
        throw std::invalid_argument("initiator and responder Class D addresses must differ");
    }

    InnerAddresses addresses{};
    std::copy(initiator_class_d.begin(), initiator_class_d.end(), addresses.initiator_class_d.begin());
    std::copy(responder_class_d.begin(), responder_class_d.end(), addresses.responder_class_d.begin());
    addresses.initiator_class_c = to_class_c(initiator_class_d);
    addresses.responder_class_c = to_class_c(responder_class_d);
    return addresses;
}

InnerAddresses inner_addresses_from_authoritative(
    std::span<const std::uint8_t, 16> initiator_class_d, std::span<const std::uint8_t, 16> responder_class_d,
    std::span<const std::uint8_t, 16> initiator_class_c, std::span<const std::uint8_t, 16> responder_class_c) {
    InnerAddresses addresses = make_inner_addresses(initiator_class_d, responder_class_d);
    if (!std::equal(addresses.initiator_class_c.begin(), addresses.initiator_class_c.end(),
                    initiator_class_c.begin()) ||
        !std::equal(addresses.responder_class_c.begin(), addresses.responder_class_c.end(),
                    responder_class_c.begin())) {
        throw std::invalid_argument("authoritative Class C addresses do not match derived addresses");
    }
    return addresses;
}

InnerAddresses generate_inner_addresses(const std::function<void(std::span<std::uint8_t, 6>)>& fill) {
    if (!fill) {
        throw std::invalid_argument("inner address generator requires a fill callback");
    }

    constexpr int kMaxAttempts = 16384;
    std::array<std::uint8_t, 6> responder_suffix{};
    bool responder_ok = false;
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        fill(responder_suffix);
        if (all_host_words_nonzero(responder_suffix)) {
            responder_ok = true;
            break;
        }
    }
    if (!responder_ok) {
        throw std::invalid_argument("failed to generate valid responder inner address suffix");
    }

    std::array<std::uint8_t, 6> initiator_suffix{};
    bool initiator_ok = false;
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        fill(initiator_suffix);
        if (all_host_words_nonzero(initiator_suffix) && initiator_suffix != responder_suffix) {
            initiator_ok = true;
            break;
        }
    }
    if (!initiator_ok) {
        throw std::invalid_argument("failed to generate distinct valid initiator inner address suffix");
    }

    const auto responder_d = build_class_d(responder_suffix);
    const auto initiator_d = build_class_d(initiator_suffix);
    return make_inner_addresses(initiator_d, responder_d);
}

std::array<std::uint8_t, 16> local_class_d(const InnerAddresses& addresses, RelayRole role) {
    switch (role) {
        case RelayRole::initiator:
            return addresses.initiator_class_d;
        case RelayRole::responder:
            return addresses.responder_class_d;
        case RelayRole::none:
        default:
            throw std::invalid_argument("relay role must be initiator or responder");
    }
}

std::array<std::uint8_t, 16> remote_class_d(const InnerAddresses& addresses, RelayRole role) {
    switch (role) {
        case RelayRole::initiator:
            return addresses.responder_class_d;
        case RelayRole::responder:
            return addresses.initiator_class_d;
        case RelayRole::none:
        default:
            throw std::invalid_argument("relay role must be initiator or responder");
    }
}

}  // namespace aw
