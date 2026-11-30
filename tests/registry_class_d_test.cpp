#include "aw/registry_class_d.hpp"

#include <iostream>
#include <string_view>

namespace {
int failures = 0;

void check(bool value, std::string_view message) {
    if (!value) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

std::vector<std::uint8_t> bytes(std::initializer_list<std::uint8_t> values) { return values; }
}  // namespace

int main() {
    const auto configure = aw::pairing_mode_ios26_6(aw::RegistryPairingMode::configure);
    const auto normal = aw::pairing_mode_ios26_6(aw::RegistryPairingMode::normal);
    const auto check_mode = aw::pairing_mode_ios26_6(aw::RegistryPairingMode::check);
    check(aw::encode_pairing_mode_request(configure) == bytes({0x08, 0x03, 0x10, 0x1a, 0x18, 0x1a, 0x20, 0x19}),
          "configure vector");
    check(aw::encode_pairing_mode_request(normal) == bytes({0x08, 0x04, 0x10, 0x1a, 0x18, 0x1a, 0x20, 0x19}), "normal vector");
    check(aw::encode_pairing_mode_request(check_mode) == bytes({0x08, 0x01, 0x10, 0x1a, 0x18, 0x1a, 0x20, 0x19}),
          "check vector");

    const auto decoded = aw::decode_pairing_mode_request(aw::encode_pairing_mode_request(configure));
    check(decoded.mode == aw::RegistryPairingMode::configure, "configure mode");
    check(decoded.phone_protocol_max == 26 && decoded.watch_protocol == 26 && decoded.phone_protocol_min == 25,
          "ios 26.6 versions");

    aw::PairingModeRequest legacy;
    legacy.mode = aw::RegistryPairingMode::normal;
    check(aw::encode_pairing_mode_request(legacy) == bytes({0x08, 0x04}), "legacy normal has no versions");
    const auto decoded_legacy = aw::decode_pairing_mode_request(bytes({0x08, 0x04}));
    check(!decoded_legacy.phone_protocol_max && !decoded_legacy.watch_protocol && !decoded_legacy.phone_protocol_min,
          "legacy versions stay absent");

    check(aw::encode_pairing_mode_response({false}) == bytes({0x08, 0x00}), "failure response");
    check(aw::decode_pairing_mode_response(bytes({0x08, 0x01})).success, "success response");

    bool missing = false;
    try {
        const auto unused = aw::decode_pairing_mode_request({});
        (void)unused;
    } catch (const std::invalid_argument&) {
        missing = true;
    }
    check(missing, "missing mode is rejected");
    bool overflow = false;
    try {
        const auto unused = aw::decode_pairing_mode_request(bytes({0x08, 0xff, 0xff, 0xff, 0xff, 0x7f}));
        (void)unused;
    } catch (const std::invalid_argument&) {
        overflow = true;
    }
    check(overflow, "a varint past uint32 is rejected");

    if (failures != 0) {
        std::cerr << failures << " failure(s)\n";
        return 1;
    }
    std::cout << "registry class d ok\n";
    return 0;
}
