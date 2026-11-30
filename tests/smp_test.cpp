#include "aw/smp.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <span>
#include <stdexcept>
#include <vector>

namespace {
int failures = 0;

void check(bool condition, const char* name) {
    if (!condition) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}

std::array<std::uint8_t, aw::BluetoothSmpCodec::public_key_length> sequence64(std::uint8_t first) {
    std::array<std::uint8_t, aw::BluetoothSmpCodec::public_key_length> out{};
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<std::uint8_t>(first + i);
    }
    return out;
}

std::array<std::uint8_t, aw::BluetoothSmpCodec::aes_value_length> sequence16(std::uint8_t first) {
    std::array<std::uint8_t, aw::BluetoothSmpCodec::aes_value_length> out{};
    for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<std::uint8_t>(first + i);
    }
    return out;
}


}  // namespace

int main() {
    const auto request = aw::BluetoothSmpCodec::create_pairing_request();
    const std::vector<std::uint8_t> expected_request{0x01, 0x01, 0x01, 0x2d, 0x10, 0x07, 0x07};
    check(request.encode() == expected_request, "pairing request golden vector");

    const std::vector<std::uint8_t> valid_response{0x02, 0x03, 0x01, 0x2d, 0x10, 0x07, 0x07};
    const auto response = aw::BluetoothSmpCodec::parse_pairing_response(valid_response);
    check(response.io_capability == 3, "response io capability");
    check(response.oob_data_flag == 1, "response oob flag");
    check(response.authentication_requirements == 0x2d, "response auth");
    check(response.maximum_encryption_key_size == 16, "response key size");

    for (std::uint8_t auth : {std::uint8_t{0}, std::uint8_t{1}, std::uint8_t{0x05}, std::uint8_t{0x09}, std::uint8_t{0x0d}, std::uint8_t{0x2d}}) {
        const std::vector<std::uint8_t> pdu{0x0b, auth};
        check(aw::BluetoothSmpCodec::parse_security_request(pdu) == auth, "security request parse");
    }

    const auto failure = aw::BluetoothSmpCodec::encode_pairing_failed(aw::BluetoothSmpCodec::failure_unspecified_reason);
    check((failure == std::vector<std::uint8_t>{0x05, 0x08}), "pairing failed encode");
    check(aw::BluetoothSmpCodec::parse_pairing_failure(failure) == 0x08, "pairing failed parse");
    check(aw::BluetoothSmpCodec::pairing_failure_reason_name(0x0b) == "DHKey Check Failed", "failure name");

    const auto pub = sequence64(0x20);
    check(aw::BluetoothSmpCodec::parse_pairing_public_key(aw::BluetoothSmpCodec::encode_pairing_public_key(pub)) == pub, "public key round trip");
    const auto nonce = sequence16(0x40);
    check(aw::BluetoothSmpCodec::parse_pairing_random(aw::BluetoothSmpCodec::encode_pairing_random(nonce)) == nonce, "random round trip");
    check(aw::BluetoothSmpCodec::parse_pairing_dhkey_check(aw::BluetoothSmpCodec::encode_pairing_dhkey_check(nonce)) == nonce, "dhkey check round trip");
    check(aw::BluetoothSmpCodec::parse_identity_information(aw::BluetoothSmpCodec::encode_identity_information(nonce)) == nonce, "identity info round trip");
    check(aw::BluetoothSmpCodec::parse_signing_information(aw::BluetoothSmpCodec::encode_signing_information(nonce)) == nonce, "signing info round trip");
    check(aw::BluetoothSmpCodec::parse_pairing_confirm(aw::BluetoothSmpCodec::encode_pairing_confirm(nonce)) == nonce, "confirm round trip");

    const std::array<std::uint8_t, aw::BluetoothSmpCodec::identity_address_length> addr{1, 2, 3, 4, 5, 6};
    const auto id = aw::BluetoothSmpCodec::parse_identity_address_information(
        aw::BluetoothSmpCodec::encode_identity_address_information(1, addr));
    check(id.address_type == 1, "identity address type");
    check(id.address == addr, "identity address bytes");

    const std::vector<std::uint8_t> bad_opcode{0x00};
    bool threw = false;
    try { (void)aw::BluetoothSmpCodec::parse_pairing_response(bad_opcode); } catch (const std::invalid_argument&) { threw = true; }
    check(threw, "reject wrong opcode");

    for (const auto& pdu : {
             std::vector<std::uint8_t>{},
             std::vector<std::uint8_t>{0x0b},
             std::vector<std::uint8_t>{0x0b, 1, 0},
             std::vector<std::uint8_t>{0x0b, 2},
             std::vector<std::uint8_t>{0x0b, 3},
             std::vector<std::uint8_t>{0x0b, 0x40},
             std::vector<std::uint8_t>{0x0b, 0x80}}) {
        bool local = false;
        try { (void)aw::BluetoothSmpCodec::parse_security_request(pdu); } catch (const std::invalid_argument&) { local = true; }
        check(local, "reject malformed security request");
    }

    for (const auto& pdu : {
             std::vector<std::uint8_t>{0x02, 0x03, 0x02, 0x2d, 0x10, 0x07, 0x07},
             std::vector<std::uint8_t>{0x02, 0x03, 0x01, 0x2d, 0x10, 0x07, 0x70},
             std::vector<std::uint8_t>{0x02, 0x03, 0x01, 0x6d, 0x10, 0x07, 0x07},
             std::vector<std::uint8_t>{0x02, 0x03, 0x01, 0x2f, 0x10, 0x07, 0x07},
             std::vector<std::uint8_t>{0x02, 0x05, 0x01, 0x2d, 0x10, 0x07, 0x07}}) {
        bool local = false;
        try { (void)aw::BluetoothSmpCodec::parse_pairing_response(pdu); } catch (const std::invalid_argument&) { local = true; }
        check(local, "reject malformed pairing response");
    }

    const std::array<std::uint8_t, aw::BluetoothSmpCodec::public_key_length - 1> invalid_public_key{{}};
    bool pub_rejected = false;
    try { (void)aw::BluetoothSmpCodec::encode_pairing_public_key(invalid_public_key); } catch (const std::invalid_argument&) { pub_rejected = true; }
    check(pub_rejected, "reject short public key");

    bool addr_rejected = false;
    try { (void)aw::BluetoothSmpCodec::encode_identity_address_information(2, addr); } catch (const std::invalid_argument&) { addr_rejected = true; }
    check(addr_rejected, "reject invalid address type");

    if (failures != 0) return EXIT_FAILURE;
    std::cout << "SMP codec tests passed\n";
    return EXIT_SUCCESS;
}
