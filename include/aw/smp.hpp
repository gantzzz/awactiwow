#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace aw {

class BluetoothSmpCodec final {
public:
    static constexpr std::uint16_t fixed_cid = 0x0006;

    static constexpr std::uint8_t pairing_request_opcode = 0x01;
    static constexpr std::uint8_t pairing_response_opcode = 0x02;
    static constexpr std::uint8_t pairing_confirm_opcode = 0x03;
    static constexpr std::uint8_t pairing_random_opcode = 0x04;
    static constexpr std::uint8_t pairing_failed_opcode = 0x05;
    static constexpr std::uint8_t encryption_information_opcode = 0x06;
    static constexpr std::uint8_t central_identification_opcode = 0x07;
    static constexpr std::uint8_t identity_information_opcode = 0x08;
    static constexpr std::uint8_t identity_address_information_opcode = 0x09;
    static constexpr std::uint8_t signing_information_opcode = 0x0a;
    static constexpr std::uint8_t security_request_opcode = 0x0b;
    static constexpr std::uint8_t pairing_public_key_opcode = 0x0c;
    static constexpr std::uint8_t pairing_dhkey_check_opcode = 0x0d;

    static constexpr std::uint8_t io_capability_display_yes_no = 0x01;
    static constexpr std::uint8_t oob_data_present = 0x01;
    static constexpr std::uint8_t auth_bonding = 0x01;
    static constexpr std::uint8_t auth_mitm = 0x04;
    static constexpr std::uint8_t auth_secure_connections = 0x08;
    static constexpr std::uint8_t auth_ct2 = 0x20;
    static constexpr std::uint8_t auth_sc_mitm_bond_ct2 = auth_bonding | auth_mitm | auth_secure_connections | auth_ct2;
    static constexpr std::uint8_t key_distribution_encryption = 0x01;
    static constexpr std::uint8_t key_distribution_identity = 0x02;
    static constexpr std::uint8_t key_distribution_signing = 0x04;
    static constexpr std::uint8_t standard_le_key_distribution = key_distribution_encryption | key_distribution_identity | key_distribution_signing;
    static constexpr std::size_t maximum_encryption_key_size = 16;
    static constexpr std::size_t aes_value_length = 16;
    static constexpr std::size_t public_key_length = 64;
    static constexpr std::size_t identity_address_length = 6;

    static constexpr std::uint8_t failure_confirm_value = 0x04;
    static constexpr std::uint8_t failure_unspecified_reason = 0x08;

    struct PairingFeatures {
        std::uint8_t opcode = 0;
        std::uint8_t io_capability = 0;
        std::uint8_t oob_data_flag = 0;
        std::uint8_t authentication_requirements = 0;
        std::uint8_t maximum_encryption_key_size = 0;
        std::uint8_t initiator_key_distribution = 0;
        std::uint8_t responder_key_distribution = 0;

        [[nodiscard]] std::vector<std::uint8_t> encode() const;
    };

    struct IdentityAddress {
        std::uint8_t address_type = 0;
        std::array<std::uint8_t, identity_address_length> address{};
    };

    static PairingFeatures create_pairing_request();
    static PairingFeatures parse_pairing_response(std::span<const std::uint8_t> pdu);
    static std::vector<std::uint8_t> encode_pairing_failed(std::uint8_t reason);
    static std::uint8_t parse_security_request(std::span<const std::uint8_t> pdu);
    static std::uint8_t parse_pairing_failure(std::span<const std::uint8_t> pdu);
    static std::string pairing_failure_reason_name(std::uint8_t reason);

    static std::vector<std::uint8_t> encode_pairing_public_key(std::span<const std::uint8_t> public_key);
    static std::array<std::uint8_t, public_key_length> parse_pairing_public_key(std::span<const std::uint8_t> pdu);
    static std::vector<std::uint8_t> encode_pairing_random(std::span<const std::uint8_t> nonce);
    static std::array<std::uint8_t, aes_value_length> parse_pairing_random(std::span<const std::uint8_t> pdu);
    static std::vector<std::uint8_t> encode_pairing_dhkey_check(std::span<const std::uint8_t> check);
    static std::array<std::uint8_t, aes_value_length> parse_pairing_dhkey_check(std::span<const std::uint8_t> pdu);
    static std::vector<std::uint8_t> encode_identity_information(std::span<const std::uint8_t> identity_resolving_key);
    static std::array<std::uint8_t, aes_value_length> parse_identity_information(std::span<const std::uint8_t> pdu);
    static std::vector<std::uint8_t> encode_signing_information(std::span<const std::uint8_t> signature);
    static std::array<std::uint8_t, aes_value_length> parse_signing_information(std::span<const std::uint8_t> pdu);
    static std::vector<std::uint8_t> encode_identity_address_information(std::uint8_t address_type, std::span<const std::uint8_t> address);
    static IdentityAddress parse_identity_address_information(std::span<const std::uint8_t> pdu);

    static std::vector<std::uint8_t> encode_pairing_confirm(std::span<const std::uint8_t> confirm);
    static std::array<std::uint8_t, aes_value_length> parse_pairing_confirm(std::span<const std::uint8_t> pdu);

    static std::vector<std::uint8_t> opcode_only(std::uint8_t opcode);
    static std::uint8_t opcode(std::span<const std::uint8_t> pdu);
};

}  // namespace aw
