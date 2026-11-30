#include "aw/smp.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kPairingFeaturesPduLength = 7U;
constexpr std::size_t kPairingFailedPduLength = 2U;
constexpr std::size_t kSecurityRequestPduLength = 2U;
constexpr std::size_t kAesValuePduLength = 1U + BluetoothSmpCodec::aes_value_length;
constexpr std::size_t kPublicKeyPduLength = 1U + BluetoothSmpCodec::public_key_length;
constexpr std::size_t kIdentityAddressPduLength = 2U + BluetoothSmpCodec::identity_address_length;

constexpr std::uint8_t kMaxIoCapability = 0x04U;
constexpr std::uint8_t kReservedAuthBitsMask = 0xC2U;
constexpr std::uint8_t kBondingMask = 0x03U;
constexpr std::uint8_t kMinEncryptionKeySize = 7U;
constexpr std::uint8_t kReservedKeyDistMask = 0xF0U;
constexpr std::uint8_t kMinFailureReason = 0x01U;
constexpr std::uint8_t kMaxFailureReason = 0x0EU;

[[nodiscard]] std::vector<std::uint8_t> encode_aes_value_pdu(
    std::uint8_t opcode, std::span<const std::uint8_t> value) {
    if (value.size() != BluetoothSmpCodec::aes_value_length) {
        throw std::invalid_argument("SMP 16-byte value PDU requires exactly 16 bytes");
    }
    std::vector<std::uint8_t> pdu;
    pdu.reserve(kAesValuePduLength);
    pdu.push_back(opcode);
    pdu.insert(pdu.end(), value.begin(), value.end());
    return pdu;
}

[[nodiscard]] std::array<std::uint8_t, BluetoothSmpCodec::aes_value_length> parse_aes_value_pdu(
    std::uint8_t expected_opcode, std::span<const std::uint8_t> pdu) {
    if (pdu.size() != kAesValuePduLength || pdu[0] != expected_opcode) {
        throw std::invalid_argument("invalid SMP 16-byte value PDU");
    }
    std::array<std::uint8_t, BluetoothSmpCodec::aes_value_length> out{};
    std::copy_n(pdu.begin() + 1, BluetoothSmpCodec::aes_value_length, out.begin());
    return out;
}

}  // namespace

std::vector<std::uint8_t> BluetoothSmpCodec::PairingFeatures::encode() const {
    return {
        opcode,
        io_capability,
        oob_data_flag,
        authentication_requirements,
        maximum_encryption_key_size,
        initiator_key_distribution,
        responder_key_distribution,
    };
}

BluetoothSmpCodec::PairingFeatures BluetoothSmpCodec::create_pairing_request() {
    return PairingFeatures{
        pairing_request_opcode,
        io_capability_display_yes_no,
        oob_data_present,
        auth_sc_mitm_bond_ct2,
        static_cast<std::uint8_t>(maximum_encryption_key_size),
        standard_le_key_distribution,
        standard_le_key_distribution,
    };
}

BluetoothSmpCodec::PairingFeatures BluetoothSmpCodec::parse_pairing_response(
    std::span<const std::uint8_t> pdu) {
    if (pdu.size() != kPairingFeaturesPduLength || pdu[0] != pairing_response_opcode) {
        throw std::invalid_argument("invalid SMP Pairing Response PDU");
    }
    const std::uint8_t io_cap = pdu[1];
    const std::uint8_t oob_flag = pdu[2];
    const std::uint8_t auth_req = pdu[3];
    const std::uint8_t max_key_size = pdu[4];
    const std::uint8_t init_key_dist = pdu[5];
    const std::uint8_t resp_key_dist = pdu[6];

    if (io_cap > kMaxIoCapability || oob_flag > oob_data_present) {
        throw std::invalid_argument("invalid SMP Pairing Response IO/OOB fields");
    }
    if ((auth_req & kReservedAuthBitsMask) != 0U || (auth_req & kBondingMask) != auth_bonding) {
        throw std::invalid_argument("invalid SMP Pairing Response AuthReq");
    }
    if (max_key_size < kMinEncryptionKeySize || max_key_size > maximum_encryption_key_size) {
        throw std::invalid_argument("invalid SMP Pairing Response Max Encryption Key Size");
    }
    if ((init_key_dist & kReservedKeyDistMask) != 0U || (resp_key_dist & kReservedKeyDistMask) != 0U) {
        throw std::invalid_argument("invalid SMP Pairing Response key distribution bits");
    }

    return PairingFeatures{
        pdu[0],
        io_cap,
        oob_flag,
        auth_req,
        max_key_size,
        init_key_dist,
        resp_key_dist,
    };
}

std::vector<std::uint8_t> BluetoothSmpCodec::encode_pairing_failed(std::uint8_t reason) {
    if (reason < kMinFailureReason || reason > kMaxFailureReason) {
        throw std::invalid_argument("invalid SMP Pairing Failed reason");
    }
    return {pairing_failed_opcode, reason};
}

std::uint8_t BluetoothSmpCodec::parse_security_request(std::span<const std::uint8_t> pdu) {
    if (pdu.size() != kSecurityRequestPduLength || pdu[0] != security_request_opcode ||
        (pdu[1] & kReservedAuthBitsMask) != 0U) {
        throw std::invalid_argument("invalid SMP Security Request PDU");
    }
    return pdu[1];
}

std::uint8_t BluetoothSmpCodec::parse_pairing_failure(std::span<const std::uint8_t> pdu) {
    if (pdu.size() != kPairingFailedPduLength || pdu[0] != pairing_failed_opcode) {
        throw std::invalid_argument("invalid SMP Pairing Failed PDU");
    }
    return pdu[1];
}

std::string BluetoothSmpCodec::pairing_failure_reason_name(std::uint8_t reason) {
    switch (reason) {
        case 0x01U: return "Passkey Entry Failed";
        case 0x02U: return "OOB Not Available";
        case 0x03U: return "Authentication Requirements";
        case 0x04U: return "Confirm Value Failed";
        case 0x05U: return "Pairing Not Supported";
        case 0x06U: return "Encryption Key Size";
        case 0x07U: return "Command Not Supported";
        case 0x08U: return "Unspecified Reason";
        case 0x09U: return "Repeated Attempts";
        case 0x0AU: return "Invalid Parameters";
        case 0x0BU: return "DHKey Check Failed";
        case 0x0CU: return "Numeric Comparison Failed";
        case 0x0DU: return "BR/EDR Pairing In Progress";
        case 0x0EU: return "Cross-Transport Key Derivation Not Allowed";
        case 0x0FU: return "Key Rejected";
        default: return "Unknown";
    }
}

std::vector<std::uint8_t> BluetoothSmpCodec::encode_pairing_public_key(
    std::span<const std::uint8_t> public_key) {
    if (public_key.size() != public_key_length) {
        throw std::invalid_argument("SMP Pairing Public Key requires 64 bytes");
    }
    std::vector<std::uint8_t> pdu;
    pdu.reserve(kPublicKeyPduLength);
    pdu.push_back(pairing_public_key_opcode);
    pdu.insert(pdu.end(), public_key.begin(), public_key.end());
    return pdu;
}

std::array<std::uint8_t, BluetoothSmpCodec::public_key_length> BluetoothSmpCodec::parse_pairing_public_key(
    std::span<const std::uint8_t> pdu) {
    if (pdu.size() != kPublicKeyPduLength || pdu[0] != pairing_public_key_opcode) {
        throw std::invalid_argument("invalid SMP Pairing Public Key PDU");
    }
    std::array<std::uint8_t, public_key_length> out{};
    std::copy_n(pdu.begin() + 1, public_key_length, out.begin());
    return out;
}

std::vector<std::uint8_t> BluetoothSmpCodec::encode_pairing_random(std::span<const std::uint8_t> nonce) {
    return encode_aes_value_pdu(pairing_random_opcode, nonce);
}

std::array<std::uint8_t, BluetoothSmpCodec::aes_value_length> BluetoothSmpCodec::parse_pairing_random(
    std::span<const std::uint8_t> pdu) {
    return parse_aes_value_pdu(pairing_random_opcode, pdu);
}

std::vector<std::uint8_t> BluetoothSmpCodec::encode_pairing_dhkey_check(std::span<const std::uint8_t> check) {
    return encode_aes_value_pdu(pairing_dhkey_check_opcode, check);
}

std::array<std::uint8_t, BluetoothSmpCodec::aes_value_length> BluetoothSmpCodec::parse_pairing_dhkey_check(
    std::span<const std::uint8_t> pdu) {
    return parse_aes_value_pdu(pairing_dhkey_check_opcode, pdu);
}

std::vector<std::uint8_t> BluetoothSmpCodec::encode_identity_information(
    std::span<const std::uint8_t> identity_resolving_key) {
    return encode_aes_value_pdu(identity_information_opcode, identity_resolving_key);
}

std::array<std::uint8_t, BluetoothSmpCodec::aes_value_length> BluetoothSmpCodec::parse_identity_information(
    std::span<const std::uint8_t> pdu) {
    return parse_aes_value_pdu(identity_information_opcode, pdu);
}

std::vector<std::uint8_t> BluetoothSmpCodec::encode_signing_information(
    std::span<const std::uint8_t> signature) {
    return encode_aes_value_pdu(signing_information_opcode, signature);
}

std::array<std::uint8_t, BluetoothSmpCodec::aes_value_length> BluetoothSmpCodec::parse_signing_information(
    std::span<const std::uint8_t> pdu) {
    return parse_aes_value_pdu(signing_information_opcode, pdu);
}

std::vector<std::uint8_t> BluetoothSmpCodec::encode_identity_address_information(
    std::uint8_t address_type, std::span<const std::uint8_t> address) {
    if (address_type > 1U || address.size() != identity_address_length) {
        throw std::invalid_argument("invalid SMP Identity Address Information arguments");
    }
    std::vector<std::uint8_t> pdu;
    pdu.reserve(kIdentityAddressPduLength);
    pdu.push_back(identity_address_information_opcode);
    pdu.push_back(address_type);
    pdu.insert(pdu.end(), address.begin(), address.end());
    return pdu;
}

BluetoothSmpCodec::IdentityAddress BluetoothSmpCodec::parse_identity_address_information(
    std::span<const std::uint8_t> pdu) {
    if (pdu.size() != kIdentityAddressPduLength || pdu[0] != identity_address_information_opcode ||
        pdu[1] > 1U) {
        throw std::invalid_argument("invalid SMP Identity Address Information PDU");
    }
    IdentityAddress out;
    out.address_type = pdu[1];
    std::copy_n(pdu.begin() + 2, identity_address_length, out.address.begin());
    return out;
}

std::vector<std::uint8_t> BluetoothSmpCodec::encode_pairing_confirm(std::span<const std::uint8_t> confirm) {
    return encode_aes_value_pdu(pairing_confirm_opcode, confirm);
}

std::array<std::uint8_t, BluetoothSmpCodec::aes_value_length> BluetoothSmpCodec::parse_pairing_confirm(
    std::span<const std::uint8_t> pdu) {
    return parse_aes_value_pdu(pairing_confirm_opcode, pdu);
}

std::vector<std::uint8_t> BluetoothSmpCodec::opcode_only(std::uint8_t op) {
    return {op};
}

std::uint8_t BluetoothSmpCodec::opcode(std::span<const std::uint8_t> pdu) {
    if (pdu.empty()) {
        throw std::invalid_argument("empty SMP PDU");
    }
    return pdu[0];
}

}  // namespace aw
