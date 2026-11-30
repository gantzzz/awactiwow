#include "aw/ike_auth.hpp"

#include "aw/crypto.hpp"
#include "aw/ike.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kMaxPlaintext = 16384;
constexpr std::size_t kMaxResponderSaPacket = 16640;
constexpr std::size_t kMaxNullAuthSignedOctets = 65536;
constexpr std::uint8_t kIkeHeaderLength = 28;
constexpr std::uint8_t kGenericHeaderLength = 4;
constexpr std::uint8_t kIkeVersion2 = 0x20;
constexpr std::uint8_t kExchangeIntermediate = 43;
constexpr std::uint8_t kFlagInitiator = 0x08;
constexpr std::uint8_t kFlagResponse = 0x20;
constexpr std::uint8_t kPayloadSA = 33;
constexpr std::uint8_t kPayloadIDi = 35;
constexpr std::uint8_t kPayloadIDr = 36;
constexpr std::uint8_t kPayloadAUTH = 39;
constexpr std::uint8_t kPayloadNotify = 41;
constexpr std::uint8_t kPayloadTSi = 44;
constexpr std::uint8_t kPayloadTSr = 45;
constexpr std::uint8_t kPayloadSK = 46;
constexpr std::uint8_t kPayloadSKF = 53;

constexpr std::string_view kKeyPadForIkev2 = "Key Pad for IKEv2";
constexpr std::string_view kWatchControlId = "com.apple.networkrelay.companionlink.pairing.control";

struct VectorWiper {
    std::vector<std::uint8_t>& buf;
    ~VectorWiper() {
        if (!buf.empty()) {
            OPENSSL_cleanse(buf.data(), buf.size());
        }
    }
};

template <std::size_t N>
struct ArrayWiper {
    std::array<std::uint8_t, N>& buf;
    ~ArrayWiper() {
        OPENSSL_cleanse(buf.data(), buf.size());
    }
};

struct PayloadWiper {
    std::vector<IkePayload>& payloads;
    ~PayloadWiper() {
        for (auto& payload : payloads) {
            if (!payload.body.empty()) {
                OPENSSL_cleanse(payload.body.data(), payload.body.size());
            }
        }
    }
};

constexpr std::uint16_t read_be16(std::span<const std::uint8_t> bytes, std::size_t offset) noexcept {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(bytes[offset]) << 8) |
        static_cast<std::uint16_t>(bytes[offset + 1]));
}

void write_be16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>(value & 0xFFu));
}

void write_be32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    out.push_back(static_cast<std::uint8_t>((value >> 24) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((value >> 16) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>(value & 0xFFu));
}

}  // namespace

IkeAuthDigest ike_intermediate_auth(
    const IkeSaKeys::Spi& initiator_spi,
    const IkeSaKeys::Spi& responder_spi,
    std::span<const std::uint8_t, 64> sk_p,
    bool responder,
    std::uint8_t first_payload,
    std::span<const std::uint8_t> plaintext) {
    if (plaintext.size() > kMaxPlaintext) {
        throw std::invalid_argument("IKE_INTERMEDIATE plaintext exceeds maximum size");
    }

    const std::size_t total_len = kIkeHeaderLength + kGenericHeaderLength + plaintext.size();
    std::vector<std::uint8_t> mac_input;
    VectorWiper wiper{mac_input};
    mac_input.reserve(total_len);

    mac_input.insert(mac_input.end(), initiator_spi.begin(), initiator_spi.end());
    mac_input.insert(mac_input.end(), responder_spi.begin(), responder_spi.end());
    mac_input.push_back(kPayloadSK);
    mac_input.push_back(kIkeVersion2);
    mac_input.push_back(kExchangeIntermediate);
    mac_input.push_back(responder ? kFlagResponse : kFlagInitiator);
    write_be32(mac_input, 1);
    write_be32(mac_input, static_cast<std::uint32_t>(total_len));

    mac_input.push_back(first_payload);
    mac_input.push_back(0x00);
    write_be16(mac_input, static_cast<std::uint16_t>(kGenericHeaderLength + plaintext.size()));
    mac_input.insert(mac_input.end(), plaintext.begin(), plaintext.end());

    return hmac_sha512(sk_p, mac_input);
}

IkeAuthDigest ike_null_auth(
    std::span<const std::uint8_t, 64> sk_p,
    std::span<const std::span<const std::uint8_t>> signed_parts) {
    std::size_t total_size = 0;
    for (const auto part : signed_parts) {
        if (part.size() > kMaxNullAuthSignedOctets - total_size) {
            throw std::invalid_argument("NULL AUTH signed_parts total size exceeds limit");
        }
        total_size += part.size();
    }

    std::vector<std::uint8_t> signed_octets;
    VectorWiper octets_wiper{signed_octets};
    signed_octets.reserve(total_size);
    for (const auto part : signed_parts) {
        signed_octets.insert(signed_octets.end(), part.begin(), part.end());
    }

    const auto key_pad_msg = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(kKeyPadForIkev2.data()),
        kKeyPadForIkev2.size());
    IkeAuthDigest key_pad = hmac_sha512(sk_p, key_pad_msg);
    ArrayWiper<64> key_pad_wiper{key_pad};

    return hmac_sha512(key_pad, signed_octets);
}

void verify_watch_control_auth(
    std::uint8_t first_payload,
    std::span<const std::uint8_t> plaintext,
    std::span<const std::uint8_t, 64> sk_pr,
    std::span<const std::uint8_t> responder_sa_packet,
    std::span<const std::uint8_t, 32> initiator_nonce,
    std::span<const std::uint8_t, 64> initiator_intermediate_auth,
    std::span<const std::uint8_t, 64> responder_intermediate_auth) {
    if (plaintext.size() > kMaxPlaintext) {
        throw std::invalid_argument("Control auth plaintext exceeds maximum size");
    }
    if (responder_sa_packet.size() > kMaxResponderSaPacket) {
        throw std::invalid_argument("Responder SA packet exceeds maximum size");
    }

    std::vector<IkePayload> payloads = parse_ike_payload_chain(first_payload, plaintext);
    PayloadWiper wiper{payloads};

    const std::vector<std::uint8_t>* idr_body = nullptr;
    const std::vector<std::uint8_t>* auth_body = nullptr;

    for (const auto& payload : payloads) {
        switch (payload.payload_type) {
            case kPayloadIDr: {
                if (idr_body != nullptr) {
                    throw std::invalid_argument("Duplicate IDr payload");
                }
                static constexpr std::array<std::uint8_t, 4> kIdKeyIdPrefix{11, 0, 0, 0};
                if (payload.body.size() != 4 + kWatchControlId.size() ||
                    !std::equal(kIdKeyIdPrefix.begin(), kIdKeyIdPrefix.end(), payload.body.begin()) ||
                    !std::equal(kWatchControlId.begin(), kWatchControlId.end(),
                                reinterpret_cast<const char*>(payload.body.data() + 4))) {
                    throw std::invalid_argument("Unexpected responder IDr payload");
                }
                idr_body = &payload.body;
                break;
            }
            case kPayloadAUTH: {
                if (auth_body != nullptr) {
                    throw std::invalid_argument("Duplicate AUTH payload");
                }
                static constexpr std::array<std::uint8_t, 4> kNullAuthPrefix{13, 0, 0, 0};
                if (payload.body.size() != 68 ||
                    !std::equal(kNullAuthPrefix.begin(), kNullAuthPrefix.end(), payload.body.begin())) {
                    throw std::invalid_argument("Invalid AUTH payload");
                }
                auth_body = &payload.body;
                break;
            }
            case kPayloadNotify: {
                if (payload.body.size() < 4 || read_be16(payload.body, 2) < 0x4000) {
                    throw std::invalid_argument("Invalid or error Notify in control auth");
                }
                break;
            }
            case kPayloadSA:
            case kPayloadIDi:
            case kPayloadTSi:
            case kPayloadTSr:
            case kPayloadSK:
            case kPayloadSKF:
                throw std::invalid_argument("Unexpected payload type in watch control auth");
            default:
                if (payload.critical) {
                    throw std::invalid_argument("Unsupported critical payload in watch control auth");
                }
                break;
        }
    }

    if (idr_body == nullptr || auth_body == nullptr) {
        throw std::invalid_argument("Missing IDr or AUTH payload in watch control auth");
    }

    IkeAuthDigest id_auth = hmac_sha512(sk_pr, *idr_body);
    ArrayWiper<64> id_auth_wiper{id_auth};

    static constexpr std::array<std::uint8_t, 4> kResponderTag{0x00, 0x00, 0x00, 0x02};
    const std::array<std::span<const std::uint8_t>, 6> parts{
        responder_sa_packet,
        initiator_nonce,
        id_auth,
        initiator_intermediate_auth,
        responder_intermediate_auth,
        kResponderTag,
    };

    IkeAuthDigest expected = ike_null_auth(sk_pr, parts);
    ArrayWiper<64> expected_wiper{expected};

    if (CRYPTO_memcmp(expected.data(), auth_body->data() + 4, expected.size()) != 0) {
        throw std::invalid_argument("Watch control NULL AUTH verification failed");
    }
}

}  // namespace aw
