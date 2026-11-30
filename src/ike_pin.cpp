#include "aw/ike_pin.hpp"

#include "aw/ike.hpp"

#include <openssl/crypto.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace aw {

namespace {

constexpr std::size_t kMaxPinSaltPlaintext = 16384;
constexpr std::uint8_t kNotifyPayloadType = 41;
constexpr std::uint16_t kMinStatusNotifyType = 0x4000;
constexpr std::uint16_t kPinSaltNotifyType = 0xc546;
constexpr std::uint8_t kTlvMethod = 1;
constexpr std::uint8_t kTlvSalt = 2;
constexpr std::uint8_t kPairingMethodCode = 2;
constexpr std::size_t kMinPinSaltLength = 32;
constexpr std::size_t kMaxPinSaltLength = 256;

void cleanse_bytes(std::vector<std::uint8_t>& buf) noexcept {
    if (!buf.empty()) {
        OPENSSL_cleanse(buf.data(), buf.size());
    }
}

struct PayloadChainWiper final {
    std::vector<IkePayload>& payloads;
    ~PayloadChainWiper() {
        for (auto& p : payloads) {
            cleanse_bytes(p.body);
        }
    }
};

struct SaltWiper final {
    std::vector<std::uint8_t>& salt;
    bool committed = false;
    ~SaltWiper() {
        if (!committed) {
            cleanse_bytes(salt);
        }
    }
};

std::uint16_t read_u16_be(std::span<const std::uint8_t> bytes) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(bytes[0]) << 8U) |
                                      static_cast<std::uint16_t>(bytes[1]));
}

}  // namespace

std::vector<std::uint8_t> encode_pin_select_payload() {
    return {
        0x00, 0x00, 0x00, 0x0c,  // Generic payload header: next=0, flags=0, len=12
        0x00, 0x00, 0xc5, 0x45,  // Notify header: proto=0, spi_size=0, type=0xC545
        0x01, 0x00, 0x01, 0x02,  // TLV: kind=1 (Method), len=1, value=2 (Code)
    };
}

std::vector<std::uint8_t> parse_pin_salt_payload(
    std::uint8_t first_payload, std::span<const std::uint8_t> plaintext) {
    if (plaintext.size() > kMaxPinSaltPlaintext) {
        throw std::invalid_argument("PIN salt plaintext exceeds maximum length");
    }

    auto payloads = parse_ike_payload_chain(first_payload, plaintext);
    PayloadChainWiper chain_wiper{payloads};

    std::vector<std::uint8_t> salt;
    SaltWiper salt_wiper{salt};

    bool seen_c546 = false;
    bool seen_method = false;
    bool seen_salt = false;
    std::uint8_t method = 0;

    for (const auto& payload : payloads) {
        if (payload.payload_type != kNotifyPayloadType) {
            if (payload.critical) {
                throw std::invalid_argument("unexpected critical non-notify payload in PIN challenge");
            }
            continue;
        }

        const auto& body = payload.body;
        if (body.size() < 4) {
            throw std::invalid_argument("truncated notify payload in PIN challenge");
        }

        const std::uint16_t notify_type = read_u16_be(std::span<const std::uint8_t>(body).subspan(2, 2));
        if (notify_type < kMinStatusNotifyType) {
            throw std::invalid_argument("error notify received in PIN challenge");
        }
        if (notify_type != kPinSaltNotifyType) {
            continue;
        }

        if (seen_c546 || body[0] != 0 || body[1] != 0) {
            throw std::invalid_argument("invalid or duplicate 0xC546 PIN salt notify");
        }
        seen_c546 = true;

        std::size_t offset = 4;
        while (offset < body.size()) {
            const std::size_t remaining = body.size() - offset;
            if (remaining < 3) {
                throw std::invalid_argument("truncated TLV header in PIN salt notify");
            }
            const std::uint8_t kind = body[offset];
            const std::size_t tlv_len = read_u16_be(std::span<const std::uint8_t>(body).subspan(offset + 1, 2));
            offset += 3;
            if (tlv_len > body.size() - offset) {
                throw std::invalid_argument("TLV length exceeds PIN salt notify bounds");
            }

            if (kind == kTlvMethod) {
                if (seen_method || tlv_len != 1) {
                    throw std::invalid_argument("invalid method TLV in PIN salt notify");
                }
                method = body[offset];
                seen_method = true;
            } else if (kind == kTlvSalt) {
                if (seen_salt || tlv_len < kMinPinSaltLength || tlv_len > kMaxPinSaltLength) {
                    throw std::invalid_argument("invalid salt TLV in PIN salt notify");
                }
                salt.assign(body.begin() + static_cast<std::ptrdiff_t>(offset),
                            body.begin() + static_cast<std::ptrdiff_t>(offset + tlv_len));
                seen_salt = true;
            }
            offset += tlv_len;
        }
    }

    if (!seen_c546 || !seen_method || method != kPairingMethodCode || !seen_salt) {
        throw std::invalid_argument("incomplete or unsupported PIN salt challenge");
    }

    salt_wiper.committed = true;
    return salt;
}

}  // namespace aw
