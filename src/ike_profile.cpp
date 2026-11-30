#include "aw/ike_profile.hpp"

#include "aw/ike.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kMinSaInitPacketSize = 28;
constexpr std::size_t kMaxSaInitResponseSize = 16640;
constexpr std::uint8_t kIkeVersion2 = 0x20;
constexpr std::uint8_t kExchangeSaInit = 34;
constexpr std::uint8_t kFlagInitiator = 0x08;
constexpr std::uint8_t kFlagResponse = 0x20;

constexpr std::uint8_t kPayloadSA = 33;
constexpr std::uint8_t kPayloadKE = 34;
constexpr std::uint8_t kPayloadNonce = 40;
constexpr std::uint8_t kPayloadNotify = 41;
constexpr std::uint8_t kPayloadSK = 46;
constexpr std::uint8_t kPayloadSKF = 53;

constexpr std::uint16_t kNotifyNatDetSourceIp = 0x4004;
constexpr std::uint16_t kNotifyNatDetDestIp = 0x4005;
constexpr std::uint16_t kNotifyChildlessSupported = 0x4022;
constexpr std::uint16_t kNotifySpake2Cap = 0x4028;
constexpr std::uint16_t kNotifyFragSupported = 0x402e;
constexpr std::uint16_t kNotifyUsePpk = 0x4033;
constexpr std::uint16_t kNotifyIntermediateSupported = 0x4036;

constexpr std::uint16_t read_be16(std::span<const std::uint8_t> bytes, std::size_t offset) noexcept {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(bytes[offset]) << 8) |
        static_cast<std::uint16_t>(bytes[offset + 1]));
}

void write_be16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>(value & 0xFFu));
}

void append_transform(
    std::vector<std::uint8_t>& out,
    bool is_last,
    std::uint8_t transform_type,
    std::uint16_t transform_id,
    std::span<const std::uint8_t> attributes) {
    out.push_back(is_last ? 0x00 : 0x03);
    out.push_back(0x00);
    write_be16(out, static_cast<std::uint16_t>(8 + attributes.size()));
    out.push_back(transform_type);
    out.push_back(0x00);
    write_be16(out, transform_id);
    out.insert(out.end(), attributes.begin(), attributes.end());
}

IkePayload make_notify_payload(
    std::uint16_t notify_type,
    std::span<const std::uint8_t> data) {
    IkePayload payload;
    payload.payload_type = kPayloadNotify;
    payload.body.reserve(4 + data.size());
    payload.body.push_back(0x00);
    payload.body.push_back(0x00);
    write_be16(payload.body, notify_type);
    payload.body.insert(payload.body.end(), data.begin(), data.end());
    return payload;
}

void validate_selected_sa(std::span<const std::uint8_t> body) {
    if (body.size() < 8) {
        throw std::invalid_argument("SA proposal truncated");
    }
    if (body[0] != 0 || body[1] != 0) {
        throw std::invalid_argument("Invalid SA proposal header");
    }
    if (read_be16(body, 2) != body.size()) {
        throw std::invalid_argument("SA proposal length mismatch");
    }
    if (body[4] != 1 || body[5] != 1 || body[6] != 0 || body[7] != 4) {
        throw std::invalid_argument("Unexpected SA proposal parameters");
    }

    bool seen_encr = false;
    bool seen_prf = false;
    bool seen_ake = false;
    bool seen_dh = false;

    std::size_t pos = 8;
    for (std::size_t i = 0; i < 4; ++i) {
        if (body.size() - pos < 8) {
            throw std::invalid_argument("Truncated SA transform");
        }
        const std::uint8_t expected_next = (i < 3) ? 3 : 0;
        if (body[pos] != expected_next || body[pos + 1] != 0 || body[pos + 5] != 0) {
            throw std::invalid_argument("Invalid SA transform framing");
        }
        const std::uint16_t t_len = read_be16(body, pos + 2);
        if (t_len < 8 || t_len > body.size() - pos) {
            throw std::invalid_argument("Invalid SA transform length");
        }

        const std::uint8_t t_type = body[pos + 4];
        const std::uint16_t t_id = read_be16(body, pos + 6);
        const auto attrs = body.subspan(pos + 8, t_len - 8);

        static constexpr std::array<std::uint8_t, 4> kAes256Attr{0x80, 0x0e, 0x01, 0x00};
        if (t_type == 1 && t_id == 20 &&
            attrs.size() == kAes256Attr.size() &&
            std::equal(attrs.begin(), attrs.end(), kAes256Attr.begin())) {
            if (seen_encr) {
                throw std::invalid_argument("Duplicate ENCR transform in SA");
            }
            seen_encr = true;
        } else if (t_type == 2 && t_id == 7 && attrs.empty()) {
            if (seen_prf) {
                throw std::invalid_argument("Duplicate PRF transform in SA");
            }
            seen_prf = true;
        } else if (t_type == 6 && t_id == 37 && attrs.empty()) {
            if (seen_ake) {
                throw std::invalid_argument("Duplicate AKE transform in SA");
            }
            seen_ake = true;
        } else if (t_type == 4 && t_id == 32 && attrs.empty()) {
            if (seen_dh) {
                throw std::invalid_argument("Duplicate DH transform in SA");
            }
            seen_dh = true;
        } else {
            throw std::invalid_argument("Unsupported transform in SA response");
        }

        pos += t_len;
    }

    if (pos != body.size() || !seen_encr || !seen_prf || !seen_ake || !seen_dh) {
        throw std::invalid_argument("Incomplete or trailing SA proposal transforms");
    }
}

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

}  // namespace

std::vector<std::uint8_t> encode_watch_sa_init(
    std::span<const std::uint8_t, 8> initiator_spi,
    std::span<const std::uint8_t, 32> nonce,
    std::span<const std::uint8_t, 56> public_key,
    bool pin_pairing) {
    std::vector<IkePayload> payloads;

    // 1. SA payload
    {
        IkePayload sa;
        sa.payload_type = kPayloadSA;
        sa.body.reserve(60);
        // Proposal #1 header (length = 8 + 52 = 60)
        sa.body.push_back(0x00);
        sa.body.push_back(0x00);
        write_be16(sa.body, 60);
        sa.body.push_back(0x01);
        sa.body.push_back(0x01);
        sa.body.push_back(0x00);
        sa.body.push_back(0x06);

        static constexpr std::array<std::uint8_t, 4> kAes256Attr{0x80, 0x0e, 0x01, 0x00};
        append_transform(sa.body, false, 1, 20, kAes256Attr);
        append_transform(sa.body, false, 1, 28, {});
        append_transform(sa.body, false, 2, 7, {});
        append_transform(sa.body, false, 6, 37, {});
        append_transform(sa.body, false, 4, 32, {});
        append_transform(sa.body, true, 4, 31, {});
        payloads.push_back(std::move(sa));
    }

    // 2. KE payload
    {
        IkePayload ke;
        ke.payload_type = kPayloadKE;
        ke.body.reserve(60);
        write_be16(ke.body, 32);
        write_be16(ke.body, 0);
        ke.body.insert(ke.body.end(), public_key.begin(), public_key.end());
        payloads.push_back(std::move(ke));
    }

    // 3. Ni payload
    {
        IkePayload ni;
        ni.payload_type = kPayloadNonce;
        ni.body.assign(nonce.begin(), nonce.end());
        payloads.push_back(std::move(ni));
    }

    // 4. Notify payloads
    static constexpr std::array<std::uint8_t, 20> kZeroNatHash{};
    payloads.push_back(make_notify_payload(kNotifyNatDetSourceIp, kZeroNatHash));
    payloads.push_back(make_notify_payload(kNotifyNatDetDestIp, kZeroNatHash));
    payloads.push_back(make_notify_payload(kNotifyFragSupported, {}));
    if (pin_pairing) {
        static constexpr std::array<std::uint8_t, 2> kSpake2CapData{0x2a, 0xf9};
        payloads.push_back(make_notify_payload(kNotifySpake2Cap, kSpake2CapData));
        payloads.push_back(make_notify_payload(kNotifyUsePpk, {}));
    }
    payloads.push_back(make_notify_payload(kNotifyIntermediateSupported, {}));

    const std::vector<std::uint8_t> chain = encode_ike_payload_chain(payloads);
    static constexpr std::array<std::uint8_t, 8> kZeroSpi{};
    return encode_ike_packet(
        initiator_spi, kZeroSpi, kPayloadSA, kIkeVersion2,
        kExchangeSaInit, kFlagInitiator, 0, chain);
}

IkeSaInitResponse parse_watch_sa_response(
    std::span<const std::uint8_t> packet,
    std::span<const std::uint8_t, 8> expected_initiator_spi,
    bool pin_pairing) {
    if (packet.size() < kMinSaInitPacketSize || packet.size() > kMaxSaInitResponseSize) {
        throw std::invalid_argument("IKE_SA_INIT response packet size out of bounds");
    }

    IkePacket decoded = decode_ike_packet(packet);
    PayloadWiper wiper{decoded.payloads};

    if (decoded.version != kIkeVersion2) {
        throw std::invalid_argument("IKE_SA_INIT response version must be 0x20");
    }
    if (!std::equal(expected_initiator_spi.begin(), expected_initiator_spi.end(),
                    decoded.initiator_spi.begin())) {
        throw std::invalid_argument("IKE_SA_INIT response initiator SPI mismatch");
    }
    const bool zero_rspi = std::all_of(
        decoded.responder_spi.begin(), decoded.responder_spi.end(),
        [](std::uint8_t b) { return b == 0; });
    if (zero_rspi) {
        throw std::invalid_argument("IKE_SA_INIT response responder SPI must be non-zero");
    }
    if (decoded.exchange_type != kExchangeSaInit ||
        decoded.flags != kFlagResponse ||
        decoded.message_id != 0) {
        throw std::invalid_argument("Unexpected IKE_SA_INIT response header fields");
    }

    bool seen_sa = false;
    bool seen_ke = false;
    bool seen_nr = false;
    bool seen_childless = false;
    bool seen_intermediate = false;
    bool seen_spake2_cap = false;
    bool seen_use_ppk = false;

    IkeSaInitResponse response;
    std::copy_n(decoded.responder_spi.begin(), 8, response.responder_spi.begin());

    for (const auto& payload : decoded.payloads) {
        switch (payload.payload_type) {
            case kPayloadSA: {
                if (seen_sa) {
                    throw std::invalid_argument("Duplicate SA payload in IKE_SA_INIT response");
                }
                validate_selected_sa(payload.body);
                seen_sa = true;
                break;
            }
            case kPayloadKE: {
                if (seen_ke) {
                    throw std::invalid_argument("Duplicate KE payload in IKE_SA_INIT response");
                }
                static constexpr std::array<std::uint8_t, 4> kExpectedKePrefix{0x00, 0x20, 0x00, 0x00};
                if (payload.body.size() != 60 ||
                    !std::equal(kExpectedKePrefix.begin(), kExpectedKePrefix.end(), payload.body.begin())) {
                    throw std::invalid_argument("Invalid KE payload in IKE_SA_INIT response");
                }
                std::copy_n(payload.body.begin() + 4, 56, response.public_key.begin());
                seen_ke = true;
                break;
            }
            case kPayloadNonce: {
                if (seen_nr) {
                    throw std::invalid_argument("Duplicate Nr payload in IKE_SA_INIT response");
                }
                if (payload.body.size() != 32) {
                    throw std::invalid_argument("Invalid Nr payload length in IKE_SA_INIT response");
                }
                std::copy_n(payload.body.begin(), 32, response.nonce.begin());
                seen_nr = true;
                break;
            }
            case kPayloadNotify: {
                if (payload.body.size() < 4) {
                    throw std::invalid_argument("Truncated Notify payload");
                }
                const std::uint8_t proto_id = payload.body[0];
                const std::uint8_t spi_size = payload.body[1];
                const std::uint16_t notify_type = read_be16(payload.body, 2);
                if (notify_type < 0x4000) {
                    throw std::invalid_argument("Error notification received in IKE_SA_INIT response");
                }
                if (spi_size != 0) {
                    throw std::invalid_argument("Notify payload must have spi_size == 0");
                }
                const bool valid_proto = (notify_type == kNotifyChildlessSupported)
                    ? (proto_id == 0 || proto_id == 1)
                    : (proto_id == 0);
                if (!valid_proto) {
                    throw std::invalid_argument("Invalid Notify protocol_id");
                }

                if (notify_type == kNotifyChildlessSupported) {
                    seen_childless = true;
                } else if (notify_type == kNotifyIntermediateSupported) {
                    seen_intermediate = true;
                } else if (notify_type == kNotifySpake2Cap) {
                    if (payload.body.size() == 6 &&
                        payload.body[4] == 0x2a && payload.body[5] == 0xf9) {
                        seen_spake2_cap = true;
                    } else if (pin_pairing) {
                        throw std::invalid_argument("Invalid 0x4028 Notify payload data");
                    }
                } else if (notify_type == kNotifyUsePpk) {
                    if (payload.body.size() == 4) {
                        seen_use_ppk = true;
                    } else if (pin_pairing) {
                        throw std::invalid_argument("Invalid USE_PPK Notify payload length");
                    }
                }
                break;
            }
            case kPayloadSK:
            case kPayloadSKF:
                throw std::invalid_argument("Unexpected encrypted payload in IKE_SA_INIT response");
            default:
                if (payload.critical) {
                    throw std::invalid_argument("Unsupported critical payload in IKE_SA_INIT response");
                }
                break;
        }
    }

    if (!seen_sa || !seen_ke || !seen_nr) {
        throw std::invalid_argument("Missing required SA/KE/Nr payload in IKE_SA_INIT response");
    }
    if (!seen_childless || !seen_intermediate) {
        throw std::invalid_argument("Missing required childless/intermediate notification");
    }
    if (pin_pairing && (!seen_spake2_cap || !seen_use_ppk)) {
        throw std::invalid_argument("Missing required PIN pairing notifications");
    }

    return response;
}

}  // namespace aw
