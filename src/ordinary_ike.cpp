#include "aw/ordinary_ike.hpp"

#include "aw/crypto.hpp"
#include "aw/ike.hpp"
#include "aw/link_director.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aw {
namespace {

constexpr std::uint8_t kIkeVersion20 = 0x20;
constexpr std::uint8_t kIkeExchangeSaInit = 34;
constexpr std::uint8_t kIkeFlagInitiator = 0x08;
constexpr std::uint8_t kIkeFlagResponse = 0x20;

constexpr std::uint8_t kPayloadSa = 33;
constexpr std::uint8_t kPayloadKe = 34;
constexpr std::uint8_t kPayloadIdi = 35;
constexpr std::uint8_t kPayloadIdr = 36;
constexpr std::uint8_t kPayloadAuth = 39;
constexpr std::uint8_t kPayloadNonce = 40;
constexpr std::uint8_t kPayloadNotify = 41;
constexpr std::uint8_t kPayloadTsi = 44;
constexpr std::uint8_t kPayloadTsr = 45;
constexpr std::uint8_t kPayloadCp = 47;

constexpr std::size_t kSaInitRequestLength = 274;
constexpr std::size_t kSaInitResponseLength = 266;
constexpr std::size_t kMlKem768PublicKeyLength = 1184;
constexpr std::size_t kMlKem768CiphertextLength = 1088;
constexpr std::size_t kIkeAuthIdentityLength = 148;
constexpr std::size_t kIkeAuthBodyLength = 76;
constexpr std::size_t kIntermediateAuthLength = 64;

constexpr std::array<std::uint8_t, 60> kRequestSaBody = {
    0x00, 0x00, 0x00, 0x3c, 0x01, 0x01, 0x00, 0x06,
    0x03, 0x00, 0x00, 0x0c, 0x01, 0x00, 0x00, 0x14, 0x80, 0x0e, 0x01, 0x00,
    0x03, 0x00, 0x00, 0x08, 0x01, 0x00, 0x00, 0x1c,
    0x03, 0x00, 0x00, 0x08, 0x02, 0x00, 0x00, 0x07,
    0x03, 0x00, 0x00, 0x08, 0x06, 0x00, 0x00, 0x24,
    0x03, 0x00, 0x00, 0x08, 0x04, 0x00, 0x00, 0x20,
    0x00, 0x00, 0x00, 0x08, 0x04, 0x00, 0x00, 0x1f,
};

constexpr std::array<std::uint8_t, 44> kResponseSaBody = {
    0x00, 0x00, 0x00, 0x2c, 0x01, 0x01, 0x00, 0x04,
    0x03, 0x00, 0x00, 0x0c, 0x01, 0x00, 0x00, 0x14, 0x80, 0x0e, 0x01, 0x00,
    0x03, 0x00, 0x00, 0x08, 0x02, 0x00, 0x00, 0x07,
    0x03, 0x00, 0x00, 0x08, 0x06, 0x00, 0x00, 0x24,
    0x00, 0x00, 0x00, 0x08, 0x04, 0x00, 0x00, 0x20,
};

constexpr std::array<std::uint8_t, 60> kTrafficSelectorsBody = {
    0x02, 0x00, 0x00, 0x00,
    // TS1: IPv6_ADDR_RANGE (8), proto 0, len 40, ports 0..65535, :: .. ffff:...:ffff
    0x08, 0x00, 0x00, 0x28, 0x00, 0x00, 0xff, 0xff,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    // TS2: IPv4_ADDR_RANGE (7), proto 0, len 16, ports 0..65535, 0.0.0.0 .. 255.255.255.255
    0x07, 0x00, 0x00, 0x10, 0x00, 0x00, 0xff, 0xff,
    0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0xff,
};

constexpr std::array<std::uint8_t, 12> kEd25519AuthPrefix = {
    0x0e, 0x00, 0x00, 0x00, 0x07, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
};

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* pkey) const noexcept { EVP_PKEY_free(pkey); }
};

struct EvpMdCtxDeleter {
    void operator()(EVP_MD_CTX* ctx) const noexcept { EVP_MD_CTX_free(ctx); }
};

using UniqueEvpPkey = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using UniqueEvpMdCtx = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;

[[nodiscard]] bool is_all_zero(std::span<const std::uint8_t> bytes) noexcept {
    return std::all_of(bytes.begin(), bytes.end(), [](std::uint8_t b) { return b == 0U; });
}

[[nodiscard]] std::uint16_t read_be16(std::span<const std::uint8_t> bytes, std::size_t offset) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(bytes[offset]) << 8U) |
                                      static_cast<std::uint16_t>(bytes[offset + 1U]));
}

void append_be16(std::vector<std::uint8_t>& out, std::uint16_t v) {
    out.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xffU));
    out.push_back(static_cast<std::uint8_t>(v & 0xffU));
}

void append_be32(std::vector<std::uint8_t>& out, std::uint32_t v) {
    out.push_back(static_cast<std::uint8_t>((v >> 24U) & 0xffU));
    out.push_back(static_cast<std::uint8_t>((v >> 16U) & 0xffU));
    out.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xffU));
    out.push_back(static_cast<std::uint8_t>(v & 0xffU));
}

[[nodiscard]] IkePayload make_payload(std::uint8_t type, std::span<const std::uint8_t> body) {
    IkePayload p{};
    p.payload_type = type;
    p.body.assign(body.begin(), body.end());
    return p;
}

[[nodiscard]] IkePayload make_notify(std::uint16_t notify_type, std::span<const std::uint8_t> data = {},
                                     std::uint8_t proto_id = 0) {
    std::vector<std::uint8_t> body;
    body.reserve(4U + data.size());
    body.push_back(proto_id);
    body.push_back(0x00);
    append_be16(body, notify_type);
    body.insert(body.end(), data.begin(), data.end());
    return make_payload(kPayloadNotify, body);
}

[[nodiscard]] IkePayload make_notify_u8(std::uint16_t notify_type, std::uint8_t value) {
    const std::array<std::uint8_t, 1> data{value};
    return make_notify(notify_type, data);
}

[[nodiscard]] IkePayload make_notify_str(std::uint16_t notify_type, std::string_view text) {
    return make_notify(
        notify_type,
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(text.data()), text.size()));
}

[[nodiscard]] std::vector<std::uint8_t> make_x448_ke_body(std::span<const std::uint8_t, 56> public_key) {
    std::vector<std::uint8_t> body;
    body.reserve(60U);
    body.push_back(0x00);
    body.push_back(0x20);
    body.push_back(0x00);
    body.push_back(0x00);
    body.insert(body.end(), public_key.begin(), public_key.end());
    return body;
}

void validate_notify_payload(const IkePayload& p, std::uint16_t expected_type, std::uint8_t expected_proto,
                             std::size_t expected_data_len) {
    if (p.critical || p.payload_type != kPayloadNotify || p.body.size() != 4U + expected_data_len) {
        throw std::invalid_argument("unexpected IKE notify payload structure");
    }
    if (p.body[0] != expected_proto || p.body[1] != 0x00 || read_be16(p.body, 2) != expected_type) {
        throw std::invalid_argument("unexpected IKE notify header fields");
    }
}

void validate_notify_exact(const IkePayload& p, std::uint16_t expected_type,
                           std::span<const std::uint8_t> expected_data) {
    validate_notify_payload(p, expected_type, 0x00, expected_data.size());
    if (!std::equal(expected_data.begin(), expected_data.end(), p.body.begin() + 4)) {
        throw std::invalid_argument("unexpected IKE notify payload data");
    }
}

[[nodiscard]] std::vector<std::uint8_t> make_cfg_request_body() {
    std::vector<std::uint8_t> body(44U, 0x00);
    body[0] = 0x01;
    body[4] = 0x65;
    body[5] = 0x66;
    body[6] = 0x00;
    body[7] = 0x10;
    body[24] = 0x65;
    body[25] = 0x67;
    body[26] = 0x00;
    body[27] = 0x10;
    return body;
}

[[nodiscard]] std::vector<std::uint8_t> make_cfg_reply_body(
    std::span<const std::uint8_t, 16> initiator_addr, std::span<const std::uint8_t, 16> responder_addr) {
    std::vector<std::uint8_t> body;
    body.reserve(44U);
    body.insert(body.end(), {0x02, 0x00, 0x00, 0x00});
    body.insert(body.end(), {0x65, 0x66, 0x00, 0x10});
    body.insert(body.end(), initiator_addr.begin(), initiator_addr.end());
    body.insert(body.end(), {0x65, 0x67, 0x00, 0x10});
    body.insert(body.end(), responder_addr.begin(), responder_addr.end());
    return body;
}

[[nodiscard]] std::vector<std::uint8_t> make_request_child_sa_body(
    std::span<const std::uint8_t, 4> child_spi) {
    std::vector<std::uint8_t> body;
    body.reserve(40U);
    body.insert(body.end(), {0x00, 0x00, 0x00, 0x28, 0x01, 0x03, 0x04, 0x03});
    body.insert(body.end(), child_spi.begin(), child_spi.end());
    body.insert(body.end(), {0x03, 0x00, 0x00, 0x0c, 0x01, 0x00, 0x00, 0x1e, 0x80, 0x0e, 0x01, 0x00});
    body.insert(body.end(), {0x03, 0x00, 0x00, 0x08, 0x01, 0x00, 0x00, 0x1f});
    body.insert(body.end(), {0x00, 0x00, 0x00, 0x08, 0x05, 0x00, 0x00, 0x00});
    return body;
}

[[nodiscard]] std::vector<std::uint8_t> make_response_child_sa_body(
    std::span<const std::uint8_t, 4> child_spi) {
    std::vector<std::uint8_t> body;
    body.reserve(32U);
    body.insert(body.end(), {0x00, 0x00, 0x00, 0x20, 0x01, 0x03, 0x04, 0x02});
    body.insert(body.end(), child_spi.begin(), child_spi.end());
    body.insert(body.end(), {0x03, 0x00, 0x00, 0x0c, 0x01, 0x00, 0x00, 0x1e, 0x80, 0x0e, 0x01, 0x00});
    body.insert(body.end(), {0x00, 0x00, 0x00, 0x08, 0x05, 0x00, 0x00, 0x00});
    return body;
}

void append_metadata_notifies(std::vector<IkePayload>& payloads, const OrdinaryResponderProfile& profile) {
    const std::array<std::uint8_t, 2> version{0x00, 0x18};
    const std::array<std::uint8_t, 8> zero_flags{};
    payloads.push_back(make_notify(0xbdda, version));
    payloads.push_back(make_notify_str(0xbddb, profile.device_name));
    payloads.push_back(make_notify_str(0xbddc, profile.build_version));
    payloads.push_back(make_notify_u8(0xbdde, profile.device_type));
    payloads.push_back(make_notify_u8(0xbe3d, profile.keys_after_first_unlock ? 0x80 : 0x00));
    payloads.push_back(make_notify(0xbddd, zero_flags));
    payloads.push_back(make_notify_u8(0xc8c9, profile.always_on_wifi ? 0x01 : 0x00));
    payloads.push_back(make_notify_str(0xbdd9, profile.local_prelude));
}

}  // namespace

std::vector<std::uint8_t> encode_ordinary_sa_init_request(
    std::span<const std::uint8_t, 8> initiator_spi, std::span<const std::uint8_t, 32> nonce,
    std::span<const std::uint8_t, 56> public_key) {
    if (is_all_zero(initiator_spi)) {
        throw std::invalid_argument("IKE_SA_INIT initiator SPI must be non-zero");
    }
    if (is_all_zero(public_key)) {
        throw std::invalid_argument("IKE_SA_INIT X448 public key must be non-zero");
    }

    const std::array<std::uint8_t, 8> zero_spi{};
    const std::array<std::uint8_t, 20> zero_nat_hash{};
    const std::array<std::uint8_t, 2> sig_hash_algs{0x00, 0x05};

    std::vector<IkePayload> payloads;
    payloads.reserve(8U);
    payloads.push_back(make_payload(kPayloadSa, kRequestSaBody));
    payloads.push_back(make_payload(kPayloadKe, make_x448_ke_body(public_key)));
    payloads.push_back(make_payload(kPayloadNonce, nonce));
    payloads.push_back(make_notify(0x4004, zero_nat_hash));
    payloads.push_back(make_notify(0x4005, zero_nat_hash));
    payloads.push_back(make_notify(0x402e));
    payloads.push_back(make_notify(0x402f, sig_hash_algs));
    payloads.push_back(make_notify(0x4036));

    const auto payload_bytes = encode_ike_payload_chain(payloads);
    return encode_ike_packet(initiator_spi, zero_spi, kPayloadSa, kIkeVersion20, kIkeExchangeSaInit,
                             kIkeFlagInitiator, 0U, payload_bytes);
}

std::vector<std::uint8_t> encode_ordinary_sa_init_response(
    std::span<const std::uint8_t, 8> initiator_spi, std::span<const std::uint8_t, 8> responder_spi,
    std::span<const std::uint8_t, 32> nonce, std::span<const std::uint8_t, 56> public_key) {
    if (is_all_zero(initiator_spi) || is_all_zero(responder_spi)) {
        throw std::invalid_argument("IKE_SA_INIT SPIs must be non-zero");
    }
    if (is_all_zero(public_key)) {
        throw std::invalid_argument("IKE_SA_INIT X448 public key must be non-zero");
    }

    const std::array<std::uint8_t, 20> zero_nat_hash{};
    const std::array<std::uint8_t, 2> sig_hash_algs{0x00, 0x05};

    std::vector<IkePayload> payloads;
    payloads.reserve(9U);
    payloads.push_back(make_payload(kPayloadSa, kResponseSaBody));
    payloads.push_back(make_payload(kPayloadKe, make_x448_ke_body(public_key)));
    payloads.push_back(make_payload(kPayloadNonce, nonce));
    payloads.push_back(make_notify(0x4004, zero_nat_hash));
    payloads.push_back(make_notify(0x4005, zero_nat_hash));
    payloads.push_back(make_notify(0x402e));
    payloads.push_back(make_notify(0x402f, sig_hash_algs));
    payloads.push_back(make_notify(0x4022));
    payloads.push_back(make_notify(0x4036));

    const auto payload_bytes = encode_ike_payload_chain(payloads);
    return encode_ike_packet(initiator_spi, responder_spi, kPayloadSa, kIkeVersion20, kIkeExchangeSaInit,
                             kIkeFlagResponse, 0U, payload_bytes);
}

OrdinarySaInit parse_ordinary_sa_init_request(std::span<const std::uint8_t> packet) {
    if (packet.size() != kSaInitRequestLength) {
        throw std::invalid_argument("invalid ordinary IKE_SA_INIT request length");
    }

    const IkePacket decoded = decode_ike_packet(packet);
    if (decoded.version != kIkeVersion20 || decoded.exchange_type != kIkeExchangeSaInit ||
        decoded.flags != kIkeFlagInitiator || decoded.message_id != 0U ||
        decoded.next_payload != kPayloadSa) {
        throw std::invalid_argument("unexpected ordinary IKE_SA_INIT request header");
    }
    if (decoded.initiator_spi.size() != 8U || is_all_zero(decoded.initiator_spi) ||
        decoded.responder_spi.size() != 8U || !is_all_zero(decoded.responder_spi)) {
        throw std::invalid_argument("invalid SPIs in ordinary IKE_SA_INIT request");
    }
    if (decoded.payloads.size() != 8U) {
        throw std::invalid_argument("unexpected payload count in ordinary IKE_SA_INIT request");
    }

    const auto& sa = decoded.payloads[0];
    if (sa.critical || sa.payload_type != kPayloadSa || sa.body.size() != kRequestSaBody.size() ||
        !std::equal(kRequestSaBody.begin(), kRequestSaBody.end(), sa.body.begin())) {
        throw std::invalid_argument("unexpected SA payload in ordinary IKE_SA_INIT request");
    }

    const auto& ke = decoded.payloads[1];
    if (ke.critical || ke.payload_type != kPayloadKe || ke.body.size() != 60U ||
        ke.body[0] != 0x00 || ke.body[1] != 0x20 || ke.body[2] != 0x00 || ke.body[3] != 0x00) {
        throw std::invalid_argument("unexpected KE payload in ordinary IKE_SA_INIT request");
    }
    if (is_all_zero(std::span<const std::uint8_t>(ke.body).subspan(4, 56))) {
        throw std::invalid_argument("all-zero X448 public key in ordinary IKE_SA_INIT request");
    }

    const auto& nonce = decoded.payloads[2];
    if (nonce.critical || nonce.payload_type != kPayloadNonce || nonce.body.size() != 32U) {
        throw std::invalid_argument("unexpected Nonce payload in ordinary IKE_SA_INIT request");
    }

    validate_notify_payload(decoded.payloads[3], 0x4004, 0x00, 20U);
    validate_notify_payload(decoded.payloads[4], 0x4005, 0x00, 20U);
    validate_notify_payload(decoded.payloads[5], 0x402e, 0x00, 0U);
    const std::array<std::uint8_t, 2> expected_sig_algs{0x00, 0x05};
    validate_notify_exact(decoded.payloads[6], 0x402f, expected_sig_algs);
    validate_notify_payload(decoded.payloads[7], 0x4036, 0x00, 0U);

    OrdinarySaInit out{};
    std::copy_n(decoded.initiator_spi.begin(), 8, out.initiator_spi.begin());
    std::copy_n(ke.body.begin() + 4, 56, out.public_key.begin());
    std::copy_n(nonce.body.begin(), 32, out.nonce.begin());
    return out;
}

OrdinarySaInit parse_ordinary_sa_init_response(
    std::span<const std::uint8_t> packet, std::span<const std::uint8_t, 8> expected_initiator_spi) {
    if (packet.size() != kSaInitResponseLength) {
        throw std::invalid_argument("invalid ordinary IKE_SA_INIT response length");
    }

    const IkePacket decoded = decode_ike_packet(packet);
    if (decoded.version != kIkeVersion20 || decoded.exchange_type != kIkeExchangeSaInit ||
        decoded.flags != kIkeFlagResponse || decoded.message_id != 0U ||
        decoded.next_payload != kPayloadSa) {
        throw std::invalid_argument("unexpected ordinary IKE_SA_INIT response header");
    }
    if (decoded.initiator_spi.size() != 8U ||
        !std::equal(expected_initiator_spi.begin(), expected_initiator_spi.end(),
                    decoded.initiator_spi.begin()) ||
        is_all_zero(decoded.initiator_spi)) {
        throw std::invalid_argument("initiator SPI mismatch in ordinary IKE_SA_INIT response");
    }
    if (decoded.responder_spi.size() != 8U || is_all_zero(decoded.responder_spi)) {
        throw std::invalid_argument("invalid responder SPI in ordinary IKE_SA_INIT response");
    }
    if (decoded.payloads.size() != 9U) {
        throw std::invalid_argument("unexpected payload count in ordinary IKE_SA_INIT response");
    }

    const auto& sa = decoded.payloads[0];
    if (sa.critical || sa.payload_type != kPayloadSa || sa.body.size() != kResponseSaBody.size() ||
        !std::equal(kResponseSaBody.begin(), kResponseSaBody.end(), sa.body.begin())) {
        throw std::invalid_argument("unexpected SA payload in ordinary IKE_SA_INIT response");
    }

    const auto& ke = decoded.payloads[1];
    if (ke.critical || ke.payload_type != kPayloadKe || ke.body.size() != 60U ||
        ke.body[0] != 0x00 || ke.body[1] != 0x20 || ke.body[2] != 0x00 || ke.body[3] != 0x00) {
        throw std::invalid_argument("unexpected KE payload in ordinary IKE_SA_INIT response");
    }
    if (is_all_zero(std::span<const std::uint8_t>(ke.body).subspan(4, 56))) {
        throw std::invalid_argument("all-zero X448 public key in ordinary IKE_SA_INIT response");
    }

    const auto& nonce = decoded.payloads[2];
    if (nonce.critical || nonce.payload_type != kPayloadNonce || nonce.body.size() != 32U) {
        throw std::invalid_argument("unexpected Nonce payload in ordinary IKE_SA_INIT response");
    }

    validate_notify_payload(decoded.payloads[3], 0x4004, 0x00, 20U);
    validate_notify_payload(decoded.payloads[4], 0x4005, 0x00, 20U);
    validate_notify_payload(decoded.payloads[5], 0x402e, 0x00, 0U);
    const std::array<std::uint8_t, 2> expected_sig_algs{0x00, 0x05};
    validate_notify_exact(decoded.payloads[6], 0x402f, expected_sig_algs);

    std::uint8_t capability_flags = 0U;
    const auto& cap = decoded.payloads[7];
    if (cap.critical || cap.payload_type != kPayloadNotify || cap.body.size() != 4U || cap.body[1] != 0x00) {
        throw std::invalid_argument("unexpected capability notify in ordinary IKE_SA_INIT response");
    }
    const std::uint16_t cap_type = read_be16(cap.body, 2);
    if (cap_type == 0x4022U && (cap.body[0] == 0x00 || cap.body[0] == 0x01)) {
        capability_flags = kOrdinaryCapabilityChildless;
    } else if (cap_type == 0x4033U && cap.body[0] == 0x00) {
        capability_flags = kOrdinaryCapabilityUsePpk;
    } else {
        throw std::invalid_argument("unsupported capability notify in ordinary IKE_SA_INIT response");
    }

    validate_notify_payload(decoded.payloads[8], 0x4036, 0x00, 0U);

    OrdinarySaInit out{};
    std::copy_n(decoded.initiator_spi.begin(), 8, out.initiator_spi.begin());
    std::copy_n(decoded.responder_spi.begin(), 8, out.responder_spi.begin());
    std::copy_n(ke.body.begin() + 4, 56, out.public_key.begin());
    std::copy_n(nonce.body.begin(), 32, out.nonce.begin());
    out.capability_flags = capability_flags;
    return out;
}

std::vector<std::uint8_t> encode_ordinary_mlkem768_ke(std::span<const std::uint8_t> key_exchange) {
    if (key_exchange.size() != kMlKem768PublicKeyLength &&
        key_exchange.size() != kMlKem768CiphertextLength) {
        throw std::invalid_argument("ML-KEM-768 key exchange length must be 1184 or 1088 bytes");
    }
    const std::uint16_t total_len = static_cast<std::uint16_t>(8U + key_exchange.size());
    std::vector<std::uint8_t> out;
    out.reserve(total_len);
    out.push_back(0x00);
    out.push_back(0x00);
    append_be16(out, total_len);
    out.push_back(0x00);
    out.push_back(0x24);
    out.push_back(0x00);
    out.push_back(0x00);
    out.insert(out.end(), key_exchange.begin(), key_exchange.end());
    return out;
}

std::vector<std::uint8_t> parse_ordinary_mlkem768_ke(std::span<const std::uint8_t> payload,
                                                    std::size_t expected_length) {
    if (expected_length != kMlKem768PublicKeyLength &&
        expected_length != kMlKem768CiphertextLength) {
        throw std::invalid_argument("expected ML-KEM-768 length must be 1184 or 1088 bytes");
    }
    const std::size_t total_len = 8U + expected_length;
    if (payload.size() != total_len) {
        throw std::invalid_argument("ML-KEM-768 KE payload length mismatch");
    }
    if (payload[0] != 0x00 || payload[1] != 0x00 || read_be16(payload, 2) != total_len ||
        payload[4] != 0x00 || payload[5] != 0x24 || payload[6] != 0x00 || payload[7] != 0x00) {
        throw std::invalid_argument("invalid ML-KEM-768 KE payload header");
    }
    return std::vector<std::uint8_t>(payload.begin() + 8, payload.end());
}

std::vector<std::uint8_t> ordinary_service_identifier(bool class_c) {
    const std::string_view suffix = class_c ? "com.apple.networkrelay.companionlink.classC"
                                            : "com.apple.networkrelay.companionlink.classD";
    std::vector<std::uint8_t> out;
    out.reserve(4U + suffix.size());
    out.push_back(0x0b);
    out.push_back(0x00);
    out.push_back(0x00);
    out.push_back(0x00);
    out.insert(out.end(), suffix.begin(), suffix.end());
    return out;
}

std::vector<std::uint8_t> encode_ordinary_ike_auth_request(
    std::span<const std::uint8_t> identity_body, std::span<const std::uint8_t> auth_body,
    std::span<const std::uint8_t, 4> child_spi, bool class_c) {
    if (identity_body.size() != kIkeAuthIdentityLength) {
        throw std::invalid_argument("IKE_AUTH request identity body must be 148 bytes");
    }
    if (auth_body.size() != kIkeAuthBodyLength) {
        throw std::invalid_argument("IKE_AUTH request AUTH body must be 76 bytes");
    }
    if (is_all_zero(child_spi)) {
        throw std::invalid_argument("IKE_AUTH request child SPI must be non-zero");
    }

    std::vector<IkePayload> payloads;
    payloads.reserve(12U);
    payloads.push_back(make_payload(kPayloadIdi, identity_body));
    payloads.push_back(make_notify(0x4000));
    payloads.push_back(make_payload(kPayloadIdr, ordinary_service_identifier(class_c)));
    payloads.push_back(make_payload(kPayloadAuth, auth_body));
    payloads.push_back(make_payload(kPayloadCp, make_cfg_request_body()));
    payloads.push_back(make_notify(0x4007));
    payloads.push_back(make_notify(0x400a));
    payloads.push_back(make_notify(0x400b));
    payloads.push_back(make_payload(kPayloadSa, make_request_child_sa_body(child_spi)));
    payloads.push_back(make_payload(kPayloadTsi, kTrafficSelectorsBody));
    payloads.push_back(make_payload(kPayloadTsr, kTrafficSelectorsBody));
    payloads.push_back(make_notify(0xc350));

    return encode_ike_payload_chain(payloads);
}

std::array<std::uint8_t, 4> parse_ordinary_ike_auth_request(
    std::span<const std::uint8_t> plaintext, std::span<const std::uint8_t> identity_body,
    std::span<const std::uint8_t> auth_body, bool class_c) {
    const auto payloads = parse_ike_payload_chain(kPayloadIdi, plaintext);
    if (payloads.size() != 12U) {
        throw std::invalid_argument("unexpected payload count in IKE_AUTH request");
    }
    const auto& sa = payloads[8];
    if (sa.critical || sa.payload_type != kPayloadSa || sa.body.size() != 40U) {
        throw std::invalid_argument("missing Child SA payload in IKE_AUTH request");
    }

    std::array<std::uint8_t, 4> child_spi{};
    std::copy_n(sa.body.begin() + 8, 4, child_spi.begin());

    const auto expected = encode_ordinary_ike_auth_request(identity_body, auth_body, child_spi, class_c);
    if (plaintext.size() != expected.size() ||
        !std::equal(plaintext.begin(), plaintext.end(), expected.begin())) {
        throw std::invalid_argument("IKE_AUTH request payload chain does not match expected profile");
    }
    return child_spi;
}

std::vector<std::uint8_t> encode_ordinary_ike_auth_response(
    std::span<const std::uint8_t> identity_body, std::span<const std::uint8_t> auth_body,
    std::span<const std::uint8_t, 4> child_spi, const OrdinaryResponderProfile& profile, bool class_c) {
    if (identity_body.empty()) {
        throw std::invalid_argument("IKE_AUTH response identity body must not be empty");
    }
    if (auth_body.size() != kIkeAuthBodyLength) {
        throw std::invalid_argument("IKE_AUTH response AUTH body must be 76 bytes");
    }
    if (is_all_zero(child_spi)) {
        throw std::invalid_argument("IKE_AUTH response child SPI must be non-zero");
    }

    const auto& init_addr = class_c ? profile.initiator_class_c : profile.initiator_class_d;
    const auto& resp_addr = class_c ? profile.responder_class_c : profile.responder_class_d;

    std::vector<IkePayload> payloads;
    payloads.reserve(24U);
    payloads.push_back(make_notify(0x4000));
    payloads.push_back(make_payload(kPayloadIdr, identity_body));
    payloads.push_back(make_payload(kPayloadAuth, auth_body));
    payloads.push_back(make_payload(kPayloadCp, make_cfg_reply_body(init_addr, resp_addr)));
    payloads.push_back(make_notify(0x4007));
    payloads.push_back(make_notify(0x400a));
    payloads.push_back(make_notify(0x400b));
    payloads.push_back(make_payload(kPayloadSa, make_response_child_sa_body(child_spi)));
    payloads.push_back(make_payload(kPayloadTsi, kTrafficSelectorsBody));
    payloads.push_back(make_payload(kPayloadTsr, kTrafficSelectorsBody));
    payloads.push_back(make_notify(0xc350));
    append_metadata_notifies(payloads, profile);
    payloads.push_back(make_notify(0xc671, profile.initiator_class_d));
    payloads.push_back(make_notify(0xc672, profile.responder_class_d));
    payloads.push_back(make_notify(0xc67b, profile.initiator_class_c));
    payloads.push_back(make_notify(0xc67c, profile.responder_class_c));
    if (!profile.ids_device_id.empty()) {
        payloads.push_back(make_notify(0xbddf, profile.ids_device_id));
    }

    return encode_ike_payload_chain(payloads);
}

std::array<std::uint8_t, 4> parse_ordinary_ike_auth_response(
    std::span<const std::uint8_t> plaintext, std::span<const std::uint8_t> identity_body,
    std::span<const std::uint8_t> auth_body, const OrdinaryResponderProfile& profile, bool class_c) {
    const auto payloads = parse_ike_payload_chain(kPayloadNotify, plaintext);
    if (payloads.size() < 23U) {
        throw std::invalid_argument("unexpected payload count in IKE_AUTH response");
    }
    const auto& sa = payloads[7];
    if (sa.critical || sa.payload_type != kPayloadSa || sa.body.size() != 32U) {
        throw std::invalid_argument("missing Child SA payload in IKE_AUTH response");
    }

    std::array<std::uint8_t, 4> child_spi{};
    std::copy_n(sa.body.begin() + 8, 4, child_spi.begin());

    const auto expected =
        encode_ordinary_ike_auth_response(identity_body, auth_body, child_spi, profile, class_c);
    if (plaintext.size() != expected.size() ||
        !std::equal(plaintext.begin(), plaintext.end(), expected.begin())) {
        throw std::invalid_argument("IKE_AUTH response payload chain does not match expected profile");
    }
    return child_spi;
}

std::vector<std::uint8_t> encode_ordinary_metadata_plaintext(const OrdinaryResponderProfile& profile) {
    std::vector<IkePayload> payloads;
    payloads.reserve(9U);
    append_metadata_notifies(payloads, profile);
    if (!profile.ids_device_id.empty()) {
        payloads.push_back(make_notify(0xbddf, profile.ids_device_id));
    }
    return encode_ike_payload_chain(payloads);
}

std::vector<std::uint8_t> encode_class_c_unlock_plaintext(bool unlocked) {
    const std::array<IkePayload, 1> payloads{make_notify_u8(0xbe3d, unlocked ? 0x80 : 0x00)};
    return encode_ike_payload_chain(payloads);
}

std::vector<std::uint8_t> encode_link_director_plaintext(std::uint64_t identifier, int type) {
    const auto msg = encode_link_director_message(identifier, type);
    const std::array<IkePayload, 1> payloads{make_notify(0xc60e, msg)};
    return encode_ike_payload_chain(payloads);
}

std::vector<std::uint8_t> encode_link_director_plaintext_with_value(
    std::uint64_t identifier, int type, std::span<const std::uint8_t> value) {
    const auto msg = encode_link_director_message_with_value(identifier, type, value);
    const std::array<IkePayload, 1> payloads{make_notify(0xc60e, msg)};
    return encode_ike_payload_chain(payloads);
}

OrdinaryPostConnectObservation parse_ordinary_post_connect_plaintext(
    std::span<const std::uint8_t> plaintext) {
    const auto payloads = parse_ike_payload_chain(kPayloadNotify, plaintext);
    if (payloads.empty()) {
        throw std::invalid_argument("post-connect INFORMATIONAL plaintext must not be empty");
    }

    OrdinaryPostConnectObservation obs{};
    for (std::size_t i = 0; i < payloads.size(); ++i) {
        const auto& p = payloads[i];
        if (p.critical || p.payload_type != kPayloadNotify || p.body.size() < 4U) {
            throw std::invalid_argument("invalid notify payload in post-connect INFORMATIONAL");
        }
        const std::uint16_t notify_type = read_be16(p.body, 2);
        const auto data = std::span<const std::uint8_t>(p.body).subspan(4U);

        char entry[32]{};
        std::snprintf(entry, sizeof(entry), "0x%04X:%zu", static_cast<unsigned>(notify_type), data.size());
        if (!obs.notify_shape.empty()) {
            obs.notify_shape.push_back(' ');
        }
        obs.notify_shape.append(entry);

        if (notify_type == 0xbe3dU) {
            if (data.size() != 1U) {
                throw std::invalid_argument("Class-C unlock notify 0xBE3D must carry 1 byte");
            }
            obs.has_unlock = true;
            obs.unlocked = (data[0] & 0x80U) != 0U;
        } else if (notify_type == 0xc60eU) {
            obs.has_link_director = true;
            obs.link_director = describe_link_director_message(data);
        }
    }
    return obs;
}

std::vector<std::uint8_t> ordinary_ike_signed_octets(
    std::span<const std::uint8_t> sa_init_packet, std::span<const std::uint8_t, 32> opposite_nonce,
    std::span<const std::uint8_t, 64> prf_key, std::span<const std::uint8_t> identity_body,
    std::span<const std::uint8_t> initiator_intermediate_auth,
    std::span<const std::uint8_t> responder_intermediate_auth, std::uint32_t message_id) {
    if (sa_init_packet.empty()) {
        throw std::invalid_argument("SA_INIT packet must not be empty");
    }
    if (identity_body.size() < 4U) {
        throw std::invalid_argument("identity body must be at least 4 bytes");
    }
    const bool has_intermediate =
        !initiator_intermediate_auth.empty() || !responder_intermediate_auth.empty();
    if (has_intermediate && (initiator_intermediate_auth.size() != kIntermediateAuthLength ||
                             responder_intermediate_auth.size() != kIntermediateAuthLength)) {
        throw std::invalid_argument("intermediate auth spans must both be empty or 64 bytes");
    }

    auto mac = hmac_sha512(prf_key, identity_body);

    std::vector<std::uint8_t> octets;
    octets.reserve(sa_init_packet.size() + opposite_nonce.size() + mac.size() +
                   (has_intermediate ? (kIntermediateAuthLength * 2U + 4U) : 0U));
    octets.insert(octets.end(), sa_init_packet.begin(), sa_init_packet.end());
    octets.insert(octets.end(), opposite_nonce.begin(), opposite_nonce.end());
    octets.insert(octets.end(), mac.begin(), mac.end());
    OPENSSL_cleanse(mac.data(), mac.size());

    if (has_intermediate) {
        octets.insert(octets.end(), initiator_intermediate_auth.begin(), initiator_intermediate_auth.end());
        octets.insert(octets.end(), responder_intermediate_auth.begin(), responder_intermediate_auth.end());
        append_be32(octets, message_id);
    }

    return octets;
}

std::array<std::uint8_t, 64> sign_ordinary_ed25519(
    std::span<const std::uint8_t, 32> private_key, std::span<const std::uint8_t> signed_octets) {
    if (signed_octets.empty()) {
        throw std::invalid_argument("signed_octets must not be empty");
    }

    UniqueEvpPkey pkey(
        EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, private_key.data(), private_key.size()));
    if (!pkey) {
        throw std::runtime_error("invalid Ed25519 private key");
    }
    UniqueEvpMdCtx ctx(EVP_MD_CTX_new());
    if (!ctx) {
        throw std::runtime_error("failed to allocate EVP_MD_CTX");
    }
    if (EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
        throw std::runtime_error("EVP_DigestSignInit failed for Ed25519");
    }

    std::array<std::uint8_t, 64> sig{};
    std::size_t sig_len = sig.size();
    if (EVP_DigestSign(ctx.get(), sig.data(), &sig_len, signed_octets.data(), signed_octets.size()) != 1 ||
        sig_len != sig.size()) {
        throw std::runtime_error("EVP_DigestSign failed for Ed25519");
    }
    return sig;
}

bool verify_ordinary_ed25519(std::span<const std::uint8_t, 32> public_key,
                             std::span<const std::uint8_t> signed_octets,
                             std::span<const std::uint8_t, 64> signature) {
    if (signed_octets.empty()) {
        return false;
    }

    UniqueEvpPkey pkey(
        EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, public_key.data(), public_key.size()));
    if (!pkey) {
        return false;
    }
    UniqueEvpMdCtx ctx(EVP_MD_CTX_new());
    if (!ctx) {
        return false;
    }
    if (EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
        return false;
    }
    return EVP_DigestVerify(ctx.get(), signature.data(), signature.size(), signed_octets.data(),
                            signed_octets.size()) == 1;
}

std::vector<std::uint8_t> encode_ordinary_ed25519_auth_body(std::span<const std::uint8_t, 64> signature) {
    std::vector<std::uint8_t> out;
    out.reserve(kIkeAuthBodyLength);
    out.insert(out.end(), kEd25519AuthPrefix.begin(), kEd25519AuthPrefix.end());
    out.insert(out.end(), signature.begin(), signature.end());
    return out;
}

}  // namespace aw
