#include "aw/ike_protected.hpp"

#include "aw/crypto.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kIkeHeaderLength = 28;
constexpr std::size_t kSkHeaderLength = 32;
constexpr std::size_t kSkfHeaderLength = 36;
constexpr std::size_t kExplicitIvLength = 8;
constexpr std::size_t kGcmSaltLength = 4;
constexpr std::size_t kMinSkPacketLength = kSkHeaderLength + kExplicitIvLength + 1 + kAesGcmTagLength;   // 57
constexpr std::size_t kMinSkfPacketLength = kSkfHeaderLength + kExplicitIvLength + 1 + kAesGcmTagLength; // 61
constexpr std::size_t kMaxPacketLength = 65535;
constexpr std::uint8_t kPayloadTypeSK = 46;
constexpr std::uint8_t kPayloadTypeSKF = 53;
constexpr std::uint8_t kIkeVersion2 = 0x20;
constexpr std::uint8_t kValidHeaderFlagsMask = 0x28;
constexpr std::uint16_t kMaxFragments = 16;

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

constexpr std::uint16_t read_be16(std::span<const std::uint8_t> bytes, std::size_t offset) noexcept {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(bytes[offset]) << 8) |
        static_cast<std::uint16_t>(bytes[offset + 1]));
}

constexpr std::uint32_t read_be32(std::span<const std::uint8_t> bytes, std::size_t offset) noexcept {
    return (static_cast<std::uint32_t>(bytes[offset]) << 24) |
           (static_cast<std::uint32_t>(bytes[offset + 1]) << 16) |
           (static_cast<std::uint32_t>(bytes[offset + 2]) << 8) |
           static_cast<std::uint32_t>(bytes[offset + 3]);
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

std::vector<std::uint8_t> encrypt_ike_protected_packet(
    std::span<const std::uint8_t, 8> initiator_spi,
    std::span<const std::uint8_t, 8> responder_spi,
    std::span<const std::uint8_t, 36> encryption_key_material,
    std::uint8_t exchange_type,
    std::uint8_t flags,
    std::uint32_t message_id,
    std::uint8_t first_inner_payload,
    std::span<const std::uint8_t> plaintext,
    std::span<const std::uint8_t, 8> explicit_iv,
    bool fragmented,
    std::uint16_t fragment_number,
    std::uint16_t fragment_total) {
    if (exchange_type == 0) {
        throw std::invalid_argument("IKEv2 exchange_type must be non-zero");
    }
    if (plaintext.size() > kMaxPacketLength) {
        throw std::invalid_argument("IKEv2 plaintext exceeds maximum size");
    }
    if ((flags & ~kValidHeaderFlagsMask) != 0) {
        throw std::invalid_argument("IKEv2 header contains unsupported flags");
    }

    if (fragmented) {
        if (fragment_total < 1 || fragment_total > kMaxFragments ||
            fragment_number < 1 || fragment_number > fragment_total) {
            throw std::invalid_argument("Invalid SKF fragment numbering");
        }
        const bool valid_first =
            (fragment_number == 1 && first_inner_payload != 0) ||
            (fragment_number > 1 && first_inner_payload == 0);
        if (!valid_first) {
            throw std::invalid_argument("Invalid first_inner_payload for SKF fragment");
        }
    } else {
        if (fragment_number != 0 || fragment_total != 0) {
            throw std::invalid_argument("Unfragmented SK packet must have zero fragment fields");
        }
    }

    const std::size_t header_len = fragmented ? kSkfHeaderLength : kSkHeaderLength;
    const std::size_t total_len =
        header_len + kExplicitIvLength + (plaintext.size() + 1) + kAesGcmTagLength;
    if (total_len > kMaxPacketLength) {
        throw std::invalid_argument("Encrypted IKEv2 packet exceeds maximum packet length");
    }

    std::vector<std::uint8_t> packet;
    packet.reserve(total_len);
    packet.insert(packet.end(), initiator_spi.begin(), initiator_spi.end());
    packet.insert(packet.end(), responder_spi.begin(), responder_spi.end());
    packet.push_back(fragmented ? kPayloadTypeSKF : kPayloadTypeSK);
    packet.push_back(kIkeVersion2);
    packet.push_back(exchange_type);
    packet.push_back(flags);
    write_be32(packet, message_id);
    write_be32(packet, static_cast<std::uint32_t>(total_len));

    packet.push_back(first_inner_payload);
    packet.push_back(0x00);
    write_be16(packet, static_cast<std::uint16_t>(total_len - kIkeHeaderLength));
    if (fragmented) {
        write_be16(packet, fragment_number);
        write_be16(packet, fragment_total);
    }

    std::array<std::uint8_t, kAes256KeyLength> aes_key{};
    ArrayWiper<kAes256KeyLength> key_wiper{aes_key};
    std::copy_n(encryption_key_material.begin(), kAes256KeyLength, aes_key.begin());

    std::array<std::uint8_t, kAesGcmNonceLength> nonce{};
    ArrayWiper<kAesGcmNonceLength> nonce_wiper{nonce};
    std::copy_n(encryption_key_material.begin() + kAes256KeyLength, kGcmSaltLength, nonce.begin());
    std::copy_n(explicit_iv.begin(), kExplicitIvLength, nonce.begin() + kGcmSaltLength);

    std::vector<std::uint8_t> padded_plaintext;
    VectorWiper padded_wiper{padded_plaintext};
    padded_plaintext.reserve(plaintext.size() + 1);
    padded_plaintext.insert(padded_plaintext.end(), plaintext.begin(), plaintext.end());
    padded_plaintext.push_back(0x00);

    const auto aad = std::span<const std::uint8_t>(packet.data(), header_len);
    const Aes256GcmCiphertext encrypted =
        encrypt_aes_256_gcm(aes_key, nonce, padded_plaintext, aad);

    packet.insert(packet.end(), explicit_iv.begin(), explicit_iv.end());
    packet.insert(packet.end(), encrypted.ciphertext.begin(), encrypted.ciphertext.end());
    packet.insert(packet.end(), encrypted.tag.begin(), encrypted.tag.end());
    return packet;
}

IkeProtectedPacket decrypt_ike_protected_packet(
    std::span<const std::uint8_t> packet,
    std::span<const std::uint8_t, 8> initiator_spi,
    std::span<const std::uint8_t, 8> responder_spi,
    std::span<const std::uint8_t, 36> encryption_key_material,
    std::uint8_t expected_flags,
    std::uint8_t expected_exchange_type,
    std::uint32_t expected_message_id) {
    if (packet.size() < kMinSkPacketLength || packet.size() > kMaxPacketLength) {
        throw std::invalid_argument("Protected IKEv2 packet length out of bounds");
    }
    if (expected_exchange_type == 0) {
        throw std::invalid_argument("Expected IKEv2 exchange_type must be non-zero");
    }
    if ((expected_flags & ~kValidHeaderFlagsMask) != 0) {
        throw std::invalid_argument("Expected IKEv2 flags contain unsupported bits");
    }

    if (!std::equal(initiator_spi.begin(), initiator_spi.end(), packet.begin())) {
        throw std::invalid_argument("IKEv2 initiator SPI mismatch");
    }
    if (!std::equal(responder_spi.begin(), responder_spi.end(), packet.begin() + 8)) {
        throw std::invalid_argument("IKEv2 responder SPI mismatch");
    }

    const std::uint8_t outer_next = packet[16];
    if (outer_next != kPayloadTypeSK && outer_next != kPayloadTypeSKF) {
        throw std::invalid_argument("Outer payload must be SK or SKF");
    }
    const bool fragmented = (outer_next == kPayloadTypeSKF);
    if (fragmented && packet.size() < kMinSkfPacketLength) {
        throw std::invalid_argument("SKF packet shorter than minimum length");
    }

    if (packet[17] != kIkeVersion2) {
        throw std::invalid_argument("IKEv2 version must be 0x20");
    }
    if (packet[18] != expected_exchange_type) {
        throw std::invalid_argument("IKEv2 exchange_type mismatch");
    }
    if (packet[19] != expected_flags) {
        throw std::invalid_argument("IKEv2 flags mismatch");
    }
    if (read_be32(packet, 20) != expected_message_id) {
        throw std::invalid_argument("IKEv2 message_id mismatch");
    }
    if (read_be32(packet, 24) != packet.size()) {
        throw std::invalid_argument("IKEv2 header length mismatch");
    }

    const std::uint8_t first_inner_payload = packet[28];
    const std::uint8_t sk_flags = packet[29];
    if (sk_flags != 0) {
        throw std::invalid_argument("Protected payload flags byte must be 0");
    }
    const std::uint16_t sk_length = read_be16(packet, 30);
    if (sk_length != packet.size() - kIkeHeaderLength) {
        throw std::invalid_argument("Protected payload length mismatch");
    }

    IkeProtectedFragment fragment{};
    if (fragmented) {
        fragment.number = read_be16(packet, 32);
        fragment.total = read_be16(packet, 34);
        if (fragment.total < 1 || fragment.total > kMaxFragments ||
            fragment.number < 1 || fragment.number > fragment.total) {
            throw std::invalid_argument("Invalid SKF fragment header");
        }
        const bool valid_first =
            (fragment.number == 1 && first_inner_payload != 0) ||
            (fragment.number > 1 && first_inner_payload == 0);
        if (!valid_first) {
            throw std::invalid_argument("Invalid SKF first_inner_payload");
        }
    }

    const std::size_t header_len = fragmented ? kSkfHeaderLength : kSkHeaderLength;
    const auto aad = packet.subspan(0, header_len);
    const auto explicit_iv = packet.subspan(header_len, kExplicitIvLength);
    const std::size_t ciphertext_len =
        packet.size() - header_len - kExplicitIvLength - kAesGcmTagLength;
    const auto ciphertext = packet.subspan(header_len + kExplicitIvLength, ciphertext_len);
    const auto tag_span = packet.subspan(packet.size() - kAesGcmTagLength, kAesGcmTagLength);

    std::array<std::uint8_t, kAes256KeyLength> aes_key{};
    ArrayWiper<kAes256KeyLength> key_wiper{aes_key};
    std::copy_n(encryption_key_material.begin(), kAes256KeyLength, aes_key.begin());

    std::array<std::uint8_t, kAesGcmNonceLength> nonce{};
    ArrayWiper<kAesGcmNonceLength> nonce_wiper{nonce};
    std::copy_n(encryption_key_material.begin() + kAes256KeyLength, kGcmSaltLength, nonce.begin());
    std::copy_n(explicit_iv.begin(), kExplicitIvLength, nonce.begin() + kGcmSaltLength);

    std::array<std::uint8_t, kAesGcmTagLength> tag{};
    std::copy_n(tag_span.begin(), kAesGcmTagLength, tag.begin());

    std::optional<std::vector<std::uint8_t>> decrypted =
        decrypt_aes_256_gcm(aes_key, nonce, ciphertext, tag, aad);
    if (!decrypted.has_value()) {
        throw std::invalid_argument("IKEv2 SK/SKF AES-GCM authentication failed");
    }
    VectorWiper decrypted_wiper{*decrypted};

    if (decrypted->empty()) {
        throw std::invalid_argument("Decrypted SK/SKF plaintext cannot be empty");
    }

    const std::size_t pad_length = decrypted->back();
    if (pad_length + 1 > decrypted->size()) {
        throw std::invalid_argument("Invalid IKEv2 padding length");
    }
    const std::size_t unpadded_len = decrypted->size() - (pad_length + 1);

    IkeProtectedPacket result;
    result.next_payload = outer_next;
    result.first_inner_payload = first_inner_payload;
    result.fragmented = fragmented;
    result.critical = sk_flags;
    result.exchange_type = expected_exchange_type;
    result.flags = expected_flags;
    result.message_id = expected_message_id;
    result.fragment = fragment;
    std::copy_n(explicit_iv.begin(), kExplicitIvLength, result.iv.begin());
    result.plaintext.assign(
        decrypted->begin(),
        decrypted->begin() + static_cast<std::ptrdiff_t>(unpadded_len));
    return result;
}

}  // namespace aw
