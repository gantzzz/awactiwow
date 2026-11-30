#include "aw/ordinary_esp.hpp"

#include "aw/crypto.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kEspHeaderLength = 8;
constexpr std::size_t kEspTrailerMinLength = 2;
constexpr std::size_t kMinEspPacketLength = kEspHeaderLength + kEspTrailerMinLength + kAesGcmTagLength;
constexpr std::size_t kChildKeyLength = 36;

[[nodiscard]] bool is_zero_spi(std::span<const std::uint8_t, 4> spi) noexcept {
    return std::all_of(spi.begin(), spi.end(), [](std::uint8_t b) { return b == 0; });
}

void write_be32(std::span<std::uint8_t, 4> out, std::uint32_t value) noexcept {
    out[0] = static_cast<std::uint8_t>((value >> 24U) & 0xffU);
    out[1] = static_cast<std::uint8_t>((value >> 16U) & 0xffU);
    out[2] = static_cast<std::uint8_t>((value >> 8U) & 0xffU);
    out[3] = static_cast<std::uint8_t>(value & 0xffU);
}

[[nodiscard]] std::uint32_t read_be32(std::span<const std::uint8_t, 4> in) noexcept {
    return (static_cast<std::uint32_t>(in[0]) << 24U) |
           (static_cast<std::uint32_t>(in[1]) << 16U) |
           (static_cast<std::uint32_t>(in[2]) << 8U) |
           static_cast<std::uint32_t>(in[3]);
}

[[nodiscard]] std::array<std::uint8_t, kAesGcmNonceLength> make_implicit_iv_nonce(
    std::span<const std::uint8_t, 4> salt, std::uint32_t sequence) noexcept {
    std::array<std::uint8_t, kAesGcmNonceLength> nonce{};
    std::copy(salt.begin(), salt.end(), nonce.begin());
    write_be32(std::span<std::uint8_t, 4>(nonce.data() + 8, 4), sequence);
    return nonce;
}

struct ScopedCleanse {
    std::vector<std::uint8_t>& buf;
    ~ScopedCleanse() {
        if (!buf.empty()) {
            OPENSSL_cleanse(buf.data(), buf.size());
        }
    }
};

}  // namespace

OrdinaryChildKeys derive_ordinary_child_keys(
    std::span<const std::uint8_t, 64> sk_d, std::span<const std::uint8_t, 32> initiator_nonce,
    std::span<const std::uint8_t, 32> responder_nonce, std::span<const std::uint8_t, 4> initiator_spi,
    std::span<const std::uint8_t, 4> responder_spi) {
    if (is_zero_spi(initiator_spi) || is_zero_spi(responder_spi)) {
        throw std::invalid_argument("ESP child SPI must be non-zero");
    }

    std::array<std::uint8_t, 64> seed{};
    std::copy(initiator_nonce.begin(), initiator_nonce.end(), seed.begin());
    std::copy(responder_nonce.begin(), responder_nonce.end(), seed.begin() + 32);

    std::vector<std::uint8_t> keymat = prf_plus_sha512(sk_d, seed, kChildKeyLength * 2U);
    OPENSSL_cleanse(seed.data(), seed.size());
    ScopedCleanse cleanse_keymat{keymat};

    OrdinaryChildKeys keys{};
    std::copy_n(keymat.begin(), kChildKeyLength, keys.initiator.begin());
    std::copy_n(keymat.begin() + static_cast<std::ptrdiff_t>(kChildKeyLength), kChildKeyLength,
                keys.responder.begin());
    return keys;
}

std::vector<std::uint8_t> encrypt_ordinary_esp(
    std::span<const std::uint8_t, 4> spi, std::span<const std::uint8_t, 36> key_material, std::uint32_t sequence,
    std::span<const std::uint8_t> payload, std::uint8_t next_header) {
    if (sequence == 0) {
        throw std::invalid_argument("ESP sequence number must be non-zero");
    }
    if (payload.empty()) {
        throw std::invalid_argument("ESP payload must not be empty");
    }

    const std::size_t pad_len = (4U - ((payload.size() + 2U) & 3U)) & 3U;
    std::vector<std::uint8_t> plaintext;
    plaintext.reserve(payload.size() + pad_len + 2U);
    plaintext.insert(plaintext.end(), payload.begin(), payload.end());
    for (std::size_t i = 0; i < pad_len; ++i) {
        plaintext.push_back(static_cast<std::uint8_t>(i + 1U));
    }
    plaintext.push_back(static_cast<std::uint8_t>(pad_len));
    plaintext.push_back(next_header);
    ScopedCleanse cleanse_plaintext{plaintext};

    std::array<std::uint8_t, kEspHeaderLength> header{};
    std::copy(spi.begin(), spi.end(), header.begin());
    write_be32(std::span<std::uint8_t, 4>(header.data() + 4, 4), sequence);

    const auto nonce = make_implicit_iv_nonce(key_material.subspan<32, 4>(), sequence);
    const auto sealed = encrypt_aes_256_gcm(key_material.first<32>(), nonce, plaintext, header);

    std::vector<std::uint8_t> packet;
    packet.reserve(header.size() + sealed.ciphertext.size() + sealed.tag.size());
    packet.insert(packet.end(), header.begin(), header.end());
    packet.insert(packet.end(), sealed.ciphertext.begin(), sealed.ciphertext.end());
    packet.insert(packet.end(), sealed.tag.begin(), sealed.tag.end());
    return packet;
}

OrdinaryEspPlaintext decrypt_ordinary_esp(std::span<const std::uint8_t, 4> expected_spi,
                                          std::span<const std::uint8_t, 36> key_material,
                                          std::span<const std::uint8_t> packet) {
    if (packet.size() < kMinEspPacketLength) {
        throw std::invalid_argument("ESP packet is too short");
    }
    if (!std::equal(expected_spi.begin(), expected_spi.end(), packet.begin())) {
        throw std::invalid_argument("ESP SPI mismatch");
    }

    const std::uint32_t sequence = read_be32(packet.subspan<4, 4>());
    if (sequence == 0) {
        throw std::invalid_argument("ESP sequence number must be non-zero");
    }

    const auto nonce = make_implicit_iv_nonce(key_material.subspan<32, 4>(), sequence);
    const auto aad = packet.first(kEspHeaderLength);
    const auto ciphertext = packet.subspan(kEspHeaderLength, packet.size() - kEspHeaderLength - kAesGcmTagLength);
    const auto tag = packet.last<kAesGcmTagLength>();

    auto decrypted = decrypt_aes_256_gcm(key_material.first<32>(), nonce, ciphertext, tag, aad);
    if (!decrypted.has_value()) {
        throw std::invalid_argument("ESP authentication failed");
    }
    ScopedCleanse cleanse_decrypted{*decrypted};

    if (decrypted->size() < kEspTrailerMinLength) {
        throw std::invalid_argument("decrypted ESP plaintext is too short");
    }

    const std::uint8_t pad_len = (*decrypted)[decrypted->size() - 2U];
    const std::uint8_t next_header = (*decrypted)[decrypted->size() - 1U];
    const std::size_t trailer_len = static_cast<std::size_t>(pad_len) + 2U;
    if (trailer_len > decrypted->size()) {
        throw std::invalid_argument("ESP pad length exceeds plaintext size");
    }

    OrdinaryEspPlaintext out{};
    out.payload.assign(decrypted->begin(), decrypted->end() - static_cast<std::ptrdiff_t>(trailer_len));
    out.next_header = next_header;
    out.sequence = sequence;
    return out;
}

int ordinary_traffic_class(std::uint8_t dscp) {
    if (dscp > 63U) {
        throw std::invalid_argument("DSCP value out of range (0..63)");
    }
    switch (dscp) {
        case 8:
            return 1;
        case 26:
        case 32:
        case 34:
        case 40:
            return 2;
        case 46:
        case 48:
            return 3;
        default:
            return 0;
    }
}

}  // namespace aw
