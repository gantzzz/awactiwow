#include "aw/ike_channel.hpp"

#include "aw/ike_protected.hpp"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kSkOverhead = 57;
constexpr std::size_t kSkfOverhead = 61;
constexpr std::uint8_t kValidHeaderFlagsMask = 0x28;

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

std::uint64_t read_be64(std::span<const std::uint8_t, 8> bytes) noexcept {
    std::uint64_t value = 0;
    for (std::uint8_t byte : bytes) {
        value = (value << 8) | static_cast<std::uint64_t>(byte);
    }
    return value;
}

std::array<std::uint8_t, 8> encode_be64(std::uint64_t value) noexcept {
    std::array<std::uint8_t, 8> out{};
    for (std::size_t i = 0; i < 8; ++i) {
        out[7 - i] = static_cast<std::uint8_t>((value >> (i * 8)) & 0xFFu);
    }
    return out;
}

}  // namespace

IkeProtectedChannel::IkeProtectedChannel(
    const Spi& initiator_spi,
    const Spi& responder_spi,
    std::span<const std::uint8_t, 36> outbound_key,
    std::span<const std::uint8_t, 36> inbound_key,
    std::uint64_t counter)
    : initiator_spi_(initiator_spi),
      responder_spi_(responder_spi),
      counter_(counter) {
    std::copy_n(outbound_key.begin(), outbound_key_.size(), outbound_key_.begin());
    std::copy_n(inbound_key.begin(), inbound_key_.size(), inbound_key_.begin());
}

IkeProtectedChannel::~IkeProtectedChannel() {
    OPENSSL_cleanse(outbound_key_.data(), outbound_key_.size());
    OPENSSL_cleanse(inbound_key_.data(), inbound_key_.size());
    counter_ = 0;
    fragment_tuple_.reset();
    fragments_.reset();
}

std::unique_ptr<IkeProtectedChannel> IkeProtectedChannel::create(
    const Spi& initiator_spi,
    const Spi& responder_spi,
    std::span<const std::uint8_t, 36> outbound_key,
    std::span<const std::uint8_t, 36> inbound_key) {
    std::array<std::uint8_t, 8> random_bytes{};
    ArrayWiper<8> wiper{random_bytes};
    if (RAND_bytes(random_bytes.data(), static_cast<int>(random_bytes.size())) != 1) {
        throw std::runtime_error("RAND_bytes failed while initializing IkeProtectedChannel");
    }
    const std::uint64_t initial_counter = read_be64(random_bytes);
    return std::unique_ptr<IkeProtectedChannel>(new IkeProtectedChannel(
        initiator_spi, responder_spi, outbound_key, inbound_key, initial_counter));
}

std::unique_ptr<IkeProtectedChannel> IkeProtectedChannel::for_test_vectors(
    const Spi& initiator_spi,
    const Spi& responder_spi,
    std::span<const std::uint8_t, 36> outbound_key,
    std::span<const std::uint8_t, 36> inbound_key,
    std::uint64_t initial_counter) {
    return std::unique_ptr<IkeProtectedChannel>(new IkeProtectedChannel(
        initiator_spi, responder_spi, outbound_key, inbound_key, initial_counter));
}

std::array<std::uint8_t, 8> IkeProtectedChannel::next_iv() {
    if (counter_ == std::numeric_limits<std::uint64_t>::max()) {
        throw std::runtime_error("IkeProtectedChannel IV counter exhausted");
    }
    ++counter_;
    return encode_be64(counter_);
}

std::vector<std::vector<std::uint8_t>> IkeProtectedChannel::seal(
    std::uint8_t exchange,
    std::uint32_t message_id,
    std::uint8_t flags,
    std::uint8_t first_payload,
    std::span<const std::uint8_t> plaintext) {
    if (poisoned_) {
        throw std::logic_error("IkeProtectedChannel is poisoned");
    }
    if (plaintext.size() > kMaxPlaintext) {
        throw std::invalid_argument("Plaintext exceeds IkeProtectedChannel maximum size");
    }
    if (exchange == 0) {
        throw std::invalid_argument("IKEv2 exchange_type must be non-zero");
    }
    if ((flags & ~kValidHeaderFlagsMask) != 0) {
        throw std::invalid_argument("IKEv2 header contains unsupported flags");
    }
    if ((first_payload == 0) != plaintext.empty()) {
        throw std::invalid_argument("first_payload must be zero iff plaintext is empty");
    }

    const bool fragmented = (plaintext.size() + kSkOverhead) > kPacketLimit;
    if (!fragmented) {
        if (std::numeric_limits<std::uint64_t>::max() - counter_ < 1) {
            throw std::runtime_error("IkeProtectedChannel IV counter exhausted");
        }
        const std::array<std::uint8_t, 8> iv = next_iv();
        std::vector<std::vector<std::uint8_t>> packets;
        packets.push_back(encrypt_ike_protected_packet(
            initiator_spi_, responder_spi_, outbound_key_,
            exchange, flags, message_id, first_payload, plaintext, iv, false, 0, 0));
        return packets;
    }

    const std::size_t chunk_limit = kPacketLimit - kSkfOverhead;  // 1219
    const std::size_t count = (plaintext.size() + chunk_limit - 1) / chunk_limit;
    if (count > IkeFragmentAssembler::kMaxFragments) {
        throw std::invalid_argument("Fragment count exceeds kMaxFragments");
    }
    if (count > std::numeric_limits<std::uint64_t>::max() - counter_) {
        throw std::runtime_error("IkeProtectedChannel IV counter exhausted");
    }

    std::vector<std::vector<std::uint8_t>> packets;
    packets.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        const std::size_t offset = i * chunk_limit;
        const std::size_t chunk_len = std::min(chunk_limit, plaintext.size() - offset);
        const std::array<std::uint8_t, 8> iv = next_iv();
        const std::uint8_t chunk_first_payload = (i == 0) ? first_payload : 0;
        packets.push_back(encrypt_ike_protected_packet(
            initiator_spi_, responder_spi_, outbound_key_,
            exchange, flags, message_id, chunk_first_payload,
            plaintext.subspan(offset, chunk_len), iv,
            true, static_cast<std::uint16_t>(i + 1), static_cast<std::uint16_t>(count)));
    }
    return packets;
}

std::optional<IkeReassembled> IkeProtectedChannel::receive(
    std::span<const std::uint8_t> packet,
    std::uint8_t expected_exchange,
    std::uint32_t expected_message_id,
    std::uint8_t expected_flags) {
    if (poisoned_) {
        throw std::logic_error("IkeProtectedChannel is poisoned");
    }

    try {
        if (packet.size() > kInboundPacketLimit) {
            throw std::invalid_argument("Inbound IKEv2 packet exceeds kInboundPacketLimit");
        }

        IkeProtectedPacket decrypted = decrypt_ike_protected_packet(
            packet, initiator_spi_, responder_spi_, inbound_key_,
            expected_flags, expected_exchange, expected_message_id);
        VectorWiper plaintext_wiper{decrypted.plaintext};

        const std::array<std::uint32_t, 3> tuple{
            static_cast<std::uint32_t>(expected_exchange),
            expected_message_id,
            static_cast<std::uint32_t>(expected_flags),
        };
        if (fragment_tuple_.has_value()) {
            if (*fragment_tuple_ != tuple) {
                throw std::invalid_argument("Inbound fragment tuple mismatch during active assembly");
            }
        } else if (decrypted.fragmented) {
            fragment_tuple_ = tuple;
        }

        std::optional<IkeReassembled> assembled = fragments_.push(
            decrypted.fragment.number,
            decrypted.fragment.total,
            decrypted.first_inner_payload,
            decrypted.plaintext);
        if (assembled.has_value()) {
            fragment_tuple_.reset();
        }
        return assembled;
    } catch (...) {
        fragments_.reset();
        fragment_tuple_.reset();
        poisoned_ = true;
        throw;
    }
}

}  // namespace aw
