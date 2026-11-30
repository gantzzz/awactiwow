#include "aw/ids_socket_pair.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kMaxBodyLength = kIdsSocketPairMaxFrame - kIdsSocketPairHeaderLength;
constexpr std::size_t kDecoderMaxBuffer = 2U * kIdsSocketPairMaxFrame;

constexpr std::array<std::uint8_t, 11> kKnownCommands = {
    kIdsSocketPairData,
    kIdsSocketPairAck,
    kIdsSocketPairKeepAlive,
    kIdsSocketPairProtobuf,
    kIdsSocketPairHandshake,
    kIdsSocketPairDictionary,
    kIdsSocketPairAppAck,
    kIdsSocketPairFragment,
    kIdsSocketPairResourceTransfer,
    kIdsSocketPairExpiredAck,
    kIdsSocketPairServiceMap,
};

[[nodiscard]] std::uint16_t read_be16(const std::uint8_t* ptr) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(ptr[0]) << 8) |
                                      static_cast<std::uint16_t>(ptr[1]));
}

[[nodiscard]] std::uint32_t read_be32(const std::uint8_t* ptr) noexcept {
    return (static_cast<std::uint32_t>(ptr[0]) << 24) |
           (static_cast<std::uint32_t>(ptr[1]) << 16) |
           (static_cast<std::uint32_t>(ptr[2]) << 8) |
           static_cast<std::uint32_t>(ptr[3]);
}

[[nodiscard]] bool is_known_command(std::uint8_t command) noexcept {
    for (const std::uint8_t known : kKnownCommands) {
        if (command == known) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] bool is_nwsc_body_length(std::uint16_t len) noexcept {
    return len == 42 || len == 79 || (len >= 91 && len <= 346);
}

}  // namespace

std::vector<std::uint8_t> encode_ids_socket_pair_handshake(std::uint32_t version) {
    return {
        kIdsSocketPairHandshake,
        0x00,
        0x00,
        0x00,
        0x04,
        static_cast<std::uint8_t>((version >> 24) & 0xffU),
        static_cast<std::uint8_t>((version >> 16) & 0xffU),
        static_cast<std::uint8_t>((version >> 8) & 0xffU),
        static_cast<std::uint8_t>(version & 0xffU),
    };
}

std::uint32_t decode_ids_socket_pair_handshake(const IdsSocketPairFrame& frame) {
    if (frame.command != kIdsSocketPairHandshake || frame.body.size() != 4) {
        throw std::invalid_argument("ids_socket_pair: invalid handshake frame");
    }
    return read_be32(frame.body.data());
}

bool looks_like_ids_socket_pair_frame(std::span<const std::uint8_t> bytes) {
    if (bytes.size() < kIdsSocketPairHeaderLength) {
        return false;
    }
    if (!is_known_command(bytes[0])) {
        return false;
    }
    const std::uint16_t nwsc_body_len = read_be16(bytes.data());
    if (is_nwsc_body_length(nwsc_body_len)) {
        return false;
    }
    const std::uint32_t sp_body_len = read_be32(bytes.data() + 1);
    return sp_body_len <= kMaxBodyLength;
}

std::vector<IdsSocketPairFrame> IdsSocketPairStreamDecoder::push(std::span<const std::uint8_t> bytes) {
    if (bytes.size() > kDecoderMaxBuffer || buffer_.size() > kDecoderMaxBuffer - bytes.size()) {
        buffer_.clear();
        throw std::invalid_argument("ids_socket_pair: decoder buffer limit exceeded");
    }
    buffer_.insert(buffer_.end(), bytes.begin(), bytes.end());

    std::vector<IdsSocketPairFrame> frames;
    std::size_t consumed = 0;
    while (buffer_.size() - consumed >= kIdsSocketPairHeaderLength) {
        const std::uint8_t command = buffer_[consumed];
        const std::uint32_t body_len = read_be32(buffer_.data() + consumed + 1);
        if (body_len > kMaxBodyLength) {
            buffer_.clear();
            throw std::invalid_argument("ids_socket_pair: frame body exceeds maximum length");
        }
        const std::size_t frame_len = kIdsSocketPairHeaderLength + static_cast<std::size_t>(body_len);
        if (buffer_.size() - consumed < frame_len) {
            break;
        }
        IdsSocketPairFrame frame;
        frame.command = command;
        frame.body.assign(buffer_.begin() + static_cast<std::ptrdiff_t>(consumed + kIdsSocketPairHeaderLength),
                          buffer_.begin() + static_cast<std::ptrdiff_t>(consumed + frame_len));
        frames.push_back(std::move(frame));
        consumed += frame_len;
    }
    if (consumed > 0) {
        buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(consumed));
    }
    return frames;
}

void IdsSocketPairStreamDecoder::reset() {
    buffer_.clear();
}

}  // namespace aw
