#include "aw/uike_stream.hpp"

#include <openssl/crypto.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace aw {
namespace {

constexpr std::uint8_t kUikeFrameType = 0x04;

constexpr std::uint16_t read_be16(std::span<const std::uint8_t> bytes, std::size_t offset) noexcept {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(bytes[offset]) << 8) |
        static_cast<std::uint16_t>(bytes[offset + 1]));
}

std::uint16_t internet_checksum(std::span<const std::uint8_t> data) noexcept {
    std::uint32_t sum = 0;
    std::size_t i = 0;
    while (i + 1 < data.size()) {
        sum += read_be16(data, i);
        i += 2;
    }
    if (i < data.size()) {
        sum += static_cast<std::uint32_t>(data[i]) << 8;
    }
    while ((sum >> 16) != 0) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return static_cast<std::uint16_t>(~sum & 0xFFFFu);
}

void cleanse_span(std::uint8_t* ptr, std::size_t len) noexcept {
    if (ptr != nullptr && len > 0) {
        OPENSSL_cleanse(ptr, len);
    }
}

}  // namespace

UikeStreamDecoder::~UikeStreamDecoder() {
    reset();
}

void UikeStreamDecoder::reset() noexcept {
    cleanse_span(buffer_.data(), buffer_.size());
    buffer_.clear();
    poisoned_ = false;
}

std::vector<std::vector<std::uint8_t>> UikeStreamDecoder::push(std::span<const std::uint8_t> bytes) {
    if (poisoned_) {
        throw std::logic_error("UikeStreamDecoder is poisoned");
    }

    std::vector<std::vector<std::uint8_t>> frames;
    try {
        if (bytes.size() > kMaxChunkLength) {
            throw std::invalid_argument("uIKE stream chunk exceeds kMaxChunkLength");
        }
        if (buffer_.size() > kMaxFrameLength) {
            throw std::invalid_argument("uIKE stream buffer exceeds kMaxFrameLength");
        }
        if (bytes.size() > (kMaxFrameLength + kMaxChunkLength) - buffer_.size()) {
            throw std::invalid_argument("uIKE stream buffer capacity exceeded");
        }

        if (!bytes.empty()) {
            if (buffer_.capacity() < buffer_.size() + bytes.size()) {
                std::vector<std::uint8_t> replacement;
                replacement.reserve(kMaxFrameLength + kMaxChunkLength);
                replacement.insert(replacement.end(), buffer_.begin(), buffer_.end());
                cleanse_span(buffer_.data(), buffer_.size());
                buffer_.swap(replacement);
            }
            buffer_.insert(buffer_.end(), bytes.begin(), bytes.end());
        }

        std::size_t offset = 0;
        while (offset < buffer_.size()) {
            const auto remaining =
                std::span<const std::uint8_t>(buffer_.data() + offset, buffer_.size() - offset);
            if (remaining[0] != kUikeFrameType) {
                throw std::invalid_argument("Invalid uIKE frame type");
            }
            if (remaining.size() < kHeaderLength) {
                break;
            }

            const std::uint16_t payload_len = read_be16(remaining, 1);
            if (payload_len > kMaxPayloadLength) {
                throw std::invalid_argument("uIKE frame payload length exceeds kMaxPayloadLength");
            }

            const std::size_t frame_len =
                kHeaderLength + static_cast<std::size_t>(payload_len) + kChecksumLength;
            if (remaining.size() < frame_len) {
                break;
            }

            const std::uint16_t expected_checksum =
                internet_checksum(remaining.subspan(0, kHeaderLength + payload_len));
            const std::uint16_t wire_checksum =
                read_be16(remaining, kHeaderLength + payload_len);
            if (expected_checksum != wire_checksum) {
                throw std::invalid_argument("uIKE frame checksum mismatch");
            }

            frames.emplace_back(
                remaining.begin() + static_cast<std::ptrdiff_t>(kHeaderLength),
                remaining.begin() + static_cast<std::ptrdiff_t>(kHeaderLength + payload_len));
            offset += frame_len;
        }

        if (offset > 0) {
            const std::size_t old_size = buffer_.size();
            const std::size_t remaining_len = old_size - offset;
            if (remaining_len > 0) {
                std::memmove(buffer_.data(), buffer_.data() + offset, remaining_len);
            }
            cleanse_span(buffer_.data() + remaining_len, offset);
            buffer_.resize(remaining_len);
        }

        return frames;
    } catch (...) {
        for (auto& frame : frames) {
            cleanse_span(frame.data(), frame.size());
        }
        frames.clear();
        reset();
        poisoned_ = true;
        throw;
    }
}

}  // namespace aw
