#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace aw {
// Incremental, bounded uIKE framing only. No authentication is implied.
// Invalid bytes poison the decoder until reset. Returned payloads are owned by
// the caller and can be sensitive. Empty pushes are allowed.
class UikeStreamDecoder final {
public:
    static constexpr std::size_t kHeaderLength = 3;
    static constexpr std::size_t kChecksumLength = 2;
    static constexpr std::size_t kMaxPayloadLength = 16640;
    static constexpr std::size_t kMaxChunkLength = 2048;
    static constexpr std::size_t kMaxFrameLength = kHeaderLength + kMaxPayloadLength + kChecksumLength;
    UikeStreamDecoder() = default;
    ~UikeStreamDecoder();
    UikeStreamDecoder(const UikeStreamDecoder&) = delete;
    UikeStreamDecoder& operator=(const UikeStreamDecoder&) = delete;
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> push(std::span<const std::uint8_t> bytes);
    [[nodiscard]] std::size_t buffered_bytes() const noexcept { return buffer_.size(); }
    [[nodiscard]] bool poisoned() const noexcept { return poisoned_; }
    void reset() noexcept;
private:
    std::vector<std::uint8_t> buffer_;
    bool poisoned_ = false;
};
}  // namespace aw
