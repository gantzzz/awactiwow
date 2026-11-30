#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace aw {

struct IkeReassembled {
    std::uint8_t first_payload;
    std::vector<std::uint8_t> plaintext;
};

// Use one object per authenticated exchange/message ID. Inputs must already
// have passed AES-GCM authentication. Bound count/length and wipe retained
// fragments on destruction or error; caller owns wiping returned plaintext.
class IkeFragmentAssembler final {
public:
    static constexpr std::uint16_t kMaxFragments = 16;
    static constexpr std::size_t kMaxPlaintext = 16384;
    IkeFragmentAssembler() = default;
    ~IkeFragmentAssembler();
    IkeFragmentAssembler(const IkeFragmentAssembler&) = delete;
    IkeFragmentAssembler& operator=(const IkeFragmentAssembler&) = delete;

    // number=count=0 denotes an unfragmented packet. A fragmented sequence
    // uses numbers 1..count; first_payload is nonzero only on fragment 1.
    // Returns nullopt for an incomplete assembly or identical retransmission.
    [[nodiscard]] std::optional<IkeReassembled> push(
        std::uint16_t number, std::uint16_t count, std::uint8_t first_payload,
        std::span<const std::uint8_t> authenticated_plaintext);
    void reset() noexcept;
    [[nodiscard]] bool poisoned() const noexcept { return poisoned_; }

private:
    std::vector<std::optional<std::vector<std::uint8_t>>> parts_;
    std::uint8_t first_payload_ = 0;
    std::size_t total_size_ = 0;
    bool poisoned_ = false;
};

}  // namespace aw
