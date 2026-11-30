#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

namespace aw {

// Apple LE Secure Connections OOB wire codec recovered from the bridge source.
// This is intentionally narrow: it only models the 34-byte 'r'/'c' record
// layout and does not implement pairing, cryptography, or Bluetooth transport.
//
// Sensitive handling note:
// - The object is non-copyable and non-movable.
// - Destruction wipes the stored values.
// - The compiler may still create temporaries/spills/copies when optimizing,
//   passing arguments, or returning values; this type only reduces accidental
//   retention in normal source-level code.
class AppleLeScOobData final {
public:
    static constexpr std::size_t value_length = 16;
    static constexpr std::size_t serialized_length = 34;
    static constexpr std::uint8_t randomizer_tag = 0x72;  // 'r'
    static constexpr std::uint8_t confirmation_tag = 0x63;  // 'c'

    using Value = std::array<std::uint8_t, value_length>;

    AppleLeScOobData(const AppleLeScOobData&) = delete;
    AppleLeScOobData& operator=(const AppleLeScOobData&) = delete;
    AppleLeScOobData(AppleLeScOobData&&) = delete;
    AppleLeScOobData& operator=(AppleLeScOobData&&) = delete;

    ~AppleLeScOobData();

    static std::unique_ptr<AppleLeScOobData> make(
        std::span<const std::uint8_t, value_length> randomizer,
        std::span<const std::uint8_t, value_length> confirmation);

    static std::unique_ptr<AppleLeScOobData> parse(std::span<const std::uint8_t> serialized);

    // Returned vectors contain secrets; callers own their secure disposal.
    [[nodiscard]] std::vector<std::uint8_t> serialize() const;
    [[nodiscard]] std::vector<std::uint8_t> randomizer_for_android() const;
    [[nodiscard]] std::vector<std::uint8_t> confirmation_for_android() const;

    void destroy();
    [[nodiscard]] bool destroyed() const noexcept;

private:
    AppleLeScOobData(std::span<const std::uint8_t, value_length> randomizer,
                      std::span<const std::uint8_t, value_length> confirmation);

    [[nodiscard]] const Value& randomizer_ref() const;
    [[nodiscard]] const Value& confirmation_ref() const;

    static void wipe(Value& value) noexcept;

    Value randomizer_{};
    Value confirmation_{};
    bool destroyed_ = false;
};

}  // namespace aw
