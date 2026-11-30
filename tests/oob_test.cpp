#include "aw/oob.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <span>
#include <stdexcept>
#include <vector>

namespace {
using Bytes = std::vector<std::uint8_t>;
int failures = 0;

void check(bool condition, const char* name) {
    if (!condition) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}

std::array<std::uint8_t, aw::AppleLeScOobData::value_length> sequence(std::uint8_t first) {
    std::array<std::uint8_t, aw::AppleLeScOobData::value_length> output{};
    for (std::size_t index = 0; index < output.size(); ++index) {
        output[index] = static_cast<std::uint8_t>(first + index);
    }
    return output;
}

Bytes serialized(std::array<std::uint8_t, aw::AppleLeScOobData::value_length> randomizer,
                 std::array<std::uint8_t, aw::AppleLeScOobData::value_length> confirmation,
                 bool canonical) {
    Bytes out(aw::AppleLeScOobData::serialized_length);
    if (canonical) {
        out[0] = aw::AppleLeScOobData::randomizer_tag;
        std::copy(randomizer.begin(), randomizer.end(), out.begin() + 1);
        out[17] = aw::AppleLeScOobData::confirmation_tag;
        std::copy(confirmation.begin(), confirmation.end(), out.begin() + 18);
    } else {
        out[0] = aw::AppleLeScOobData::confirmation_tag;
        std::copy(confirmation.begin(), confirmation.end(), out.begin() + 1);
        out[17] = aw::AppleLeScOobData::randomizer_tag;
        std::copy(randomizer.begin(), randomizer.end(), out.begin() + 18);
    }
    return out;
}
}  // namespace

int main() {
    const auto randomizer = sequence(0x10);
    const auto confirmation = sequence(0x40);

    auto data = aw::AppleLeScOobData::make(randomizer, confirmation);
    check(data != nullptr, "make returns object");
    if (data) {
        const auto wire = data->serialize();
        check(wire.size() == aw::AppleLeScOobData::serialized_length, "serialize length");
        check(wire[0] == aw::AppleLeScOobData::randomizer_tag, "canonical first tag");
        check(wire[17] == aw::AppleLeScOobData::confirmation_tag, "canonical second tag");
        check(std::equal(randomizer.begin(), randomizer.end(), wire.begin() + 1), "serialize randomizer");
        check(std::equal(confirmation.begin(), confirmation.end(), wire.begin() + 18), "serialize confirmation");
        check(data->randomizer_for_android() == Bytes(randomizer.begin(), randomizer.end()), "randomizer accessor");
        check(data->confirmation_for_android() == Bytes(confirmation.begin(), confirmation.end()), "confirmation accessor");

        data->destroy();
        check(data->destroyed(), "destroyed flag");
        bool threw = false;
        try {
            (void)data->serialize();
        } catch (const std::logic_error&) {
            threw = true;
        }
        check(threw, "serialize rejects destroyed object");
    }

    const auto canonical = serialized(randomizer, confirmation, true);
    const auto reversed = serialized(randomizer, confirmation, false);
    auto parsed_canonical = aw::AppleLeScOobData::parse(canonical);
    auto parsed_reversed = aw::AppleLeScOobData::parse(reversed);
    check(parsed_canonical != nullptr, "parse canonical");
    check(parsed_reversed != nullptr, "parse reversed");
    if (parsed_canonical && parsed_reversed) {
        check(parsed_canonical->serialize() == canonical, "parse serializes canonically");
        check(parsed_reversed->serialize() == canonical, "reverse normalizes to canonical");
    }

    for (std::size_t length = 0; length < aw::AppleLeScOobData::serialized_length; ++length) {
        bool rejected = false;
        try {
            (void)aw::AppleLeScOobData::parse(std::span<const std::uint8_t>(canonical).first(length));
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        check(rejected, "truncate rejects");
    }

    auto wrong_tag = canonical;
    wrong_tag[0] = 0x01;
    bool unknown_rejected = false;
    try {
        (void)aw::AppleLeScOobData::parse(wrong_tag);
    } catch (const std::invalid_argument&) {
        unknown_rejected = true;
    }
    check(unknown_rejected, "unknown tag rejects");

    auto duplicate = canonical;
    duplicate[17] = aw::AppleLeScOobData::randomizer_tag;
    bool duplicate_rejected = false;
    try {
        (void)aw::AppleLeScOobData::parse(duplicate);
    } catch (const std::invalid_argument&) {
        duplicate_rejected = true;
    }
    check(duplicate_rejected, "duplicate tag rejects");

    auto missing = canonical;
    missing[0] = aw::AppleLeScOobData::confirmation_tag;
    missing[17] = aw::AppleLeScOobData::confirmation_tag;
    bool missing_rejected = false;
    try {
        (void)aw::AppleLeScOobData::parse(missing);
    } catch (const std::invalid_argument&) {
        missing_rejected = true;
    }
    check(missing_rejected, "missing randomizer rejects");

    if (failures != 0) {
        return EXIT_FAILURE;
    }
    std::cout << "OOB parser tests passed\n";
    return EXIT_SUCCESS;
}
