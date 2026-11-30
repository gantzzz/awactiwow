#include "aw/advertisement.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <span>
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

// Synthetic beacon for Watch7,18, watchOS 26.2.0. Non-metadata fields are zero.
Bytes fixture() {
    return {0x06, 0x20, 0x80, 0x00, 0x00, 0x00, 0x64,
            0x39, 0x20, 0x00, 0xd0, 0x10, 0x00};
}
}  // namespace

int main() {
    const auto bytes = fixture();
    const auto decoded = aw::parse_setup_advertisement(bytes);
    check(decoded.has_value(), "synthetic beacon is decoded");
    if (decoded) {
        check(decoded->product_type() == "Watch7,18", "product type");
        check(decoded->pairing_strategy == 4, "pairing strategy");
        check(decoded->pairing_version == 25, "pairing version");
        check(decoded->system_version == std::array<std::uint16_t, 3>{26, 2, 0}, "system version");
    }
    for (std::size_t length = 0; length < bytes.size(); ++length) {
        check(!aw::parse_setup_advertisement(std::span(bytes).first(length)), "truncated input");
    }
    auto bad = bytes;
    bad[0] = 0x05;
    check(!aw::parse_setup_advertisement(bad), "wrong subtype");
    bad = bytes;
    bad[1] = 0x00;
    check(!aw::parse_setup_advertisement(bad), "wrong payload type");
    bad = bytes;
    bad[2] = 0x60;
    check(!aw::parse_setup_advertisement(bad), "wrong strategy");
    bad = bytes;
    bad[12] = 0x01;
    check(!aw::parse_setup_advertisement(bad), "invalid padding");
    bad = bytes;
    bad[6] &= 0xfcU;
    bad[7] &= 0x07U;
    check(!aw::parse_setup_advertisement(bad), "zero product major");

    Bytes explicit_length{0x86, 12};
    explicit_length.insert(explicit_length.end(), bytes.begin() + 1, bytes.end());
    explicit_length.push_back(0xaa);
    check(aw::parse_setup_advertisement(explicit_length).has_value(), "bounded explicit length");
    explicit_length[1] = 31;
    check(!aw::parse_setup_advertisement(explicit_length), "explicit length exceeds input");
    explicit_length[1] = 11;
    check(!aw::parse_setup_advertisement(explicit_length), "explicit length too short");

    if (failures != 0) {
        return EXIT_FAILURE;
    }
    std::cout << "Advertisement parser tests passed\n";
    return EXIT_SUCCESS;
}
