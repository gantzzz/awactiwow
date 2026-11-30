#include "aw/ike_keys.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
int failures = 0;

void check(bool value, std::string_view name) {
    if (!value) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}

std::vector<std::uint8_t> hex(std::string_view text) {
    std::vector<std::uint8_t> out;
    int high = -1;
    for (const char c : text) {
        const int nibble = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
        if (nibble < 0) throw std::invalid_argument("Invalid test hex");
        if (high < 0) {
            high = nibble;
        } else {
            out.push_back(static_cast<std::uint8_t>((high << 4) | nibble));
            high = -1;
        }
    }
    if (high >= 0) throw std::invalid_argument("Odd test hex");
    return out;
}

template <std::size_t N>
std::array<std::uint8_t, N> sequence(std::uint8_t start) {
    std::array<std::uint8_t, N> result{};
    for (std::size_t i = 0; i < N; ++i) result[i] = static_cast<std::uint8_t>(start + i);
    return result;
}

template <typename Container>
bool matches(const Container& actual, std::string_view expected) {
    const auto bytes = hex(expected);
    return bytes.size() == actual.size() && std::equal(bytes.begin(), bytes.end(), actual.begin());
}
}  // namespace

int main() {
    // Independent synthetic RFC 7296 / RFC 9370 / RFC 8784 test vectors computed
    // from RFC 7748 X448 and HMAC-SHA-512 PRF+.
    const auto pub = hex(
        "2e71ba2c5cb6168bcc12f0dbd37056e7722425649b1ac9e241d66e0d"
        "1cd0274c8a09673d16bae3df308b2012584382be6077eb314edca974");
    std::array<std::uint8_t, 56> peer{};
    std::copy(pub.begin(), pub.end(), peer.begin());
    auto keys = aw::IkeSaKeys::from_x448(
        sequence<56>(0x30), peer, sequence<8>(0xa1), sequence<8>(0xb1),
        sequence<32>(0x10), sequence<32>(0x50));
    check(matches(keys->sk_d(),
                  "6aa91ba56d08f5f95e75b9967c8efe60814bbc7fda49ccd47b3231f7b3958290"
                  "b11f9c0949a496b704e9bc0fbd753dfbfa4626c932f133e4964d269eab3ff8ca"),
          "initial SK_d");
    check(matches(keys->sk_ei(),
                  "223222322eb6d4c381c6780ebff8e046eee9bb2d4ff7ba21491f83db5bf1f75b5b15cb98"),
          "initial SK_ei");
    check(matches(keys->sk_er(),
                  "d3fc1b56dfe03d10fb964da1ed336c21d1008d4755fbee26cbc1f90e68772e6356731aec"),
          "initial SK_er");
    check(matches(keys->sk_pi(),
                  "4852f10930789ae65bf3f312f1d770715742354e02871272147c6793028b2e4b"
                  "15fab8410fe9f0fc94c4989ad654befbd6c61e569e1a1f472d7eb95c6e9e8fd0"),
          "initial SK_pi");
    check(matches(keys->sk_pr(),
                  "6c47cfa434709b117bb863589b52b41ae0f7f9d709515683a548e32d0962a6b5"
                  "b0e82c535f8ce5cc271389889ff9182cc24224214d17f71bbaa62edd0505e8e7"),
          "initial SK_pr");

    auto updated = keys->after_additional_exchange(sequence<32>(0xc0));
    check(matches(updated->sk_d(),
                  "b5647aecbcea2e8405ce7f305635e663752901c35f28d40cb47615c0f995f6c6"
                  "4cf848d311e4e24a867138a4eb9f1d8e8996855f42d151423d4edadad399b560"),
          "additional-exchange SK_d");
    check(matches(updated->sk_ei(),
                  "44efea152bb660b5d7a75bf30d40613ac03d50a13e487c89420941c435c41c2757da0a66"),
          "additional-exchange SK_ei");

    auto folded = updated->after_ppk(sequence<64>(0x20));
    check(matches(folded->sk_d(),
                  "c418ce5f201dfe00e6952132b56a5840a30717f2651e1e5794ddc9897afc1cd7"
                  "098b23fe492c588a5434d5c1b5413f8a9559ab72a993c63ee56c2eca6cd4a4a6"),
          "PPK-fold SK_d");
    check(matches(folded->sk_pi(),
                  "18968e76295b4b8735b5efe1a77bdc2e4c3c1e3e2f72eda55417346e3346827e"
                  "92f797928a34c13c214e12c9dd6100152b416dc390282b9984c1837d5dc96497"),
          "PPK-fold SK_pi");
    check(matches(folded->sk_pr(),
                  "224e12758399c35cc2e96d38f94e0bd71ead751078bab1aa3fdeee3ba843852e"
                  "a3077351e673150c20e22c058cf0f608ecffa5919fc408ceb1d363403f03d111"),
          "PPK-fold SK_pr");
    check(folded->sk_ei() == updated->sk_ei() && folded->sk_er() == updated->sk_er(),
          "PPK leaves encryption keys unchanged");

    bool rejected = false;
    try {
        (void)keys->after_additional_exchange({});
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    check(rejected, "empty additional secret rejected");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
