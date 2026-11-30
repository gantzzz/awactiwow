#include "aw/smp_crypto.hpp"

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
void check(bool value, std::string_view name) { if (!value) { std::cerr << "FAIL: " << name << '\n'; ++failures; } }
template <std::size_t N> std::array<std::uint8_t, N> wire(std::string_view hex) {
    if (hex.size() != 2 * N) throw std::invalid_argument("test hex length");
    std::array<std::uint8_t, N> bytes{};
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        throw std::invalid_argument("test hex character");
    };
    for (std::size_t i = 0; i < N; ++i) bytes[N - 1 - i] = static_cast<std::uint8_t>((nibble(hex[2*i]) << 4) | nibble(hex[2*i+1]));
    return bytes;
}
}  // namespace

int main() {
    // Bluetooth Core samples D2/D3/D4, converted to the SMP wire byte order.
    const auto u = wire<32>("20b003d2f297be2c5e2c83a7e9f9a5b9eff49111acf4fddbcc0301480e359de6");
    const auto v = wire<32>("55188b3d32f6bb9a900afcfbeed4e72a59cb9ac2f19d7cfb6b4fdd49f47fc5fd");
    const auto n1 = wire<16>("d5cb8454d177733effffb2ec712baeab");
    const auto n2 = wire<16>("a6e8e7cc25a75f6e216583f7ff3dc4cf");
    check(aw::smp_crypto::f4(u, v, n1, 0) == wire<16>("f2c916f107a9bd1cf1eda1bea974872d"), "f4 Bluetooth D2");
    const auto dh = wire<32>("ec0234a357c8ad05341010a60a397d9b99796b13b4f866f1868d34f373bfa698");
    const auto a1 = wire<7>("0056123737bfce");
    const auto a2 = wire<7>("00a713702dcfc1");
    const auto f5 = aw::smp_crypto::f5(dh, n1, n2, a1, a2);
    check(f5.mac_key == wire<16>("2965f176a1084a02fd3f6a20ce636e20"), "f5 MacKey Bluetooth D3");
    check(f5.ltk == wire<16>("6986791169d7cd23980522b594750a38"), "f5 LTK Bluetooth D3");
    check(aw::smp_crypto::f6(f5.mac_key, n1, n2, wire<16>("12a3343bb453bb5408da42d20c2d0fc8"),
                             wire<3>("010102"), a1, a2) == wire<16>("e3c473989cd0e8c5d26c0b09da958f61"),
          "f6 Bluetooth D4");
    // Core Vol 3 Part H 2.2.2 identity-resolving sample, in wire order.
    check(aw::smp_crypto::ah(wire<16>("ec0234a357c8ad05341010a60a397d9b"), wire<3>("708194")) ==
              wire<3>("0dfbaa"),
          "ah resolves the specification sample");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
