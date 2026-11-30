#include "aw/ordinary_esp.hpp"

#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {
int failures = 0;
void check(bool ok, std::string_view name) {
    if (!ok) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}
template <typename Fn>
void rejects(Fn&& fn, std::string_view name) {
    try {
        fn();
        check(false, name);
    } catch (const std::invalid_argument&) {
        check(true, name);
    }
}
}  // namespace

int main() {
    std::array<std::uint8_t, 64> sk_d{};
    sk_d.fill(3);
    std::array<std::uint8_t, 32> ni{}, nr{};
    nr.fill(4);
    const std::array<std::uint8_t, 4> spi_i{1, 2, 3, 4};
    const std::array<std::uint8_t, 4> spi_r{5, 6, 7, 8};
    const auto keys = aw::derive_ordinary_child_keys(sk_d, ni, nr, spi_i, spi_r);
    check(keys.initiator != keys.responder, "the two ESP directions get different key material");
    const std::vector<std::uint8_t> payload{0x10, 0x20, 0x30, 0x40, 0x50};
    const auto packet = aw::encrypt_ordinary_esp(spi_i, keys.initiator, 1, payload, 6);
    const auto opened = aw::decrypt_ordinary_esp(spi_i, keys.initiator, packet);
    check(opened.payload == payload && opened.next_header == 6 && opened.sequence == 1, "ESP round-trips a TCP payload");
    const std::array<std::uint8_t, 4> zero{};
    rejects([&] { (void)aw::derive_ordinary_child_keys(sk_d, ni, nr, zero, spi_r); }, "a zero child SPI is rejected");
    rejects([&] { (void)aw::encrypt_ordinary_esp(spi_i, keys.initiator, 0, payload, 6); }, "ESP sequence zero is rejected");
    auto tampered = packet;
    tampered.back() ^= 1;
    rejects([&] { (void)aw::decrypt_ordinary_esp(spi_i, keys.initiator, tampered); }, "a tampered ESP packet is rejected");
    check(aw::ordinary_traffic_class(8) == 1 && aw::ordinary_traffic_class(46) == 3 && aw::ordinary_traffic_class(0) == 0,
          "DSCP maps to the four Apple traffic classes");
    if (failures == 0) std::cout << "ordinary esp ok\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
