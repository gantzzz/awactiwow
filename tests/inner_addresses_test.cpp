#include "aw/inner_addresses.hpp"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {
using Address = std::array<std::uint8_t, 16>;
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

Address address_with_host(std::uint8_t last) {
    return {0xfd, 0x74, 0x65, 0x72, 0x6d, 0x6e, 0x75, 0x73, 0x00, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00, last};
}
}  // namespace

int main() {
    const auto initiator = address_with_host(1);
    const Address responder{0xfd, 0x74, 0x65, 0x72, 0x6d, 0x6e, 0x75, 0x73,
                            0x00, 0x0d, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    const auto quartet = aw::make_inner_addresses(initiator, responder);
    check(quartet.initiator_class_c[9] == 0x0c && quartet.responder_class_c[9] == 0x0c &&
              std::equal(initiator.begin() + 10, initiator.end(), quartet.initiator_class_c.begin() + 10),
          "Class C keeps the host suffix and flips byte 9 to 0x0c");
    check(aw::local_class_d(quartet, aw::RelayRole::initiator) == initiator &&
              aw::remote_class_d(quartet, aw::RelayRole::initiator) == responder,
          "the initiator projects local and remote Class D");
    check(aw::inner_addresses_from_authoritative(initiator, responder, quartet.initiator_class_c,
                                                quartet.responder_class_c)
                  .initiator_class_d == initiator,
          "an authoritative quartet with matching Class C is accepted");

    int draws = 0;
    const auto generated = aw::generate_inner_addresses([&](std::span<std::uint8_t, 6> host) {
        for (std::size_t i = 0; i < host.size(); ++i) host[i] = static_cast<std::uint8_t>(++draws);
    });
    check(generated.initiator_class_d != generated.responder_class_d && generated.initiator_class_d[0] == 0xfd &&
              generated.initiator_class_c[9] == 0x0c,
          "generation stays inside the Apple prefix and keeps the endpoints distinct");

    rejects([&] { (void)aw::make_inner_addresses(initiator, initiator); }, "identical endpoints are rejected");
    auto bad = initiator;
    bad[0] = 0;
    rejects([&] { (void)aw::make_inner_addresses(bad, responder); }, "a foreign prefix is rejected");
    auto zero_host = initiator;
    zero_host[15] = 0;
    rejects([&] { (void)aw::make_inner_addresses(zero_host, responder); }, "an all-zero host suffix is rejected");
    auto wrong_c = quartet.initiator_class_c;
    wrong_c[15] ^= 1;
    rejects(
        [&] {
            (void)aw::inner_addresses_from_authoritative(initiator, responder, wrong_c, quartet.responder_class_c);
        },
        "a Class C suffix that does not match Class D is rejected");

    if (failures == 0) std::cout << "inner addresses ok\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
