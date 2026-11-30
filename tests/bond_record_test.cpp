#include "aw/bond_record.hpp"

#include <array>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {
int failures = 0;
void check(bool ok, std::string_view name) {
    if (!ok) { std::cerr << "FAIL: " << name << '\n'; ++failures; }
}
template <std::size_t N> std::array<std::uint8_t, N> seq(std::uint8_t first) {
    std::array<std::uint8_t, N> out{};
    for (std::size_t i = 0; i < N; ++i) out[i] = static_cast<std::uint8_t>(first + i);
    return out;
}
}  // namespace

int main() {
    aw::BondRecord record;
    record.local_address = seq<6>(0x10);
    record.peer_connection_address_type = 1;
    record.peer_connection_address = seq<6>(0x20);
    record.peer_identity_address = seq<6>(0x30);
    record.long_term_key = seq<16>(0x40);
    record.local_identity_resolving_key = seq<16>(0x50);
    record.peer_identity_resolving_key = seq<16>(0x60);
    const auto encoded = record.encode();
    check(encoded.size() == aw::BondRecord::serialized_length, "record length");
    check(aw::BondRecord::peer_identity_address_text(encoded) == "35:34:33:32:31:30", "address text");
    const auto decoded = aw::BondRecord::decode(encoded);
    check(decoded.long_term_key == record.long_term_key, "round trip");
    bool rejected = false;
    try { auto bad = encoded; bad[0] ^= 1; (void)aw::BondRecord::decode(bad); }
    catch (const std::invalid_argument&) { rejected = true; }
    check(rejected, "bad magic rejected");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
