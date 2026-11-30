#include "aw/spake2.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
int failures = 0;
void check(bool value, std::string_view name) { if (!value) { std::cerr << "FAIL: " << name << '\n'; ++failures; } }
template <typename Callback> void rejects(Callback callback, std::string_view name) {
    try { callback(); check(false, name); } catch (const std::exception&) {}
}
template <std::size_t N> std::array<std::uint8_t, N> hex(std::string_view text) {
    if (text.size() != N * 2U) throw std::invalid_argument("invalid test hex length");
    const auto nibble = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a' + 10);
        throw std::invalid_argument("invalid test hex");
    };
    std::array<std::uint8_t, N> result{};
    for (std::size_t i = 0; i < N; ++i) result[i] = static_cast<std::uint8_t>((nibble(text[2 * i]) << 4U) | nibble(text[2 * i + 1]));
    return result;
}
template <std::size_t N> std::array<std::uint8_t, N> sequence(std::uint8_t start) {
    std::array<std::uint8_t, N> result{};
    for (std::size_t i = 0; i < N; ++i) result[i] = static_cast<std::uint8_t>(start + i);
    return result;
}
std::span<const std::uint8_t> as_bytes(std::string_view value) {
    return {reinterpret_cast<const std::uint8_t*>(value.data()), value.size()};
}
const auto w0 = hex<32>("bb8e1bbcf3c48f62c08db243652ae55d3e5586053fca77102994f23ad95491b3");
const auto w1 = hex<32>("7e945f34d78785b8a3ef44d0df5a1a97d6b3b460409a345ca7830387a74b1dba");
const auto ephemeral = hex<32>("d1232c8e8693d02368976c174e2088851b8365d0d79a9eee709c6a05a2fad539");
const auto peer = hex<65>("04c0f65da0d11927bdf5d560c69e1d7d939a05b0e88291887d679fcadea75810fb5cc1ca7494db39e82ff2f50665255d76173e09986ab46742c798a9a68437b048");
const auto peer_confirmation = hex<32>("9747bcc4f8fe9f63defee53ac9b07876d907d55047e6ff2def2e7529089d3e68");
auto prover() {
    return aw::Spake2Prover::for_test_vectors(w0, w1, ephemeral,
        as_bytes("SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256 Test Vectors"), as_bytes("client"), as_bytes("server"));
}
}  // namespace

int main() {
    const auto legacy = aw::derive_spake_legacy_scalars(sequence<44>(0), sequence<64>(160));
    check(legacy.first == hex<32>("4612a34cbd64364db838190024043d55bc69b5545675a213a5749361a053ea0d"), "Apple w0 synthetic vector");
    check(legacy.second == hex<32>("c234c18f98065a5d03c60b5a8901626bcb0340abaf97f04eda3fcad7c36d308c"), "Apple w1 synthetic vector");
    // Additional synthetic vectors generated independently with Python
    // hashlib/hmac HKDF and arbitrary-precision integer modulo.
    {
        const auto empty = aw::derive_spake_legacy_scalars({}, {});
        check(empty.first == hex<32>("9b9e5ba2abeeff08c4a52f86a55796348ac4c9f4687dcf97e51e4c7dc408db02") &&
              empty.second == hex<32>("5fa4056b8f73ee08b7d6ef6a3e90be0db7ca05aafa03af2d827fb5d3a2ebcd89"), "independent empty seed/salt reduction");
        const auto zero = aw::derive_spake_legacy_scalars(std::array<std::uint8_t,44>{}, std::array<std::uint8_t,64>{});
        check(zero.first == hex<32>("5eb0f1a9084a98e5a1fbf90483dbaf68ea071c5c3e121c73ee41dca3826708e8") &&
              zero.second == hex<32>("9fa75f4354c7890cea016ce43d7bd24f4d18720eb95d1752be1490143e1ff614"), "independent all-zero input reduction");
        auto max_seed = std::array<std::uint8_t,44>{}; max_seed.fill(255);
        auto max_salt = std::array<std::uint8_t,64>{}; max_salt.fill(255);
        const auto max = aw::derive_spake_legacy_scalars(max_seed, max_salt);
        check(max.first == hex<32>("5e5b52038181bb8a22f889a1c7b23c20b5d2c801698df4e0fcd1f0c933075781") &&
              max.second == hex<32>("b3d7702c369d79227dede5763c3b8ee989af77709c4688e67d80344726b27639"), "independent all-ones input reduction");
    }
    auto p = prover();
    check(p.share() == hex<65>("04ef3bd051bf78a2234ec0df197f7828060fe9856503579bb1733009042c15c0c1de127727f418b5966afadfdd95a6e4591d171056b333dab97a79c7193e341727"), "RFC X share");
    check(p.process_peer_share(peer) == hex<32>("926cc713504b9b4d76c9162ded04b5493e89109f6d89462cd33adc46fda27527"), "RFC outbound confirmation");
    check(p.finish(peer_confirmation) == hex<32>("0c5f8ccd1413423a54f6c1fb26ff01534a87f893779c6e68666d772bfd91f3e7"), "RFC shared key");
    rejects([&] { (void)p.finish(peer_confirmation); }, "finish consumed");
    {
        auto bad = prover();
        (void)bad.process_peer_share(peer);
        rejects([&] { (void)bad.finish(std::array<std::uint8_t, 32>{}); }, "bad confirmation");
        rejects([&] { (void)bad.finish(peer_confirmation); }, "bad confirmation consumes state");
    }
    {
        auto bad = prover();
        (void)bad.process_peer_share(peer);
        rejects([&] { (void)bad.process_peer_share(peer); }, "duplicate peer share");
        rejects([&] { (void)bad.finish(peer_confirmation); }, "duplicate consumes state");
    }
    {
        auto bad = prover();
        rejects([&] { (void)bad.process_peer_share(std::array<std::uint8_t, 65>{}); }, "bad point rejected");
        rejects([&] { (void)bad.process_peer_share(peer); }, "bad point consumes state");
    }
    {
        auto bad = prover();
        rejects([&] { (void)bad.finish(peer_confirmation); }, "finish before peer share");
        rejects([&] { (void)bad.process_peer_share(peer); }, "early finish consumes state");
    }
    rejects([&] { (void)aw::Spake2Prover::for_test_vectors(std::array<std::uint8_t, 32>{}, w1, ephemeral,
                                                            as_bytes("x"), as_bytes("y"), as_bytes("z")); }, "zero scalar rejected");
    rejects([&] { (void)aw::Spake2Prover::for_test_vectors(w0, w1, std::array<std::uint8_t, 32>{},
                                                            as_bytes("x"), as_bytes("y"), as_bytes("z")); }, "zero ephemeral rejected");
    auto fresh1 = aw::Spake2Prover::create(sequence<44>(0), sequence<64>(160), as_bytes("context"), as_bytes("i"), as_bytes("r"));
    auto fresh2 = aw::Spake2Prover::create(sequence<44>(0), sequence<64>(160), as_bytes("context"), as_bytes("i"), as_bytes("r"));
    check(fresh1.share() != fresh2.share(), "fresh random scalar");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
