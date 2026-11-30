#include "aw/ike_channel.hpp"
#include "aw/ike_protected.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
using Bytes = std::vector<std::uint8_t>;
int failures = 0;
void check(bool value, std::string_view name) { if (!value) { std::cerr << "FAIL: " << name << '\n'; ++failures; } }
template <typename Callback> void rejects(Callback callback, std::string_view name) {
    try { callback(); check(false, name); } catch (const std::exception&) {}
}
template <std::size_t N> std::array<std::uint8_t,N> seq(std::uint8_t first) {
    std::array<std::uint8_t,N> result{};
    for (std::size_t i=0; i<N; ++i) result[i] = static_cast<std::uint8_t>(first+i);
    return result;
}
}  // namespace
int main() {
    const auto spi_i = seq<8>(1), spi_r = seq<8>(17);
    const auto ei = seq<36>(0), er = seq<36>(64);
    auto sender = aw::IkeProtectedChannel::for_test_vectors(spi_i, spi_r, ei, er, 0);
    auto receiver = aw::IkeProtectedChannel::for_test_vectors(spi_i, spi_r, er, ei, 100);
    auto empty = sender->seal(37, 4, 8, 0, {});
    check(empty.size() == 1 && empty[0].size() == 57 && empty[0][39] == 1, "empty SK and first IV");
    auto decoded = receiver->receive(empty[0], 37, 4, 8);
    check(decoded && decoded->first_payload == 0 && decoded->plaintext.empty(), "empty authenticated SK");
    const Bytes payload(1576, 0xaa);
    const auto fragments = sender->seal(43, 1, 8, 34, payload);
    check(fragments.size() == 2 && fragments[0].size() == 1280 && fragments[0][16] == 53, "SKF split at profile limit");
    const Bytes wide(1500, 0xbb);
    const auto wide_iv = seq<8>(9);
    const auto wide_packet = aw::encrypt_ike_protected_packet(
        spi_i, spi_r, ei, 43, 32, 9, 34, wide, wide_iv);
    check(wide_packet.size() > aw::IkeProtectedChannel::kPacketLimit &&
              wide_packet.size() <= aw::IkeProtectedChannel::kInboundPacketLimit,
          "unfragmented watch packet exceeds the outbound cap");
    auto wide_receiver = aw::IkeProtectedChannel::for_test_vectors(spi_i, spi_r, er, ei, 0);
    decoded = wide_receiver->receive(wide_packet, 43, 9, 32);
    check(decoded && decoded->first_payload == 34 && decoded->plaintext == wide,
          "inbound accepts one SK packet above 1280");
    check(fragments[0][43] == 2 && fragments[1][43] == 3, "distinct IV counters");
    check(!receiver->receive(fragments[1], 43, 1, 8), "out-of-order second SKF withheld");
    check(!receiver->receive(fragments[1], 43, 1, 8), "identical retransmission withheld");
    decoded = receiver->receive(fragments[0], 43, 1, 8);
    check(decoded && decoded->first_payload == 34 && decoded->plaintext == payload, "authenticated reassembly");
    auto tampered = sender->seal(37, 5, 8, 41, Bytes{1,2,3})[0]; tampered.back() ^= 1;
    rejects([&] { (void)receiver->receive(tampered, 37, 5, 8); }, "tampered auth rejected");
    check(receiver->poisoned(), "tampering poisons receive channel");
    rejects([&] { (void)receiver->receive(empty[0], 37, 4, 8); }, "poisoned channel rejects later packet");
    auto overflow = aw::IkeProtectedChannel::for_test_vectors(spi_i, spi_r, ei, er, std::numeric_limits<std::uint64_t>::max()-1U);
    check(overflow->seal(37, 1, 8, 0, {}).size() == 1, "last IV available");
    rejects([&] { (void)overflow->seal(37, 2, 8, 0, {}); }, "counter exhaustion rejected");
    rejects([&] { (void)sender->seal(37, 2, 8, 0, Bytes{1}); }, "nonempty plaintext requires first type");
    rejects([&] { (void)sender->seal(37, 2, 8, 41, Bytes(16385, 1)); }, "plaintext limit");
    auto overflow2 = aw::IkeProtectedChannel::for_test_vectors(spi_i, spi_r, ei, er, std::numeric_limits<std::uint64_t>::max()-1U);
    rejects([&] { (void)overflow2->seal(43, 1, 8, 34, payload); }, "multi-fragment IV exhaustion checked before use");
    auto last_iv = overflow2->seal(37, 3, 8, 0, {});
    check(last_iv.size() == 1, "failed IV reservation does not consume the remaining counter");
    auto receiver2 = aw::IkeProtectedChannel::for_test_vectors(spi_i, spi_r, er, ei, 0);
    check(!receiver2->receive(fragments[0], 43, 1, 8), "partial SKF withheld");
    const auto interleaved = sender->seal(37, 7, 8, 41, Bytes{1});
    rejects([&] { (void)receiver2->receive(interleaved[0], 37, 7, 8); }, "different exchange during fragments rejected");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
