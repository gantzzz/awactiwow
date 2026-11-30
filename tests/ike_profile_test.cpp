#include "aw/ike_profile.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
using Bytes = std::vector<std::uint8_t>;
int failures = 0;

void check(bool condition, std::string_view label) {
    if (!condition) {
        std::cerr << "FAIL: " << label << '\n';
        ++failures;
    }
}

template <typename F>
void rejects(F callback, std::string_view label) {
    try {
        callback();
        check(false, label);
    } catch (const std::exception&) {
    }
}

template <std::size_t N>
std::array<std::uint8_t, N> sequence(std::uint8_t first) {
    std::array<std::uint8_t, N> result{};
    for (std::size_t i = 0; i < N; ++i) result[i] = static_cast<std::uint8_t>(first + i);
    return result;
}

Bytes hex(std::string_view input) {
    if (input.size() % 2 != 0) throw std::invalid_argument("bad hex length");
    auto nibble = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a' + 10);
        throw std::invalid_argument("bad hex");
    };
    Bytes result;
    for (std::size_t i = 0; i < input.size(); i += 2) {
        result.push_back(static_cast<std::uint8_t>((nibble(input[i]) << 4U) | nibble(input[i + 1])));
    }
    return result;
}
}  // namespace

int main() {
    const auto spi = sequence<8>(0x11);
    const auto resp_spi = sequence<8>(0x21);
    const auto nonce = sequence<32>(0x40);
    const auto public_key = sequence<56>(0x80);

    // Independent RFC 7296 / childless Watch pairing IKE_SA_INIT wire fixture
    // built directly via Python struct (SA + KE(X448) + Nonce + Notify payloads).
    const auto request = hex(
        "1112131415161718000000000000000021202208000000000000011a22000040"
        "0000003c010100060300000c01000014800e0100030000080100001c03000008"
        "0200000703000008060000250300000804000020000000080400001f28000040"
        "00200000808182838485868788898a8b8c8d8e8f909192939495969798999a9b"
        "9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b729000024"
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
        "2900001c0000400400000000000000000000000000000000000000002900001c"
        "000040050000000000000000000000000000000000000000290000080000402e"
        "2900000a000040282af929000008000040330000000800004036");
    check(aw::encode_watch_sa_init(spi, nonce, public_key, true) == request,
          "SA request matches independent RFC 7296 profile vector");

    const auto response = hex(
        "111213141516171821222324252627282120222000000000000000d222000030"
        "0000002c010100040300000c01000014800e0100030000080200000703000008"
        "0600002500000008040000202800004000200000808182838485868788898a8b"
        "8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaab"
        "acadaeafb0b1b2b3b4b5b6b729000024404142434445464748494a4b4c4d4e4f"
        "505152535455565758595a5b5c5d5e5f29000008000040222900000a00004028"
        "2af929000008000040330000000800004036");
    const auto parsed = aw::parse_watch_sa_response(response, spi, true);
    check(parsed.responder_spi == resp_spi && parsed.nonce == nonce && parsed.public_key == public_key,
          "SA valid response fields");

    auto bad = response;
    bad[8] = bad[9] = bad[10] = bad[11] = bad[12] = bad[13] = bad[14] = bad[15] = 0;
    rejects([&] { (void)aw::parse_watch_sa_response(bad, spi, true); }, "zero responder SPI");
    bad = response;
    bad[19] = 8;
    rejects([&] { (void)aw::parse_watch_sa_response(bad, spi, true); }, "wrong responder flags");
    bad = response;
    bad[17] = 0x21;
    rejects([&] { (void)aw::parse_watch_sa_response(bad, spi, true); }, "strict profile version");
    bad = response;
    bad[27] ^= 1;
    rejects([&] { (void)aw::parse_watch_sa_response(bad, spi, true); }, "wrong packet length");
    bad = response;
    bad[47] = 19;
    rejects([&] { (void)aw::parse_watch_sa_response(bad, spi, true); }, "wrong selected AES transform");
    bad = response;
    bad[71] = 0x1f;
    rejects([&] { (void)aw::parse_watch_sa_response(bad, spi, true); }, "wrong selected DH group");
    bad = response;
    bad[81] = 0;
    rejects([&] { (void)aw::parse_watch_sa_response(bad, spi, true); }, "malformed KE group");
    bad = response;
    bad[177] = 0x23;
    rejects([&] { (void)aw::parse_watch_sa_response(bad, spi, true); }, "missing childless requirement");
    bad = response;
    bad[195] = 0x34;
    rejects([&] { (void)aw::parse_watch_sa_response(bad, spi, true); }, "missing PPK requirement");
    bad = response;
    bad[200] = 0x01;
    rejects([&] { (void)aw::parse_watch_sa_response(bad, spi, true); }, "invalid notification SPI size");
    bad = response;
    bad[181] = 0xff;
    rejects([&] { (void)aw::parse_watch_sa_response(bad, spi, true); }, "invalid notification SPI size");
    bad = response;
    bad[194] = 33;
    rejects([&] { (void)aw::parse_watch_sa_response(bad, spi, true); }, "duplicate SA payload");
    bad = response;
    bad[194] = 250;
    bad[203] = 0x80;
    rejects([&] { (void)aw::parse_watch_sa_response(bad, spi, true); }, "unknown critical payload");
    bad = response;
    bad[182] = 0x10;
    rejects([&] { (void)aw::parse_watch_sa_response(bad, spi, false); }, "error notification");
    bad = response;
    bad.pop_back();
    rejects([&] { (void)aw::parse_watch_sa_response(bad, spi, true); }, "truncated response");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
