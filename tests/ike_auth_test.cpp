#include "aw/ike_auth.hpp"
#include "aw/ike.hpp"

#include <algorithm>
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

void check(bool value, std::string_view label) {
    if (!value) {
        std::cerr << "FAIL: " << label << '\n';
        ++failures;
    }
}

template <typename F>
void rejects(F f, std::string_view label) {
    try {
        f();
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

template <std::size_t N>
std::array<std::uint8_t, N> stepped(std::uint8_t base, std::uint8_t step) {
    std::array<std::uint8_t, N> result{};
    for (std::size_t i = 0; i < N; ++i) result[i] = static_cast<std::uint8_t>(base + i * step);
    return result;
}

Bytes hex(std::string_view input) {
    if (input.size() % 2 != 0) throw std::invalid_argument("hex");
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        throw std::invalid_argument("hex");
    };
    Bytes output;
    for (std::size_t i = 0; i < input.size(); i += 2) {
        output.push_back(static_cast<std::uint8_t>((nibble(input[i]) << 4) | nibble(input[i + 1])));
    }
    return output;
}

template <std::size_t N>
std::array<std::uint8_t, N> arr(std::string_view input) {
    auto v = hex(input);
    if (v.size() != N) throw std::invalid_argument("hex length");
    std::array<std::uint8_t, N> output{};
    std::copy(v.begin(), v.end(), output.begin());
    return output;
}
}  // namespace

int main() {
    const auto spi_i = sequence<8>(0xa1);
    const auto spi_r = sequence<8>(0xb1);
    const auto sk_pr = stepped<64>(0x11, 5);
    const auto intermediate_plain = hex("0000000c0000c54702000304");

    // Independent RFC 9242 §3.3.2 IntAuth vectors computed with Python HMAC-SHA-512.
    const auto int_resp = aw::ike_intermediate_auth(spi_i, spi_r, sk_pr, true, 41, intermediate_plain);
    check(int_resp == arr<64>(
              "1709e702fce3a037fac4e02f2c96a2b0f13894ba8701048628aae8f0d22623ef"
              "42ee08b5ed00c59a20dfb90b5a5298bf1efc3b904cb3cd106e79f776ca3bd755"),
          "synthetic responder intermediate auth");
    const auto int_init = aw::ike_intermediate_auth(spi_i, spi_r, sk_pr, false, 41, intermediate_plain);
    check(int_init == arr<64>(
              "1a74f8ff4f3fd4bfe68c8804026c54747031f8d30e5d8ca37873c8872418a78c"
              "077d907fc9cca1f4e23e0f7739d404fdc0152b121c87e8c8c461623c749b770f"),
          "synthetic initiator intermediate auth");

    // Independent RFC 7296 / RFC 7619 NULL AUTH vector computed with Python HMAC-SHA-512.
    const auto int_i = stepped<64>(0x22, 3);
    const auto int_r = stepped<64>(0x77, 3);
    const auto ni = sequence<32>(0x40);
    const auto peer_sa = sequence<28>(0x88);
    const auto expected = arr<64>(
        "524d487d1cf37765aeb6f1286e84611dba293a8b2504522d226e437f621250ad"
        "1898f120bb1576b4b47c6f3400814ac286d872d35d7a5883f9b86f34c8f099ff");

    const std::string_view identity_text = "com.apple.networkrelay.companionlink.pairing.control";
    Bytes identity{11, 0, 0, 0};
    identity.insert(identity.end(), identity_text.begin(), identity_text.end());
    Bytes auth{13, 0, 0, 0};
    auth.insert(auth.end(), expected.begin(), expected.end());

    std::vector<aw::IkePayload> payloads{{0, false, 36, identity}, {0, false, 39, auth}};
    const auto plain = aw::encode_ike_payload_chain(payloads);
    aw::verify_watch_control_auth(36, plain, sk_pr, peer_sa, ni, int_i, int_r);
    check(true, "valid synthetic responder AUTH");

    auto changed = payloads;
    changed[1].body.back() ^= 1;
    rejects([&] { aw::verify_watch_control_auth(36, aw::encode_ike_payload_chain(changed), sk_pr, peer_sa, ni, int_i, int_r); },
            "bad AUTH rejected");

    changed = payloads;
    changed[0].body.back() ^= 1;
    rejects([&] { aw::verify_watch_control_auth(36, aw::encode_ike_payload_chain(changed), sk_pr, peer_sa, ni, int_i, int_r); },
            "wrong identity rejected");

    changed = payloads;
    changed.push_back({0, true, 250, {}});
    rejects([&] { aw::verify_watch_control_auth(36, aw::encode_ike_payload_chain(changed), sk_pr, peer_sa, ni, int_i, int_r); },
            "unknown critical payload rejected");

    changed = payloads;
    changed.push_back({0, false, 36, identity});
    rejects([&] { aw::verify_watch_control_auth(36, aw::encode_ike_payload_chain(changed), sk_pr, peer_sa, ni, int_i, int_r); },
            "duplicate identity rejected");

    changed = payloads;
    changed.push_back({0, false, 41, {0, 0, 0, 1}});
    rejects([&] { aw::verify_watch_control_auth(36, aw::encode_ike_payload_chain(changed), sk_pr, peer_sa, ni, int_i, int_r); },
            "error notification rejected");

    rejects([&] { aw::verify_watch_control_auth(39, aw::encode_ike_payload_chain(std::vector<aw::IkePayload>{payloads[1]}), sk_pr, peer_sa, ni, int_i, int_r); },
            "missing IDr rejected");

    rejects([&] { aw::verify_watch_control_auth(36, aw::encode_ike_payload_chain(std::vector<aw::IkePayload>{payloads[0]}), sk_pr, peer_sa, ni, int_i, int_r); },
            "missing AUTH rejected");

    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
