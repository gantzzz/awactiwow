#include "aw/ike_protected.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
int failures = 0;

void check(bool ok, std::string_view label) {
    if (!ok) {
        ++failures;
        std::cerr << "FAIL: " << label << '\n';
    }
}

std::vector<std::uint8_t> hex(std::string_view text) {
    std::vector<std::uint8_t> out;
    int hi = -1;
    for (char c : text) {
        if (c == ' ' || c == '\n' || c == '\t' || c == '\r') continue;
        int v = -1;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = 10 + c - 'a';
        else if (c >= 'A' && c <= 'F') v = 10 + c - 'A';
        else throw std::invalid_argument("bad hex");
        if (hi < 0) {
            hi = v;
        } else {
            out.push_back(static_cast<std::uint8_t>((hi << 4) | v));
            hi = -1;
        }
    }
    if (hi >= 0) throw std::invalid_argument("odd hex");
    return out;
}

template <typename F>
void rejects(F&& f, std::string_view label) {
    try {
        f();
        check(false, label);
    } catch (const std::invalid_argument&) {
    }
}
}  // namespace

int main() {
    // Independent synthetic RFC 5282 / RFC 7383 AES-256-GCM test vectors
    // generated via Python + OpenSSL libcrypto EVP_aes_256_gcm.
    std::array<std::uint8_t, 36> key{};
    {
        const auto key_bytes = hex("3a434c555e677079828b949da6afb8c1cad3dce5eef70009121b242d363f48515a636c75");
        std::copy(key_bytes.begin(), key_bytes.end(), key.begin());
    }
    const auto packet = hex(
        "212223242526272831323334353637382e202520000000040000004529000029"
        "2021222324252627d9077710daf4f99ca39666a3f786b87f1d97b8c89728ea69"
        "5ebe6f6061");
    const std::array<std::uint8_t, 8> spi_i{0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28};
    const std::array<std::uint8_t, 8> spi_r{0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38};

    const std::vector<std::uint8_t> plain = hex("0000000c0000c54601000405");
    const auto decoded = aw::decrypt_ike_protected_packet(packet, spi_i, spi_r, key, 0x20, 0x25, 4);
    check(!decoded.fragmented, "vector is SK");
    check(decoded.next_payload == 0x2e, "SK outer payload type preserved");
    check(decoded.first_inner_payload == 0x29, "first inner payload");
    check(decoded.message_id == 4, "message id");
    check(decoded.plaintext == plain, "decrypt recovers plaintext");

    const std::array<std::uint8_t, 8> iv{0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27};
    const auto encoded = aw::encrypt_ike_protected_packet(spi_i, spi_r, key, 0x25, 0x20, 4, 0x29, plain, iv, false);
    check(encoded == packet, "SK encrypt matches independent AES-256-GCM vector");

    const auto round = aw::decrypt_ike_protected_packet(encoded, spi_i, spi_r, key, 0x20, 0x25, 4);
    check(round.first_inner_payload == 0x29 && !round.fragmented, "roundtrip SK metadata");

    auto tampered = packet;
    tampered.back() ^= 1;
    rejects([&] { (void)aw::decrypt_ike_protected_packet(tampered, spi_i, spi_r, key, 0x20, 0x25, 4); },
            "bad tag rejected");

    auto bad_length = packet;
    bad_length[27] ^= 1;
    rejects([&] { (void)aw::decrypt_ike_protected_packet(bad_length, spi_i, spi_r, key, 0x20, 0x25, 4); },
            "length mismatch rejected");

    const std::array<std::uint8_t, 8> fragment_iv{1, 2, 3, 4, 5, 6, 7, 8};
    const auto fragment = aw::encrypt_ike_protected_packet(spi_i, spi_r, key, 0x25, 0x20, 4, 0x29, plain, fragment_iv, true, 1, 2);
    check(fragment.size() == 36U + 8U + plain.size() + 1U + 16U && fragment[16] == 53, "SKF packet layout");
    const auto decoded_fragment = aw::decrypt_ike_protected_packet(fragment, spi_i, spi_r, key, 0x20, 0x25, 4);
    check(decoded_fragment.fragmented && decoded_fragment.fragment.number == 1 &&
              decoded_fragment.fragment.total == 2 && decoded_fragment.plaintext == plain,
          "SKF decrypt and metadata");

    const auto first_plain = hex("aabbccddeeff");
    const auto first_gold = hex(
        "2122232425262728313233343536373835202b20000000020000004322000027"
        "000100020102030405060708b0a9fd8c1914a1c203cc3dd4bab281c1e39a99e4"
        "441bd5");
    const auto first_encoded = aw::encrypt_ike_protected_packet(
        spi_i, spi_r, key, 43, 0x20, 2, 34, first_plain, fragment_iv, true, 1, 2);
    check(first_encoded == first_gold, "SKF first fragment independent AES-GCM vector");

    const std::array<std::uint8_t, 8> second_iv{0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18};
    const auto second_plain = hex("10203040506070");
    const auto second_gold = hex(
        "2122232425262728313233343536373835202b20000000020000004400000028"
        "000200021112131415161718bf608d5da1b2a854400a662037020121d47eb693"
        "dcf59491");
    const auto second_encoded = aw::encrypt_ike_protected_packet(
        spi_i, spi_r, key, 43, 0x20, 2, 0, second_plain, second_iv, true, 2, 2);
    check(second_encoded == second_gold, "SKF second fragment independent AES-GCM vector");

    const auto decoded_second = aw::decrypt_ike_protected_packet(second_gold, spi_i, spi_r, key, 0x20, 43, 2);
    check(decoded_second.fragment.number == 2 && decoded_second.first_inner_payload == 0 &&
              decoded_second.plaintext == second_plain,
          "SKF second fragment independent decrypt");

    auto altered_fragment = fragment;
    altered_fragment[35] ^= 1;
    rejects([&] { (void)aw::decrypt_ike_protected_packet(altered_fragment, spi_i, spi_r, key, 0x20, 0x25, 4); },
            "authenticated fragment header tamper");
    rejects([&] { (void)aw::encrypt_ike_protected_packet(spi_i, spi_r, key, 0x25, 0x20, 4, 0x29, plain, iv, true, 2, 2); },
            "only fragment one may have first payload");
    rejects([&] { (void)aw::encrypt_ike_protected_packet(spi_i, spi_r, key, 0x25, 0x20, 4, 0x29, plain, iv, true, 1, 17); },
            "fragment count bound");
    rejects([&] { (void)aw::encrypt_ike_protected_packet(spi_i, spi_r, key, 0x25, 0x20, 4, 0x29, plain, iv, true, 0, 1); },
            "fragment number zero rejected");
    rejects([&] { (void)aw::encrypt_ike_protected_packet(spi_i, spi_r, key, 0x25, 0x20, 4, 0x29, plain, iv, false, 1, 1); },
            "unexpected fragment metadata rejected");

    if (failures != 0) return EXIT_FAILURE;
    std::cout << "IKE protected tests passed\n";
    return EXIT_SUCCESS;
}
