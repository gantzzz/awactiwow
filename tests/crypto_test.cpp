#include "aw/crypto.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <span>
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

std::vector<std::uint8_t> hex(std::string_view s) {
    std::vector<std::uint8_t> out;
    int hi = -1;
    for (char c : s) {
        if (c == ' ' || c == '\n') continue;
        int v = -1;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else continue;
        if (hi < 0) hi = v;
        else { out.push_back(static_cast<std::uint8_t>((hi << 4) | v)); hi = -1; }
    }
    return out;
}

}  // namespace

int main() {
    const auto key = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    const auto msg = hex("4869205468657265");
    const auto mac = aw::hmac_sha512(key, msg);
    const auto expected_hmac = hex(
        "87aa7cdea5ef619d4ff0b4241a1d6cb0"
        "2379f4e2ce4ec2787ad0b30545e17cde"
        "daa833b7d6b8a702038b274eaea3f4e4"
        "be9d914eeb61f1702e696c203a126854");
    check(std::vector<std::uint8_t>(mac.begin(), mac.end()) == expected_hmac, "HMAC-SHA512 RFC 4231 case 1");

    const auto prf = aw::prf_plus_sha512(key, msg, 80);
    check(prf.size() == 80, "prf+ length");
    std::vector<std::uint8_t> prf_seed(msg.begin(), msg.end());
    prf_seed.push_back(0x01);
    const auto prf1 = aw::hmac_sha512(key, prf_seed);
    check(std::vector<std::uint8_t>(prf.begin(), prf.begin() + 64) == std::vector<std::uint8_t>(prf1.begin(), prf1.end()), "prf+ first block = HMAC(seed||counter)");

    const auto pbk = aw::pbkdf2_hmac_sha256(hex("70617373776f7264"), hex("73616c74"), 1, 32);
    check(pbk.size() == 32, "PBKDF2 length");
    // Known SHA-256 PBKDF2 vector for password=salt=common RFC 6070 inputs.
    const auto expected_pbk = hex("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
    check(pbk == expected_pbk, "PBKDF2-HMAC-SHA256 known vector");

    // RFC 7748 section 5.2, first X448 scalar multiplication vector.
    const auto rfc_scalar_bytes = hex(
        "3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121"
        "700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3");
    const auto rfc_u_bytes = hex(
        "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9"
        "814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086");
    const auto rfc_result = hex(
        "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239f"
        "e14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f");
    std::array<std::uint8_t, aw::kX448PublicKeyLength> rfc_scalar{}, rfc_u{};
    std::copy(rfc_scalar_bytes.begin(), rfc_scalar_bytes.end(), rfc_scalar.begin());
    std::copy(rfc_u_bytes.begin(), rfc_u_bytes.end(), rfc_u.begin());
    const auto rfc_shared = aw::x448_shared_secret(rfc_scalar, rfc_u);
    check(std::vector<std::uint8_t>(rfc_shared.begin(), rfc_shared.end()) == rfc_result, "X448 RFC 7748 vector");

    const std::array<std::uint8_t, aw::kX448PublicKeyLength> private_key = [] {
        std::array<std::uint8_t, aw::kX448PublicKeyLength> v{};
        for (std::size_t i = 0; i < v.size(); ++i) v[i] = static_cast<std::uint8_t>(i + 1);
        return v;
    }();
    const std::array<std::uint8_t, aw::kX448PublicKeyLength> peer_key = [] {
        std::array<std::uint8_t, aw::kX448PublicKeyLength> v{};
        for (std::size_t i = 0; i < v.size(); ++i) v[i] = static_cast<std::uint8_t>(0x55 ^ i);
        return v;
    }();
    const auto shared = aw::x448_shared_secret(private_key, peer_key);
    bool shared_nonzero = false;
    for (auto b : shared) shared_nonzero |= (b != 0);
    check(shared_nonzero, "X448 shared secret non-zero");

    const std::array<std::uint8_t, aw::kAes256KeyLength> aes_key{};
    const std::array<std::uint8_t, aw::kAesGcmNonceLength> nonce{};
    const auto plaintext = hex("00000000000000000000000000000000");
    const auto enc = aw::encrypt_aes_256_gcm(aes_key, nonce, plaintext);
    const auto expected_ct = hex("cea7403d4d606b6e074ec5d3baf39d18");
    const auto expected_tag = hex("d0d1c8a799996bf0265b98b5d48ab919");
    check(enc.ciphertext == expected_ct, "AES-GCM NIST ciphertext");
    check(std::vector<std::uint8_t>(enc.tag.begin(), enc.tag.end()) == expected_tag, "AES-GCM NIST tag");
    auto dec = aw::decrypt_aes_256_gcm(aes_key, nonce, enc.ciphertext, enc.tag);
    check(dec.has_value() && *dec == plaintext, "AES-GCM decrypt round-trip");
    auto tampered = enc.ciphertext;
    tampered[0] ^= 0x01;
    auto fail = aw::decrypt_aes_256_gcm(aes_key, nonce, tampered, enc.tag);
    check(!fail.has_value(), "AES-GCM tamper rejected");

    const auto empty = aw::encrypt_aes_256_gcm(aes_key, nonce, {});
    check(empty.ciphertext.empty(), "empty AES-GCM ciphertext");
    check(std::vector<std::uint8_t>(empty.tag.begin(), empty.tag.end()) ==
          hex("530f8afbc74536b9a963b4f1c4cb738b"), "empty AES-GCM known tag");
    const auto empty_plain = aw::decrypt_aes_256_gcm(aes_key, nonce, empty.ciphertext, empty.tag);
    check(empty_plain && empty_plain->empty(), "empty AES-GCM decrypt");
    const auto aad = hex("000102030405060708090a0b0c0d0e0f");
    const auto empty_aad = aw::encrypt_aes_256_gcm(aes_key, nonce, {}, aad);
    check(empty_aad.ciphertext.empty(), "AAD-only AES-GCM ciphertext");
    const auto empty_aad_plain = aw::decrypt_aes_256_gcm(aes_key, nonce, empty_aad.ciphertext, empty_aad.tag, aad);
    check(empty_aad_plain && empty_aad_plain->empty(), "AAD-only AES-GCM decrypt");
    auto wrong_tag = empty_aad.tag;
    wrong_tag[0] ^= 1;
    check(!aw::decrypt_aes_256_gcm(aes_key, nonce, empty_aad.ciphertext, wrong_tag, aad), "AAD-only bad tag rejected");
    bool rejected = false;
    try { (void)aw::prf_plus_sha512(key, msg, 255U * 64U + 1U); } catch (const std::invalid_argument&) { rejected = true; }
    check(rejected, "prf+ exceeding counter limit rejected");
    rejected = false;
    try { (void)aw::pbkdf2_hmac_sha256(key, msg, std::numeric_limits<std::uint32_t>::max(), 1); }
    catch (const std::invalid_argument&) { rejected = true; }
    check(rejected, "PBKDF2 iterations exceeding OpenSSL int rejected");
    std::array<std::uint8_t, aw::kX448PublicKeyLength> invalid_peer{};
    rejected = false;
    try { (void)aw::x448_shared_secret(private_key, invalid_peer); } catch (const std::exception&) { rejected = true; }
    check(rejected, "X448 all-zero peer rejected");

    // Independently computed using Python hashlib.pbkdf2_hmac and hmac.
    std::array<std::uint8_t, aw::kSetupBindingLength> binding{};
    std::array<std::uint8_t, 32> salt{};
    for (std::size_t i = 0; i < binding.size(); ++i) binding[i] = static_cast<std::uint8_t>(i);
    for (std::size_t i = 0; i < salt.size(); ++i) salt[i] = static_cast<std::uint8_t>(i);
    const auto synthetic_pin = aw::derive_watch_pin_material(
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>("123456"), 6), salt, binding);
    check(synthetic_pin.has_value(), "synthetic PIN accepted");
    if (synthetic_pin) {
        check(std::vector<std::uint8_t>(synthetic_pin->spake2_seed.begin(), synthetic_pin->spake2_seed.end()) == hex(
            "34ae70b9e77b1e6769f2a06cc6b0f9b8a70a8d72fdb39abf390ac853e63c96db000102030405060708090a0b"),
            "watch PIN seed known-answer");
        check(std::vector<std::uint8_t>(synthetic_pin->ppk.begin(), synthetic_pin->ppk.end()) == hex(
            "3243c7c227fd0a31e3d8c6272de1518606cea408d5a4cbaaaa20054e57d39b27"
            "3daea9c491994eddd9e44a363143ca23b0901ade43a288e29a8534cee584eed6"),
            "watch PIN PPK known-answer");
    }
    const std::array<std::uint8_t, aw::kSetupBindingLength> setup{};
    const auto invalid_pin = aw::derive_watch_pin_material(
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>("12x456"), 6),
        std::array<std::uint8_t, 32>{}, setup);
    check(!invalid_pin, "non-numeric PIN rejected");
    const auto invalid_salt = aw::derive_watch_pin_material(
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>("123456"), 6),
        std::array<std::uint8_t, 16>{}, setup);
    check(!invalid_salt, "undersized salt rejected");

    if (failures != 0) {
        return 1;
    }
    std::cout << "crypto tests passed\n";
    return 0;
}
