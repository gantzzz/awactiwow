#include "aw/mlkem.hpp"

#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using aw::mlkem::kMlKem1024CiphertextLength;
using aw::mlkem::kMlKem1024PublicKeyLength;
using aw::mlkem::kMlKemSeedLength;
using aw::mlkem::kMlKemSharedSecretLength;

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

std::string read_file(const char* path) {
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

std::array<std::uint8_t, kMlKemSeedLength> synthetic_seed() {
    std::array<std::uint8_t, kMlKemSeedLength> seed{};
    for (std::size_t i = 0; i < seed.size(); ++i) {
        seed[i] = static_cast<std::uint8_t>((i * 0x13u + 0x5Au) & 0xFFu);
    }
    return seed;
}

}  // namespace

int main() {
    const auto kem_public = hex(read_file(AW_TEST_FIXTURE_DIR "/kemPublic.hex"));
    const auto kem_ciphertext = hex(read_file(AW_TEST_FIXTURE_DIR "/kemCiphertext.hex"));
    const auto kem_shared = hex(read_file(AW_TEST_FIXTURE_DIR "/kemShared.hex"));
    check(kem_public.size() == kMlKem1024PublicKeyLength, "synthetic kemPublic length");
    check(kem_ciphertext.size() == kMlKem1024CiphertextLength, "synthetic kemCiphertext length");
    check(kem_shared.size() == kMlKemSharedSecretLength, "synthetic kemShared length");
    if (kem_public.size() != kMlKem1024PublicKeyLength || kem_ciphertext.size() != kMlKem1024CiphertextLength ||
        kem_shared.size() != kMlKemSharedSecretLength) return 1;

    const auto seed = synthetic_seed();
    auto key = aw::mlkem::PrivateKey::from_seed(seed);
    check(key.has_value(), "seed import supported");
    if (key) {
        const auto pub = key->public_key();
        check(std::vector<std::uint8_t>(pub.begin(), pub.end()) == kem_public, "seed->public matches synthetic vector");

        const auto shared = key->decapsulate(std::span<const std::uint8_t, kMlKem1024CiphertextLength>(kem_ciphertext.data(), kem_ciphertext.size()));
        check(shared.has_value(), "decapsulation succeeded");
        if (shared) {
            check(std::vector<std::uint8_t>(shared->begin(), shared->end()) == kem_shared, "decapsulation matches synthetic shared secret");
        }

        const auto enc = key->encapsulate();
        check(enc.has_value(), "encapsulate succeeded");
        if (enc) {
            check(enc->ciphertext.size() == kMlKem1024CiphertextLength, "encapsulate ciphertext length");
            check(enc->shared_secret.size() == kMlKemSharedSecretLength, "encapsulate shared length");
            const auto dec2 = key->decapsulate(std::span<const std::uint8_t, kMlKem1024CiphertextLength>(enc->ciphertext.data(), enc->ciphertext.size()));
            check(dec2.has_value(), "self decapsulation succeeded");
            check(dec2 && std::vector<std::uint8_t>(dec2->begin(), dec2->end()) == std::vector<std::uint8_t>(enc->shared_secret.begin(), enc->shared_secret.end()), "self decapsulation round-trip");
        }
    }

    const auto alt = aw::mlkem::PrivateKey::generate();
    check(alt.has_value(), "fresh key generation via EVP succeeded");
    if (alt) {
        const auto pub = alt->public_key();
        check(pub.size() == kMlKem1024PublicKeyLength, "generated public key length");
        const auto shared1 = alt->decapsulate(std::span<const std::uint8_t, kMlKem1024CiphertextLength>(kem_ciphertext.data(), kem_ciphertext.size()));
        check(shared1.has_value(), "altered key decapsulate succeeded");
        if (shared1) check(std::vector<std::uint8_t>(shared1->begin(), shared1->end()) != kem_shared, "implicit rejection alternative shared secret");
        auto tampered = kem_ciphertext;
        tampered[0] ^= 1;
        const auto shared2 = key ? key->decapsulate(std::span<const std::uint8_t, kMlKem1024CiphertextLength>(tampered.data(), tampered.size())) : std::nullopt;
        check(shared2.has_value(), "tampered ciphertext still returns shared secret");
        if (shared2) check(std::vector<std::uint8_t>(shared2->begin(), shared2->end()) != kem_shared, "tampered ciphertext yields alternative secret");
    }

    if (key && kem_public.size() == kMlKem1024PublicKeyLength) {
        const auto public_span = std::span<const std::uint8_t, kMlKem1024PublicKeyLength>(kem_public.data(), kem_public.size());
        const auto external = aw::mlkem::encapsulate_to_public_key(public_span);
        check(external.has_value(), "encapsulate with imported public key");
        if (external) {
            const auto shared = key->decapsulate(external->ciphertext);
            check(shared && *shared == external->shared_secret, "imported public key encaps/decaps");
        }
    }


    if (failures != 0) return 1;
    std::cout << "mlkem tests passed\n";
    return 0;
}
