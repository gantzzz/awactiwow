#include "aw/encrypted_key_id.hpp"

#include <openssl/evp.h>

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

std::array<std::uint8_t, 32> raw_private(EVP_PKEY* key) {
    std::array<std::uint8_t, 32> out{};
    std::size_t length = out.size();
    if (EVP_PKEY_get_raw_private_key(key, out.data(), &length) != 1) throw std::runtime_error("private key");
    return out;
}

std::array<std::uint8_t, 32> raw_public(EVP_PKEY* key) {
    std::array<std::uint8_t, 32> out{};
    std::size_t length = out.size();
    if (EVP_PKEY_get_raw_public_key(key, out.data(), &length) != 1) throw std::runtime_error("public key");
    return out;
}
}  // namespace

int main() {
    EVP_PKEY* recipient = EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519");
    EVP_PKEY* ephemeral = EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519");
    check(recipient && ephemeral, "X25519 test keys are available");
    const auto recipient_private = raw_private(recipient);
    const auto recipient_public = raw_public(recipient);
    const auto ephemeral_private = raw_private(ephemeral);
    EVP_PKEY_free(recipient);
    EVP_PKEY_free(ephemeral);

    const std::array<std::uint8_t, 16> uuid{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    std::array<std::uint8_t, 79> padding{};
    padding.fill(0x5a);
    const auto plaintext = aw::encrypted_key_id_plaintext(uuid, padding);
    const std::array<std::uint8_t, 32> ni{}, nr{2};
    const std::array<std::uint8_t, 8> spi_i{1}, spi_r{2};
    constexpr std::string_view kService = "com.apple.networkrelay.companionlink.classD";
    const auto sealed = aw::seal_encrypted_key_id(recipient_public, kService, ni, nr, spi_i, spi_r, plaintext, ephemeral_private);
    const auto opened = aw::open_encrypted_key_id(recipient_private, kService, ni, nr, spi_i, spi_r, sealed, uuid);
    const auto body = aw::encrypted_key_id_body(sealed);
    check(opened == uuid && body.size() == 148 && body[0] == 11, "the encrypted Key ID opens to the same UUID");

    const std::array<std::uint8_t, 16> other{};
    rejects([&] { (void)aw::open_encrypted_key_id(recipient_private, kService, ni, nr, spi_i, spi_r, sealed, other); },
            "a different UUID is rejected");
    rejects(
        [&] {
            (void)aw::open_encrypted_key_id(recipient_private, "com.apple.networkrelay.companionlink.classC", ni, nr, spi_i,
                                           spi_r, sealed, uuid);
        },
        "a different service Key ID is rejected");
    auto tampered = sealed;
    tampered.back() ^= 1;
    rejects([&] { (void)aw::open_encrypted_key_id(recipient_private, kService, ni, nr, spi_i, spi_r, tampered, uuid); },
            "a tampered ciphertext is rejected");

    if (failures == 0) std::cout << "encrypted key id ok\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
