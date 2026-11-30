#include "aw/crypto.hpp"
#include "aw/ike_auth.hpp"
#include "aw/ike_keys.hpp"
#include "aw/ike_protected.hpp"
#include "aw/mlkem768.hpp"
#include "aw/ordinary_ike.hpp"

#include <openssl/evp.h>

#include <algorithm>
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
}  // namespace

int main() {
    const std::array<std::uint8_t, 8> spi_i{1, 2, 3, 4, 5, 6, 7, 8};
    const std::array<std::uint8_t, 8> spi_r{9, 10, 11, 12, 13, 14, 15, 16};
    std::array<std::uint8_t, 32> nonce{};
    std::array<std::uint8_t, 56> key{};
    nonce.fill(0x11);
    key.fill(0x22);
    const auto request = aw::encode_ordinary_sa_init_request(spi_i, nonce, key);
    check(request.size() == 274 && request[16] == 33 && request[17] == 0x20 && request[18] == 34 && request[19] == 0x08,
          "the ordinary request is 274 bytes with an initiator SA_INIT header");
    const auto parsed = aw::parse_ordinary_sa_init_request(request);
    check(parsed.initiator_spi == spi_i && parsed.nonce == nonce && parsed.public_key == key &&
              parsed.responder_spi == std::array<std::uint8_t, 8>{},
          "the request parses back to the SPI, nonce and X448 key");

    const auto response = aw::encode_ordinary_sa_init_response(spi_i, spi_r, nonce, key);
    check(response.size() == 266 && response[19] == 0x20, "the ordinary response is 266 bytes");
    const auto parsed_response = aw::parse_ordinary_sa_init_response(response, spi_i);
    check(parsed_response.responder_spi == spi_r &&
              parsed_response.capability_flags == aw::kOrdinaryCapabilityChildless,
          "the response carries the childless capability");

    const std::array<std::uint8_t, 8> zero{};
    rejects([&] { (void)aw::encode_ordinary_sa_init_request(zero, nonce, key); }, "a zero initiator SPI is rejected");
    auto bad = request;
    bad.back() ^= 1;
    rejects([&] { (void)aw::parse_ordinary_sa_init_request(bad); }, "a mutated proposal is rejected");
    const std::array<std::uint8_t, 8> other{1, 1, 1, 1, 1, 1, 1, 1};
    rejects([&] { (void)aw::parse_ordinary_sa_init_response(response, other); }, "a mismatched initiator SPI is rejected");

    auto kem = aw::mlkem768::PrivateKey::generate();
    check(kem.has_value(), "ML-KEM-768 key generation works");
    if (kem) {
        const auto public_key = kem->public_key();
        const auto plaintext = aw::encode_ordinary_mlkem768_ke(public_key);
        check(plaintext.size() == 1192 && aw::parse_ordinary_mlkem768_ke(plaintext, 1184) ==
                                              std::vector<std::uint8_t>(public_key.begin(), public_key.end()),
              "the ML-KEM-768 public key KE payload round-trips");

        EVP_PKEY* raw_a = EVP_PKEY_Q_keygen(nullptr, nullptr, "X448");
        EVP_PKEY* raw_b = EVP_PKEY_Q_keygen(nullptr, nullptr, "X448");
        std::array<std::uint8_t, 56> priv_a{}, pub_b{};
        std::size_t priv_len = priv_a.size(), pub_len = pub_b.size();
        check(raw_a && raw_b && EVP_PKEY_get_raw_private_key(raw_a, priv_a.data(), &priv_len) == 1 &&
                  EVP_PKEY_get_raw_public_key(raw_b, pub_b.data(), &pub_len) == 1,
              "X448 test keys are available");
        EVP_PKEY_free(raw_a);
        EVP_PKEY_free(raw_b);
        const aw::IkeSaKeys::Spi spi_i{1, 2, 3, 4, 5, 6, 7, 8};
        const aw::IkeSaKeys::Spi spi_r{9, 10, 11, 12, 13, 14, 15, 16};
        const aw::IkeSaKeys::Nonce ni{};
        aw::IkeSaKeys::Nonce nr{};
        nr.fill(2);
        const auto keys = aw::IkeSaKeys::from_x448(priv_a, pub_b, spi_i, spi_r, ni, nr);
        const std::array<std::uint8_t, 8> iv{1, 2, 3, 4, 5, 6, 7, 8};
        const auto request = aw::encrypt_ike_protected_packet(spi_i, spi_r, keys->sk_ei(), 43, 0x08, 1, 34, plaintext, iv);
        check(request.size() == 1249, "the ordinary ML-KEM request is 1249 bytes");
        const auto opened = aw::decrypt_ike_protected_packet(request, spi_i, spi_r, keys->sk_ei(), 0x08, 43, 1);
        const auto opened_key = aw::parse_ordinary_mlkem768_ke(opened.plaintext, 1184);
        const auto encapsulated = aw::mlkem768::encapsulate_to_public_key(
            std::span<const std::uint8_t, aw::mlkem768::kPublicKeyLength>(opened_key.data(), opened_key.size()));
        const auto local_secret = kem->decapsulate(encapsulated->ciphertext);
        check(encapsulated && local_secret && *local_secret == encapsulated->shared_secret,
              "both sides recover the same ML-KEM-768 secret");
        const auto updated = keys->after_additional_exchange(*local_secret);
        const auto response_plain = aw::encode_ordinary_mlkem768_ke(encapsulated->ciphertext);
        const std::array<std::uint8_t, 8> iv_r{8, 7, 6, 5, 4, 3, 2, 1};
        const auto response =
            aw::encrypt_ike_protected_packet(spi_i, spi_r, keys->sk_er(), 43, 0x20, 1, 34, response_plain, iv_r);
        check(response.size() == 1153, "the ordinary ML-KEM response is 1153 bytes");
        const auto int_i = aw::ike_intermediate_auth(spi_i, spi_r, keys->sk_pi(), false, 34, plaintext);
        const auto int_r = aw::ike_intermediate_auth(spi_i, spi_r, keys->sk_pr(), true, 34, response_plain);
        check(int_i != int_r && updated->sk_d() != keys->sk_d(),
              "intermediate authenticators differ and the additional secret changes SK_d");
    }

    std::vector<std::uint8_t> identity(148, 0xab);
    std::vector<std::uint8_t> auth(76, 0xcd);
    const std::array<std::uint8_t, 4> child{1, 2, 3, 4};
    const auto auth_plain = aw::encode_ordinary_ike_auth_request(identity, auth, child, false);
    check(auth_plain.size() == 543 && aw::parse_ordinary_ike_auth_request(auth_plain, identity, auth, false) == child,
          "the ordinary IKE_AUTH request is 543 bytes and keeps the child SPI");
    const std::array<std::uint8_t, 4> zero_child{};
    rejects([&] { (void)aw::encode_ordinary_ike_auth_request(identity, auth, zero_child, false); },
            "a zero child SPI is rejected");
    aw::OrdinaryResponderProfile profile;
    profile.device_name = "watch";
    profile.build_version = "23S303";
    profile.local_prelude = "pre";
    profile.device_type = 18;
    profile.keys_after_first_unlock = true;
    profile.initiator_class_d.fill(0x0d);
    profile.responder_class_d.fill(0x1d);
    profile.initiator_class_c.fill(0x0c);
    profile.responder_class_c.fill(0x1c);
    const std::array<std::uint8_t, 4> child_r{9, 8, 7, 6};
    const auto response_auth = aw::encode_ordinary_ike_auth_response(identity, auth, child_r, profile, false);
    check(aw::parse_ordinary_ike_auth_response(response_auth, identity, auth, profile, false) == child_r,
          "the ordinary IKE_AUTH response keeps the responder child SPI");
    check(std::search(response_auth.begin(), response_auth.end(), profile.initiator_class_d.begin(),
                      profile.initiator_class_d.end()) != response_auth.end(),
          "the Class D address is carried in the response");
    const auto class_c_auth = aw::encode_ordinary_ike_auth_response(identity, auth, child_r, profile, true);
    check(class_c_auth != response_auth, "Class C selects the other inner address pair");
    auto wrong = response_auth;
    wrong.back() ^= 1;
    rejects([&] { (void)aw::parse_ordinary_ike_auth_response(wrong, identity, auth, profile, false); },
            "a changed IKE_AUTH response is rejected");
    rejects([&] { (void)aw::encode_ordinary_ike_auth_response(identity, auth, zero_child, profile, false); },
            "a zero responder child SPI is rejected");

    EVP_PKEY* ed = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519");
    std::array<std::uint8_t, 32> ed_private{}, ed_public{};
    std::size_t ed_private_len = ed_private.size(), ed_public_len = ed_public.size();
    check(ed && EVP_PKEY_get_raw_private_key(ed, ed_private.data(), &ed_private_len) == 1 &&
              EVP_PKEY_get_raw_public_key(ed, ed_public.data(), &ed_public_len) == 1,
          "an Ed25519 test key is available");
    EVP_PKEY_free(ed);
    std::array<std::uint8_t, 64> prf{};
    prf.fill(7);
    std::array<std::uint8_t, 64> int_i{}, int_r{};
    int_i.fill(8);
    int_r.fill(9);
    const auto octets = aw::ordinary_ike_signed_octets(request, nonce, prf, identity, int_i, int_r, 2);
    check(octets.size() == request.size() + 32 + 64 + 64 + 64 + 4, "signed octets include both intermediate authenticators");
    const auto signature = aw::sign_ordinary_ed25519(ed_private, octets);
    const auto auth_body = aw::encode_ordinary_ed25519_auth_body(signature);
    check(auth_body.size() == 76 && auth_body[0] == 14 && aw::verify_ordinary_ed25519(ed_public, octets, signature),
          "the Ed25519 AUTH body verifies");
    auto mutated = octets;
    mutated.back() ^= 1;
    check(!aw::verify_ordinary_ed25519(ed_public, mutated, signature), "a changed transcript does not verify");

    if (failures == 0) std::cout << "ordinary ike ok\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
