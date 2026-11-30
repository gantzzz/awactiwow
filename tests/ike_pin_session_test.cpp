#include "aw/crypto.hpp"
#include "aw/framing.hpp"
#include "aw/ike.hpp"
#include "aw/ike_auth.hpp"
#include "aw/ike_channel.hpp"
#include "aw/ike_keys.hpp"
#include "aw/ike_pin_session.hpp"
#include "aw/mlkem.hpp"
#include "aw/pairing_notify.hpp"
#include "aw/spake2.hpp"
#include "aw/uike_stream.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
using Bytes = std::vector<std::uint8_t>;
int failures = 0;

void check(bool ok, std::string_view name) {
    if (!ok) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}

template <typename F>
void rejects(F callback, std::string_view name) {
    try {
        callback();
        check(false, name);
    } catch (const std::exception&) {
    }
}

template <std::size_t N>
std::array<std::uint8_t, N> seq(std::uint8_t first) {
    std::array<std::uint8_t, N> out{};
    for (std::size_t i = 0; i < N; ++i) out[i] = static_cast<std::uint8_t>(first + i);
    return out;
}

Bytes hex(std::string_view text) {
    Bytes out;
    int high = -1;
    for (char c : text) {
        int value = -1;
        if (c >= '0' && c <= '9') value = c - '0';
        else if (c >= 'a' && c <= 'f') value = c - 'a' + 10;
        else continue;
        if (high < 0) {
            high = value;
        } else {
            out.push_back(static_cast<std::uint8_t>((high << 4) | value));
            high = -1;
        }
    }
    return out;
}

std::vector<Bytes> decode(const std::vector<Bytes>& frames) {
    aw::UikeStreamDecoder decoder;
    std::vector<Bytes> packets;
    for (const auto& frame : frames) {
        auto batch = decoder.push(frame);
        packets.insert(packets.end(), batch.begin(), batch.end());
    }
    return packets;
}

std::vector<Bytes> receive_all(aw::IkePinSession& session, const std::vector<Bytes>& frames) {
    std::vector<Bytes> replies;
    for (const auto& frame : frames) {
        auto batch = session.handle_decoded_packet(decode({frame})[0]);
        replies.insert(replies.end(), batch.begin(), batch.end());
    }
    return replies;
}

Bytes notify(std::uint16_t kind, Bytes data = {}) {
    Bytes body{0, 0, static_cast<std::uint8_t>(kind >> 8), static_cast<std::uint8_t>(kind)};
    body.insert(body.end(), data.begin(), data.end());
    return body;
}

std::array<std::uint8_t, 56> x448_public(std::span<const std::uint8_t, 56> private_key) {
    EVP_PKEY* raw = EVP_PKEY_new_raw_private_key(EVP_PKEY_X448, nullptr, private_key.data(), 56);
    if (!raw) throw std::runtime_error("X448 unavailable");
    struct Guard {
        EVP_PKEY* key;
        ~Guard() { EVP_PKEY_free(key); }
    } guard{raw};
    std::array<std::uint8_t, 56> out{};
    std::size_t length = 56;
    if (EVP_PKEY_get_raw_public_key(raw, out.data(), &length) != 1) throw std::runtime_error("X448 failed");
    return out;
}

Bytes transform(bool next, std::uint8_t kind, std::uint16_t id, Bytes attrs = {}) {
    Bytes out{next ? std::uint8_t{3} : std::uint8_t{0}, 0, 0, static_cast<std::uint8_t>(8 + attrs.size()),
              kind, 0, static_cast<std::uint8_t>(id >> 8), static_cast<std::uint8_t>(id)};
    out.insert(out.end(), attrs.begin(), attrs.end());
    return out;
}

constexpr std::string_view kId = "com.apple.networkrelay.companionlink.pairing.auth.saltedPin";

void pin_derivation_vector() {
    // Independent synthetic PBKDF2-HMAC-SHA256 (1,600,000 rounds) + HKDF-SHA512
    // vector computed via Python hashlib.pbkdf2_hmac + hmac.
    const auto salt = seq<32>(0x40);
    const auto setup = hex("314159265358979323846264");
    std::array<std::uint8_t, 12> binding{};
    std::copy(setup.begin(), setup.end(), binding.begin());
    auto session = aw::IkePinSession::create(Bytes{'4', '8', '2', '9', '1', '7'}, salt, binding);
    check(Bytes(session->pin_seed_for_test().begin(), session->pin_seed_for_test().end()) ==
              hex("cf138d1dbed2b8e215ec6dfef4348154724f8e817826269a7b1c2b07f267712e314159265358979323846264"),
          "derived PIN seed");
    check(Bytes(session->ppk_for_test().begin(), session->ppk_for_test().end()) ==
              hex("e78e795adbb1ca531953781c3d7c979cffd7ef64891d2709ddb33f44f8770e0f"
                  "5af00ebd86e630bfba3ca7d9175463fdb1d44abc7eafd32e53bda9e097e872b8"),
          "derived PPK");
    rejects([&] { (void)aw::IkePinSession::create(Bytes{'4', '8', 'x', '9', '1', '7'}, salt, binding); },
            "non-digit PIN rejected");
}

void full_exchange(bool corrupt_confirmation) {
    const auto salt = seq<32>(0x40);
    const auto setup = seq<12>(0x31);
    auto session = aw::IkePinSession::create(Bytes{'4', '8', '2', '9', '1', '7'}, salt, setup);
    auto packets = decode({session->start()});
    check(packets.size() == 1, "one PIN SA request");
    std::array<std::uint8_t, 8> spi_i{};
    std::copy(packets[0].begin(), packets[0].begin() + 8, spi_i.begin());
    std::array<std::uint8_t, 32> ni{};
    std::array<std::uint8_t, 56> public_i{};
    for (const auto& part : aw::parse_ike_payload_chain(packets[0][16], std::span<const std::uint8_t>(packets[0]).subspan(28))) {
        if (part.payload_type == 40 && part.body.size() == 32) std::copy(part.body.begin(), part.body.end(), ni.begin());
        if (part.payload_type == 34 && part.body.size() == 60) std::copy(part.body.begin() + 4, part.body.end(), public_i.begin());
    }
    const auto secret_r = seq<56>(0x50);
    const auto spi_r = seq<8>(0x71);
    const auto nr = seq<32>(0x80);
    const auto public_r = x448_public(secret_r);
    auto keys = aw::IkeSaKeys::from_x448(secret_r, public_i, spi_i, spi_r, ni, nr);
    Bytes transforms;
    for (const auto& value : {transform(true, 1, 20, {0x80, 14, 1, 0}), transform(true, 2, 7),
                             transform(true, 6, 37), transform(false, 4, 32)}) {
        transforms.insert(transforms.end(), value.begin(), value.end());
    }
    Bytes proposal{0, 0, 0, static_cast<std::uint8_t>(8 + transforms.size()), 1, 1, 0, 4};
    proposal.insert(proposal.end(), transforms.begin(), transforms.end());
    Bytes ke{0, 32, 0, 0};
    ke.insert(ke.end(), public_r.begin(), public_r.end());
    Bytes response = aw::encode_ike_header(spi_i, spi_r, 33, 0x20, 34, 0x20, 0,
        aw::encode_ike_payload_chain(std::vector<aw::IkePayload>{
            {0, false, 33, std::move(proposal)}, {0, false, 34, std::move(ke)},
            {0, false, 40, Bytes(nr.begin(), nr.end())}, {0, false, 41, notify(0x4022)},
            {0, false, 41, notify(0x4028, {0x2a, 0xf9})}, {0, false, 41, notify(0x4033)},
            {0, false, 41, notify(0x4036)}}));
    auto replies = receive_all(*session, {aw::encode_uike_packet(response)});
    auto request = decode(replies);
    check(request.size() == 2 && session->stage() == aw::IkePinStage::AdditionalKeyExchange, "KEM request");
    auto channel = aw::IkeProtectedChannel::for_test_vectors(spi_i, spi_r, keys->sk_er(), keys->sk_ei(), 0);
    check(!channel->receive(request[0], 43, 1, 8), "first fragment withheld");
    auto part = channel->receive(request[1], 43, 1, 8);
    check(part && part->first_payload == 34, "KEM request opens");
    const Bytes initiator_kem_plain = part->plaintext;
    Bytes kem_public;
    for (const auto& item : aw::parse_ike_payload_chain(part->first_payload, part->plaintext)) {
        if (item.payload_type == 34 && item.body.size() == 1572) kem_public.assign(item.body.begin() + 4, item.body.end());
    }
    auto encapsulated = aw::mlkem::encapsulate_to_public_key(
        std::span<const std::uint8_t, aw::mlkem::kMlKem1024PublicKeyLength>(kem_public.data(), 1568));
    check(encapsulated.has_value(), "responder encapsulation");
    Bytes kem_body{0, 37, 0, 0};
    kem_body.insert(kem_body.end(), encapsulated->ciphertext.begin(), encapsulated->ciphertext.end());
    Bytes kem_plain = aw::encode_ike_payload_chain(std::vector<aw::IkePayload>{aw::IkePayload{0, false, 34, std::move(kem_body)}});
    auto kem_frames = channel->seal(43, 1, 32, 34, kem_plain);
    replies = receive_all(*session, {aw::encode_uike_packet(kem_frames[0]), aw::encode_uike_packet(kem_frames[1])});
    check(session->stage() == aw::IkePinStage::Share, "share stage");
    auto updated = keys->after_additional_exchange(encapsulated->shared_secret)->after_ppk(session->ppk_for_test());
    channel = aw::IkeProtectedChannel::for_test_vectors(spi_i, spi_r, updated->sk_er(), updated->sk_ei(), 100);
    auto share_packets = decode(replies);
    part = channel->receive(share_packets[0], 35, 2, 8);
    Bytes share_i, idr{11, 0, 0, 0};
    idr.insert(idr.end(), kId.begin(), kId.end());
    for (const auto& item : aw::parse_ike_payload_chain(part->first_payload, part->plaintext)) {
        if (item.payload_type == 49 && item.body.size() == 65) share_i = item.body;
    }
    Bytes context(spi_i.begin(), spi_i.end());
    context.insert(context.end(), spi_r.begin(), spi_r.end());
    Bytes spake_salt(ni.begin(), ni.end());
    spake_salt.insert(spake_salt.end(), nr.begin(), nr.end());
    auto verifier = aw::Spake2Verifier::create(session->pin_seed_for_test(), spake_salt, context, Bytes{13, 0, 0, 0}, idr);
    const auto verifier_share = verifier.share();
    auto confirmation_v = verifier.process_peer_share(share_i);
    Bytes share_response = aw::encode_ike_payload_chain(std::vector<aw::IkePayload>{
        {0, false, 36, idr}, {0, false, 49, Bytes(verifier_share.begin(), verifier_share.end())},
        {0, false, 41, notify(0x4034, {1})}});
    replies = receive_all(*session, {aw::encode_uike_packet(channel->seal(35, 2, 32, 36, share_response)[0])});
    check(session->stage() == aw::IkePinStage::Confirmation, "confirmation stage");
    auto confirmation_packets = decode(replies);
    part = channel->receive(confirmation_packets[0], 35, 3, 8);
    auto confirmation_u = aw::parse_ike_payload_chain(part->first_payload, part->plaintext)[0].body;
    if (corrupt_confirmation) confirmation_u[0] ^= 1;
    if (corrupt_confirmation) {
        rejects([&] {
            (void)session->handle_decoded_packet(decode({aw::encode_uike_packet(
                channel->seal(35, 3, 32, 49, aw::encode_ike_payload_chain(std::vector<aw::IkePayload>{aw::IkePayload{0, false, 49, confirmation_u}}))[0])})[0]);
        }, "tampered verifier confirmation rejected");
        check(session->stage() == aw::IkePinStage::Confirmation, "stage unchanged after bad confirmation");
        return;
    }
    auto shared = verifier.finish(confirmation_u);
    check(shared.size() == 32, "shared SPAKE key");
    Bytes verifier_confirmation(confirmation_v.begin(), confirmation_v.end());
    replies = receive_all(*session, {aw::encode_uike_packet(channel->seal(35, 3, 32, 49,
        aw::encode_ike_payload_chain(std::vector<aw::IkePayload>{aw::IkePayload{0, false, 49, std::move(verifier_confirmation)}}))[0])});
    check(session->stage() == aw::IkePinStage::Authentication, "authentication stage");
    auto auth_packets = decode(replies);
    part = channel->receive(auth_packets[0], 35, 4, 8);
    check(part && part->first_payload == 39, "initiator AUTH opened");
    // Build the real responder AUTH using the verifier SPAKE2+ shared key.
    auto id_auth = aw::hmac_sha512(updated->sk_pr(), idr);
    Bytes ordered(verifier_share.begin(), verifier_share.end());
    ordered.insert(ordered.end(), share_i.begin(), share_i.end());
    auto gspm = aw::hmac_sha512(updated->sk_pr(), ordered);
    Bytes input(response.begin(), response.end());
    input.insert(input.end(), ni.begin(), ni.end());
    input.insert(input.end(), id_auth.begin(), id_auth.end());
    auto int_i = aw::ike_intermediate_auth(spi_i, spi_r, keys->sk_pi(), false, 34, initiator_kem_plain);
    auto int_r = aw::ike_intermediate_auth(spi_i, spi_r, keys->sk_pr(), true, 34, kem_plain);
    input.insert(input.end(), int_i.begin(), int_i.end());
    input.insert(input.end(), int_r.begin(), int_r.end());
    const std::array<std::uint8_t, 4> number{0, 0, 0, 2};
    input.insert(input.end(), number.begin(), number.end());
    input.insert(input.end(), gspm.begin(), gspm.end());
    auto auth_r = aw::hmac_sha512(shared, input);
    Bytes auth_body{12, 0, 0, 0};
    auth_body.insert(auth_body.end(), auth_r.begin(), auth_r.end());
    Bytes auth_response = aw::encode_ike_payload_chain(std::vector<aw::IkePayload>{
        {0, false, 41, notify(0x4000)}, {0, false, 39, std::move(auth_body)}, {0, false, 41, notify(0x4034)}});
    replies = receive_all(*session, {aw::encode_uike_packet(channel->seal(35, 4, 32, 41, auth_response)[0])});
    check(replies.empty() && session->stage() == aw::IkePinStage::Authenticated, "PIN SA authenticated");
    rejects([&] { (void)session->handle_decoded_packet(packets[0]); }, "post-auth packet rejected");
    auto opening = session->begin_private_notifies();
    check(session->stage() == aw::IkePinStage::NotifyCollecting, "private notifies started");
    auto sent = decode(opening);
    check(!sent.empty(), "private notify request");
    std::optional<aw::IkeReassembled> opened;
    for (const auto& packet : sent) {
        auto piece = channel->receive(packet, 37, 5, 8);
        if (piece) opened = std::move(piece);
    }
    check(opened.has_value() && opened->first_payload == 41, "notify request opens");
    auto local = aw::decode_notify_payloads(opened->first_payload, opened->plaintext);
    check(local.size() == 14 && local.front().type == aw::kNotifyBluetoothOob, "fourteen local notifies");
    if (!opened->plaintext.empty()) OPENSSL_cleanse(opened->plaintext.data(), opened->plaintext.size());
    auto peer = aw::LocalPairingMaterial::generate();
    auto peer_plain = peer->notify_plaintext();
    std::vector<Bytes> inbound;
    for (const auto& packet : channel->seal(37, 0, 0, 41, peer_plain)) inbound.push_back(aw::encode_uike_packet(packet));
    for (const auto& packet : channel->seal(37, 5, 0x20, 0, {})) inbound.push_back(aw::encode_uike_packet(packet));
    if (!peer_plain.empty()) OPENSSL_cleanse(peer_plain.data(), peer_plain.size());
    replies = receive_all(*session, inbound);
    check(session->stage() == aw::IkePinStage::NotifiesExchanged, "private notifies exchanged");
    const auto* summary = session->peer_notify_summary();
    check(summary != nullptr && summary->device_name == "iPhone" && summary->build_version == "23G71" &&
              summary->protocol_version == 24 && !replies.empty(),
          "watch profile accepted without logging key bytes");
}
}  // namespace

int main() {
    pin_derivation_vector();
    full_exchange(false);
    full_exchange(true);
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
