#include "aw/ike_control.hpp"
#include "aw/crypto.hpp"
#include "aw/framing.hpp"
#include "aw/ike.hpp"
#include "aw/ike_auth.hpp"
#include "aw/ike_channel.hpp"
#include "aw/ike_keys.hpp"
#include "aw/mlkem.hpp"
#include "aw/uike_stream.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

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
using Bytes = std::vector<std::uint8_t>;
using aw::IkeControlStage;
using aw::IkePayload;
using aw::IkeSaKeys;
using aw::mlkem::kMlKem1024CiphertextLength;
using aw::mlkem::kMlKem1024PublicKeyLength;

constexpr std::string_view kControlId =
    "com.apple.networkrelay.companionlink.pairing.control";

int failures = 0;
void check(bool ok, std::string_view name) {
    if (!ok) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}
template <typename Callback>
void rejects(Callback callback, std::string_view name) {
    try {
        callback();
        check(false, name);
    } catch (const std::exception&) {
    }
}
template <std::size_t N>
std::array<std::uint8_t, N> seq(std::uint8_t first) {
    std::array<std::uint8_t, N> result{};
    for (std::size_t i = 0; i < N; ++i) result[i] = static_cast<std::uint8_t>(first + i);
    return result;
}
std::vector<Bytes> decode_frames(const std::vector<Bytes>& frames) {
    aw::UikeStreamDecoder decoder;
    std::vector<Bytes> packets;
    for (const auto& frame : frames) {
        auto batch = decoder.push(frame);
        packets.insert(packets.end(), batch.begin(), batch.end());
    }
    return packets;
}
std::vector<Bytes> receive_all(aw::IkeControlSession& session, const std::vector<Bytes>& frames) {
    std::vector<Bytes> replies;
    for (const auto& frame : frames) {
        auto batch = session.receive(frame);
        replies.insert(replies.end(), batch.begin(), batch.end());
    }
    return replies;
}

// X448 public derivation for the synthetic responder key; the library only
// exposes the shared-secret direction, so the test derives its own public.
std::array<std::uint8_t, 56> x448_public_key(std::span<const std::uint8_t, 56> private_key) {
    EVP_PKEY* raw = EVP_PKEY_new_raw_private_key(EVP_PKEY_X448, nullptr, private_key.data(),
                                                 private_key.size());
    if (raw == nullptr) throw std::runtime_error("X448 unavailable");
    struct Guard {
        EVP_PKEY* key;
        ~Guard() { EVP_PKEY_free(key); }
    } guard{raw};
    std::size_t length = 56;
    std::array<std::uint8_t, 56> public_key{};
    if (EVP_PKEY_get_raw_public_key(raw, public_key.data(), &length) != 1 || length != 56) {
        throw std::runtime_error("X448 public derivation failed");
    }
    return public_key;
}

Bytes t_notify_body(std::uint16_t kind, std::span<const std::uint8_t> data = {}) {
    Bytes body{0, 0};
    body.push_back(static_cast<std::uint8_t>(kind >> 8));
    body.push_back(static_cast<std::uint8_t>(kind));
    body.insert(body.end(), data.begin(), data.end());
    return body;
}
Bytes t_transform(bool next, std::uint8_t kind, std::uint16_t id,
                  std::span<const std::uint8_t> attrs = {}) {
    Bytes out{next ? std::uint8_t{3} : std::uint8_t{0}, 0};
    const auto length = static_cast<std::uint16_t>(8 + attrs.size());
    out.push_back(static_cast<std::uint8_t>(length >> 8));
    out.push_back(static_cast<std::uint8_t>(length));
    out.push_back(kind);
    out.push_back(0);
    out.push_back(static_cast<std::uint8_t>(id >> 8));
    out.push_back(static_cast<std::uint8_t>(id));
    out.insert(out.end(), attrs.begin(), attrs.end());
    return out;
}

// Independently implemented synthetic responder for the childless control
// exchange. Fixed synthetic material only; no hardware, network or secrets.
struct SyntheticResponder {
    std::array<std::uint8_t, 8> spi_i{};
    std::array<std::uint8_t, 8> spi_r = seq<8>(17);
    std::array<std::uint8_t, 32> ni{};
    std::array<std::uint8_t, 32> nr = seq<32>(192);
    std::array<std::uint8_t, 56> secret_r = seq<56>(64);
    std::array<std::uint8_t, 56> public_r{};
    std::vector<std::uint8_t> initial_packet_i;
    std::vector<std::uint8_t> response_packet;
    std::unique_ptr<IkeSaKeys> keys;
    std::unique_ptr<aw::IkeProtectedChannel> channel;
    aw::IkeAuthDigest int_i{};
    aw::IkeAuthDigest int_r{};
    std::array<std::uint8_t, aw::mlkem::kMlKemSharedSecretLength> kem_shared{};

    void prepare(aw::IkeControlSession& session) {
        public_r = x448_public_key(secret_r);
        auto packets = decode_frames({session.start()});
        check(packets.size() == 1, "responder sees one framed SA_INIT");
        initial_packet_i = packets[0];
        std::copy(initial_packet_i.begin(), initial_packet_i.begin() + 8, spi_i.begin());
        std::array<std::uint8_t, 56> public_i{};
        const auto payloads = aw::parse_ike_payload_chain(
            initial_packet_i[16],
            std::span<const std::uint8_t>(initial_packet_i).subspan(28));
        for (const auto& part : payloads) {
            if (part.payload_type == 40 && part.body.size() == 32) {
                std::copy(part.body.begin(), part.body.end(), ni.begin());
            }
            if (part.payload_type == 34 && part.body.size() == 60 && part.body[0] == 0 &&
                part.body[1] == 32 && part.body[2] == 0 && part.body[3] == 0) {
                std::copy(part.body.begin() + 4, part.body.end(), public_i.begin());
            }
        }
        check(ni != std::array<std::uint8_t, 32>{}, "responder extracted initiator nonce");
        check(public_i != std::array<std::uint8_t, 56>{},
              "responder extracted initiator X448 key");
        keys = IkeSaKeys::from_x448(secret_r, public_i, spi_i, spi_r, ni, nr);

        std::array<std::uint8_t, 4> aes_attributes{0x80, 14, 1, 0};
        std::vector<std::uint8_t> transforms;
        for (const auto& value : {t_transform(true, 1, 20, aes_attributes),
                                 t_transform(true, 2, 7), t_transform(true, 6, 37),
                                 t_transform(false, 4, 32)}) {
            transforms.insert(transforms.end(), value.begin(), value.end());
        }
        Bytes proposal{0, 0};
        const auto proposal_length = static_cast<std::uint16_t>(8 + transforms.size());
        proposal.push_back(static_cast<std::uint8_t>(proposal_length >> 8));
        proposal.push_back(static_cast<std::uint8_t>(proposal_length));
        proposal.insert(proposal.end(), {1, 1, 0, 4});
        proposal.insert(proposal.end(), transforms.begin(), transforms.end());
        Bytes ke{0, 32, 0, 0};
        ke.insert(ke.end(), public_r.begin(), public_r.end());
        const Bytes chain = aw::encode_ike_payload_chain(std::vector<IkePayload>{
            IkePayload{0, false, 33, std::move(proposal)},
            IkePayload{0, false, 34, std::move(ke)},
            IkePayload{0, false, 40, std::vector<std::uint8_t>(nr.begin(), nr.end())},
            IkePayload{0, false, 41, t_notify_body(0x4022)},
            IkePayload{0, false, 41, t_notify_body(0x4036)},
        });
        response_packet = aw::encode_ike_header(spi_i, spi_r, 33, 0x20, 34, 0x20, 0, chain);
    }

    // Feed the responder SA_INIT to the session, receive the ML-KEM request.
    void send_sa_init(aw::IkeControlSession& session) {
        const auto replies = receive_all(session, {aw::encode_uike_packet(response_packet)});
        check(replies.size() == 2, "ML-KEM request splits into two SKF frames");
        const auto packets = decode_frames(replies);
        check(packets.size() == 2, "two decoded KEM request packets");
        channel = aw::IkeProtectedChannel::for_test_vectors(spi_i, spi_r, keys->sk_er(),
                                                            keys->sk_ei(), 0);
        check(!channel->receive(packets[0], 43, 1, 8), "first SKF fragment withheld");
        auto part = channel->receive(packets[1], 43, 1, 8);
        check(part && part->first_payload == 34, "KEM request reassembles");
        int_i = aw::ike_intermediate_auth(spi_i, spi_r, keys->sk_pi(), false, 34,
                                          part->plaintext);
        const auto payloads = aw::parse_ike_payload_chain(part->first_payload, part->plaintext);
        std::array<std::uint8_t, kMlKem1024PublicKeyLength> kem_public{};
        bool found = false;
        for (const auto& item : payloads) {
            if (item.payload_type == 34 && item.body.size() == 4 + kMlKem1024PublicKeyLength &&
                item.body[0] == 0 && item.body[1] == 37 && item.body[2] == 0 &&
                item.body[3] == 0) {
                std::copy(item.body.begin() + 4, item.body.end(), kem_public.begin());
                found = true;
            }
        }
        check(found, "responder extracted ML-KEM public key");
        const auto encapsulated = aw::mlkem::encapsulate_to_public_key(kem_public);
        check(encapsulated.has_value(), "responder encapsulated to initiator key");
        kem_shared = encapsulated->shared_secret;
        Bytes body{0, 37, 0, 0};
        body.insert(body.end(), encapsulated->ciphertext.begin(), encapsulated->ciphertext.end());
        const Bytes plain = aw::encode_ike_payload_chain(
            std::vector<IkePayload>{IkePayload{0, false, 34, std::move(body)}});
        int_r = aw::ike_intermediate_auth(spi_i, spi_r, keys->sk_pr(), true, 34, plain);
        kem_frames.clear();
        for (const auto& packet : channel->seal(43, 1, 32, 34, plain)) {
            kem_frames.push_back(aw::encode_uike_packet(packet));
        }
    }

    std::vector<Bytes> kem_frames;

    // Feed the ML-KEM response to the session, receive the AUTH request,
    // verify the initiator's NULL AUTH from responder-side knowledge, answer.
    void send_kem_response(aw::IkeControlSession& session, bool corrupt_auth) {
        const auto replies = receive_all(session, kem_frames);
        check(replies.size() == 1, "AUTH request is a single frame");
        const auto packets = decode_frames(replies);
        check(packets.size() == 1, "AUTH request decoded");
        auto updated = keys->after_additional_exchange(kem_shared);
        channel = aw::IkeProtectedChannel::for_test_vectors(spi_i, spi_r, updated->sk_er(),
                                                            updated->sk_ei(), 100);
        auto part = channel->receive(packets[0], 35, 2, 8);
        check(part && part->first_payload == 35, "responder opened initiator AUTH");
        const auto payloads = aw::parse_ike_payload_chain(part->first_payload, part->plaintext);
        const IkePayload* idr = nullptr;
        const IkePayload* auth = nullptr;
        for (const auto& item : payloads) {
            if (item.payload_type == 36 && item.body.size() == 4 + kControlId.size() &&
                item.body[0] == 11 && item.body[1] == 0 && item.body[2] == 0 &&
                item.body[3] == 0) {
                idr = &item;
            }
            if (item.payload_type == 39 && item.body.size() == 68 && item.body[0] == 13 &&
                item.body[1] == 0 && item.body[2] == 0 && item.body[3] == 0) {
                auth = &item;
            }
        }
        check(idr != nullptr && auth != nullptr, "initiator AUTH carries identity and AUTH");
        if (idr == nullptr || auth == nullptr) {
            return;
        }
        check(std::equal(kControlId.begin(), kControlId.end(), idr->body.begin() + 4),
              "initiator selected control identity");
        const Bytes idi_body{13, 0, 0, 0};
        const auto id_auth_i = aw::hmac_sha512(updated->sk_pi(), idi_body);
        const std::array<std::uint8_t, 4> exchange_number{0, 0, 0, 2};
        const std::array<std::span<const std::uint8_t>, 6> signed_parts{
            std::span<const std::uint8_t>(initial_packet_i), std::span<const std::uint8_t>(nr),
            std::span<const std::uint8_t>(id_auth_i), std::span<const std::uint8_t>(int_i),
            std::span<const std::uint8_t>(int_r),
            std::span<const std::uint8_t>(exchange_number)};
        const auto expected_auth = aw::ike_null_auth(updated->sk_pi(), signed_parts);
        check(CRYPTO_memcmp(expected_auth.data(), auth->body.data() + 4, expected_auth.size()) == 0,
              "initiator NULL AUTH verifies on responder side");

        const auto id_auth_r = aw::hmac_sha512(updated->sk_pr(), idr->body);
        const std::array<std::span<const std::uint8_t>, 6> responder_parts{
            std::span<const std::uint8_t>(response_packet), std::span<const std::uint8_t>(ni),
            std::span<const std::uint8_t>(id_auth_r), std::span<const std::uint8_t>(int_i),
            std::span<const std::uint8_t>(int_r),
            std::span<const std::uint8_t>(exchange_number)};
        auto auth_r = aw::ike_null_auth(updated->sk_pr(), responder_parts);
        if (corrupt_auth) {
            auth_r[0] ^= 1;
        }
        Bytes auth_body{13, 0, 0, 0};
        auth_body.insert(auth_body.end(), auth_r.begin(), auth_r.end());
        Bytes idr_copy(idr->body.begin(), idr->body.end());
        const Bytes chain = aw::encode_ike_payload_chain(std::vector<IkePayload>{
            IkePayload{0, false, 36, std::move(idr_copy)},
            IkePayload{0, false, 39, std::move(auth_body)},
        });
        channel = aw::IkeProtectedChannel::for_test_vectors(spi_i, spi_r, updated->sk_er(),
                                                            updated->sk_ei(), 200);
        auth_frames.clear();
        for (const auto& packet : channel->seal(35, 2, 32, 36, chain)) {
            auth_frames.push_back(aw::encode_uike_packet(packet));
        }
        keys = std::move(updated);
    }

    std::vector<Bytes> auth_frames;

    // Feed the AUTH response to the session, receive the C545 selection.
    void send_auth_response(aw::IkeControlSession& session) {
        const auto replies = receive_all(session, auth_frames);
        check(replies.size() == 1, "C545 selection is a single frame");
        const auto packets = decode_frames(replies);
        auto part = channel->receive(packets[0], 37, 3, 8);
        check(part && part->first_payload == 41, "responder opened C545 selection");
        const auto payloads = aw::parse_ike_payload_chain(part->first_payload, part->plaintext);
        bool selected = false;
        for (const auto& item : payloads) {
            if (item.payload_type == 41 && item.body.size() >= 8 && item.body[0] == 0 &&
                item.body[1] == 0 && item.body[2] == 0xc5 && item.body[3] == 0x45 &&
                item.body[4] == 1 && item.body[5] == 0 && item.body[6] == 1 &&
                item.body[7] == 2) {
                selected = true;
            }
        }
        check(selected, "responder saw code-pairing selection C545");
        const auto ack = channel->seal(37, 3, 32, 0, {});
        check(ack.size() == 1, "responder produced one ACK packet");
        ack_frame = aw::encode_uike_packet(ack[0]);
    }

    Bytes ack_frame;

    // Deliver the ACK to the session, then build a peer-initiated C546
    // challenge carrying the given method and salt.
    Bytes send_ack(aw::IkeControlSession& session) {
        check(session.receive(ack_frame).empty(), "session ignores empty ACK");
        return ack_frame;
    }

    Bytes build_c546(std::uint8_t method, std::span<const std::uint8_t> salt) {
        Bytes tlv{1, 0, 1, method, 2, 0, static_cast<std::uint8_t>(salt.size())};
        tlv.insert(tlv.end(), salt.begin(), salt.end());
        const Bytes chain = aw::encode_ike_payload_chain(std::vector<IkePayload>{
            IkePayload{0, false, 41, t_notify_body(0xc546, tlv)}});
        const auto sealed = channel->seal(37, 0, 0, 41, chain);
        return aw::encode_uike_packet(sealed[0]);
    }
};

void run_exchange(bool corrupt_auth) {
    auto session = aw::IkeControlSession::create();
    SyntheticResponder responder;
    responder.prepare(*session);
    responder.send_sa_init(*session);
    responder.send_kem_response(*session, corrupt_auth);
    if (corrupt_auth) {
        rejects([&] { responder.send_auth_response(*session); },
                "tampered responder AUTH rejected");
        check(session->stage() == IkeControlStage::Authentication,
              "tampered AUTH leaves session unauthenticated");
        check(!session->has_pin_salt(), "no salt without verified AUTH");
        return;
    }
    responder.send_auth_response(*session);
    check(session->stage() == IkeControlStage::SelectingCode, "selection stage reached");
    responder.send_ack(*session);
    check(session->stage() == IkeControlStage::SelectingCode, "ACK keeps selection stage");

    const auto salt = seq<32>(160);
    Bytes challenge = responder.build_c546(2, salt);
    const auto ack = session->receive(challenge);
    check(ack.size() == 1, "peer challenge ACKed once");
    check(session->stage() == IkeControlStage::PinRequired, "PIN challenge accepted");
    check(session->has_pin_salt() && session->pin_salt() == Bytes(salt.begin(), salt.end()),
          "verified salt exposed");
    const auto replay = session->receive(challenge);
    check(replay == ack, "identical challenge answered from cache");
    check(session->stage() == IkeControlStage::PinRequired, "replay keeps PIN stage");

    const auto other_salt = seq<32>(96);
    rejects([&] { (void)session->receive(responder.build_c546(1, salt)); },
            "non-code-pairing method rejected");
    rejects([&] { (void)session->receive(responder.build_c546(2, other_salt)); },
            "changed salt rejected");
    check(session->stage() == IkeControlStage::PinRequired && session->has_pin_salt() &&
              session->pin_salt() == Bytes(salt.begin(), salt.end()),
          "rejected challenges keep verified salt");
}

}  // namespace

int main() {
    run_exchange(false);
    run_exchange(true);

    rejects([] {
        auto session = aw::IkeControlSession::create();
        (void)session->receive(Bytes(aw::UikeStreamDecoder::kMaxChunkLength + 1, 0));
    }, "oversized input chunk rejected");

    rejects([] {
        auto session = aw::IkeControlSession::create();
        (void)session->pin_salt();
    }, "salt accessor refuses unverified challenge");

    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
