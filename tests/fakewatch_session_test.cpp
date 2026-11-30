#include "aw/bond_record.hpp"
#include "aw/crypto.hpp"
#include "aw/ertm_session.hpp"
#include "aw/framing.hpp"
#include "aw/h4_link.hpp"
#include "aw/h4_smp.hpp"
#include "aw/ike.hpp"
#include "aw/ike_auth.hpp"
#include "aw/ike_channel.hpp"
#include "aw/ike_control.hpp"
#include "aw/ike_keys.hpp"
#include "aw/ike_pairing_engine.hpp"
#include "aw/ike_pin_session.hpp"
#include "aw/mlkem.hpp"
#include "aw/setup_cursor.hpp"
#include "aw/smp.hpp"
#include "aw/smp_crypto.hpp"
#include "aw/smp_p256.hpp"
#include "aw/smp_session.hpp"
#include "aw/spake2.hpp"
#include "aw/uike_stream.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using Bytes = std::vector<std::uint8_t>;
using aw::IkePayload;
using aw::IkeSaKeys;
using aw::mlkem::kMlKem1024PublicKeyLength;

constexpr std::uint16_t kHandle = 0x0041;
constexpr std::uint16_t kClientCid = 0x0040;
constexpr std::uint16_t kWatchCid = 0x0042;
constexpr std::size_t kAclMtu = 27;
constexpr std::string_view kControlId =
    "com.apple.networkrelay.companionlink.pairing.control";
constexpr std::string_view kPinId =
    "com.apple.networkrelay.companionlink.pairing.auth.saltedPin";
// The endpoint name keeps its trailing NUL byte on the wire: nameLength
// counts it, and recordLength equals nameLength + 5.
const Bytes kTerminusPairingName = {'c', 'o', 'm', '.', 'a', 'p', 'p', 'l', 'e',
                                   '.', 't', 'e', 'r', 'm', 'i', 'n', 'u', 's',
                                   'P', 'a', 'i', 'r', 'i', 'n', 'g', '\0'};

int failures = 0;
void check(bool ok, std::string_view name) {
    if (!ok) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}
template <std::size_t N>
std::array<std::uint8_t, N> seq(std::uint8_t first) {
    std::array<std::uint8_t, N> out{};
    for (std::size_t i = 0; i < N; ++i) out[i] = static_cast<std::uint8_t>(first + i);
    return out;
}
template <std::size_t N>
Bytes to_vector(const std::array<std::uint8_t, N>& value) {
    return Bytes(value.begin(), value.end());
}
std::array<std::uint8_t, 7> typed(std::span<const std::uint8_t, 6> address, std::uint8_t type) {
    std::array<std::uint8_t, 7> out{};
    std::copy(address.begin(), address.end(), out.begin());
    out[6] = type;
    return out;
}
std::array<std::uint8_t, 56> x448_public_key(std::span<const std::uint8_t, 56> private_key) {
    EVP_PKEY* raw = EVP_PKEY_new_raw_private_key(EVP_PKEY_X448, nullptr, private_key.data(), 56);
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
Bytes build_sa_init_response(std::span<const std::uint8_t, 56> public_r,
                             std::span<const std::uint8_t, 32> nr,
                             std::span<const std::uint8_t, 8> spi_i,
                             std::span<const std::uint8_t, 8> spi_r,
                             bool pin_profile) {
    const std::array<std::uint8_t, 4> aes_attributes{0x80, 14, 1, 0};
    Bytes transforms;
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
    std::vector<IkePayload> payloads{
        IkePayload{0, false, 33, std::move(proposal)},
        IkePayload{0, false, 34, std::move(ke)},
        IkePayload{0, false, 40, Bytes(nr.begin(), nr.end())},
        IkePayload{0, false, 41, t_notify_body(0x4022)},
    };
    if (pin_profile) {
        payloads.push_back(IkePayload{0, false, 41, t_notify_body(0x4028, Bytes{0x2a, 0xf9})});
        payloads.push_back(IkePayload{0, false, 41, t_notify_body(0x4033)});
    }
    payloads.push_back(IkePayload{0, false, 41, t_notify_body(0x4036)});
    std::array<std::uint8_t, 8> initiator_spi{};
    std::copy(spi_i.begin(), spi_i.end(), initiator_spi.begin());
    std::array<std::uint8_t, 8> responder_spi{};
    std::copy(spi_r.begin(), spi_r.end(), responder_spi.begin());
    return aw::encode_ike_header(initiator_spi, responder_spi, 33, 0x20, 34, 0x20, 0,
                                 aw::encode_ike_payload_chain(std::move(payloads)));
}

// The fake watch: an independently implemented responder for the offline
// pairing sequence. It owns its own H4 demux, the responder side of SMP, the
// watch side of the terminus ERTM pipe (no FCS, per the reference
// TERMINUS_FCS_ENABLED = false) and responder logic for both the control SA
// and the PIN SA. No hardware, sockets or real secrets.
struct FakeWatch {
    aw::smp_p256::KeyPair key = aw::smp_p256::KeyPair::generate();
    std::array<std::uint8_t, 16> randomizer = seq<16>(0x90);
    std::array<std::uint8_t, 16> irk = seq<16>(0x60);
    std::array<std::uint8_t, 6> address = seq<6>(0x22);
    std::array<std::uint8_t, 6> identity_address = seq<6>(0x33);
    std::array<std::uint8_t, 16> client_irk = seq<16>(0x50);
    std::array<std::uint8_t, 12> setup_binding = seq<12>(7);
    Bytes salt = to_vector(seq<32>(160));
    Bytes pin_digits{'1', '2', '3', '4', '5', '6'};

    std::array<std::uint8_t, 64> client_public{};
    std::array<std::uint8_t, 16> client_nonce{};
    std::optional<aw::smp_crypto::F5Result> keys;
    bool bonded = false;

    aw::H4Link link{kHandle};
    std::unique_ptr<aw::ErtmSession> pipe;

    enum class Control { AwaitSaInit, AwaitKem, AwaitAuth, AwaitSelect, Done };
    Control control_stage = Control::AwaitSaInit;
    std::array<std::uint8_t, 8> control_spi_i{};
    std::array<std::uint8_t, 8> control_spi_r = seq<8>(17);
    std::array<std::uint8_t, 32> control_ni{};
    std::array<std::uint8_t, 32> control_nr = seq<32>(192);
    std::array<std::uint8_t, 56> control_secret_r = seq<56>(64);
    Bytes initial_packet_i;
    Bytes control_response;
    std::unique_ptr<IkeSaKeys> control_keys;
    std::unique_ptr<aw::IkeProtectedChannel> control_channel;
    aw::IkeAuthDigest control_int_i{};
    aw::IkeAuthDigest control_int_r{};
    Bytes kem_shared;

    enum class Pin { Inactive, AwaitSaInit, AwaitKem, AwaitShare, AwaitConfirmation, AwaitAuth, Authenticated };
    Pin pin_stage = Pin::Inactive;
    std::array<std::uint8_t, 8> pin_spi_i{};
    std::array<std::uint8_t, 8> pin_spi_r = seq<8>(37);
    std::array<std::uint8_t, 32> pin_ni{};
    std::array<std::uint8_t, 32> pin_nr = seq<32>(224);
    std::array<std::uint8_t, 56> pin_secret_r = seq<56>(80);
    Bytes pin_response;
    Bytes pin_kem_request_plain;
    Bytes pin_kem_plain;
    Bytes pin_encapsulated_shared;
    std::unique_ptr<IkeSaKeys> pin_keys;
    std::unique_ptr<IkeSaKeys> pin_updated;
    std::unique_ptr<aw::IkeProtectedChannel> pin_channel;
    std::optional<aw::Spake2Verifier> verifier;
    Bytes verifier_share;
    Bytes verifier_confirmation;
    Bytes verifier_peer_share;
    Bytes pin_shared;

    aw::UikeStreamDecoder decoder;

    [[nodiscard]] std::vector<Bytes> send_l2cap(std::uint16_t cid, const Bytes& payload) {
        return link.send_l2cap(cid, payload, kAclMtu);
    }

    // CompanionLink signaling on the fixed CID 0x003a, mirroring the reference
    // driver: VERSION_INFO, REMOTE_SERVICES, then CREATE_CHANNEL answered by
    // ACCEPT_CHANNEL with the watch's dynamic CID.
    bool saw_version_exchange = false;
    bool saw_terminus_pairing = false;
    bool channel_established = false;

    [[nodiscard]] std::vector<Bytes> accept_signaling(const Bytes& payload) {
        const auto pdu = aw::decode_companionlink_pdu(aw::kCompanionLinkCurrentVersion, payload);
        if (pdu.opcode == aw::kCompanionLinkVersionInfoOpcode) {
            const auto info = aw::decode_companionlink_version_info(payload);
            check(info.version == aw::kCompanionLinkCurrentVersion,
                  "watch accepts the version exchange");
            saw_version_exchange = true;
            return send_l2cap(
                aw::kCompanionLinkSignalingCid,
                aw::encode_companionlink_version_info(aw::kCompanionLinkCurrentVersion,
                                                      info.features));
        }
        if (pdu.opcode == aw::kCompanionLinkRemoteServicesOpcode) {
            const auto records = aw::decode_companionlink_remote_services(pdu.payload);
            check(records.size() == 1 && records[0].service_id == 1 &&
                      records[0].service_type == 1 && records[0].name == kTerminusPairingName &&
                      records[0].flags == 1,
                  "watch sees the terminusPairing service");
            saw_terminus_pairing = true;
            const std::uint16_t offered = 1;
            return send_l2cap(
                aw::kCompanionLinkSignalingCid,
                aw::encode_companionlink_pdu(
                    aw::kCompanionLinkCurrentVersion, aw::kCompanionLinkCommonServicesOpcode,
                    aw::encode_companionlink_common_services(
                        std::span<const std::uint16_t>(&offered, 1))));
        }
        if (pdu.opcode == aw::kCompanionLinkCreateChannelOpcode) {
            const auto create = aw::decode_companionlink_create_channel(payload);
            check(create.local_cid == kClientCid && create.service_id == 1,
                  "phone creates the pairing channel on CID 0x0040");
            channel_established = true;
            return send_l2cap(aw::kCompanionLinkSignalingCid,
                              aw::encode_companionlink_accept_channel(0, 1, kWatchCid));
        }
        return {};
    }

    [[nodiscard]] std::vector<Bytes> accept_smp(const Bytes& pdu) {
        using aw::BluetoothSmpCodec;
        const auto opcode = BluetoothSmpCodec::opcode(pdu);
        if (opcode == BluetoothSmpCodec::pairing_request_opcode) {
            Bytes response = pdu;
            response[0] = BluetoothSmpCodec::pairing_response_opcode;
            response[1] = 3;
            return send_l2cap(aw::kSmpFixedChannel, response);
        }
        if (opcode == BluetoothSmpCodec::pairing_public_key_opcode) {
            client_public = BluetoothSmpCodec::parse_pairing_public_key(pdu);
            return send_l2cap(aw::kSmpFixedChannel,
                              BluetoothSmpCodec::encode_pairing_public_key(key.public_key()));
        }
        if (opcode == BluetoothSmpCodec::pairing_random_opcode) {
            client_nonce = BluetoothSmpCodec::parse_pairing_random(pdu);
            return send_l2cap(aw::kSmpFixedChannel,
                              BluetoothSmpCodec::encode_pairing_random(seq<16>(0xb0)));
        }
        if (opcode == BluetoothSmpCodec::pairing_dhkey_check_opcode) {
            const auto dh = key.shared_secret(client_public);
            keys = aw::smp_crypto::f5(dh, client_nonce, seq<16>(0xb0),
                                      typed(seq<6>(0x11), 0), typed(address, 1));
            const std::array<std::uint8_t, 3> client_io{1, 1, 0x2d};
            const auto expected = aw::smp_crypto::f6(
                keys->mac_key, client_nonce, seq<16>(0xb0), randomizer, client_io,
                typed(seq<6>(0x11), 0), typed(address, 1));
            const auto received = BluetoothSmpCodec::parse_pairing_dhkey_check(pdu);
            check(CRYPTO_memcmp(expected.data(), received.data(), expected.size()) == 0,
                  "watch verifies the client DHKey check");
            const std::array<std::uint8_t, 3> watch_io{3, 1, 0x2d};
            const auto check_value = aw::smp_crypto::f6(
                keys->mac_key, seq<16>(0xb0), client_nonce, seq<16>(0xa0), watch_io,
                typed(address, 1), typed(seq<6>(0x11), 0));
            bonded = true;
            return send_l2cap(aw::kSmpFixedChannel,
                              BluetoothSmpCodec::encode_pairing_dhkey_check(check_value));
        }
        if (opcode == BluetoothSmpCodec::identity_information_opcode) {
            const auto received_irk = BluetoothSmpCodec::parse_identity_information(pdu);
            check(received_irk == client_irk, "client IRK matches the watch expectation");
            return {};
        }
        return {};
    }

    [[nodiscard]] std::vector<Bytes> accept_h4(const Bytes& frame) {
        if (frame.empty()) return {};
        if (frame[0] == 0x01) {
            // LE Start Encryption: the tail LTK must be the independent f5 LTK.
            check(keys.has_value(), "encryption starts with derived keys");
            if (keys) {
                check(frame.size() == 32 &&
                          CRYPTO_memcmp(frame.data() + 16, keys->ltk.data(), 16) == 0,
                      "controller sees the independent LTK");
            }
            return {Bytes{0x04, 0x0f, 0x04, 0x00, 0x01, 0x19, 0x20},
                    Bytes{0x04, 0x08, 0x04, 0x00, static_cast<std::uint8_t>(kHandle & 0xff),
                          static_cast<std::uint8_t>(kHandle >> 8), 0x01}};
        }
        if (frame[0] != 0x02) return {};
        const auto accepted = link.accept(frame);
        if (accepted.pdu && accepted.pdu->cid == aw::kCompanionLinkSignalingCid) {
            return accept_signaling(accepted.pdu->payload);
        }
        if (accepted.pdu && accepted.pdu->cid == aw::kSmpFixedChannel) {
            return accept_smp(accepted.pdu->payload);
        }
        if (accepted.pdu && accepted.pdu->cid == kWatchCid && pipe) {
            const auto result = pipe->accept(accepted.pdu->payload);
            std::vector<Bytes> out;
            for (const auto& frame_out : result.outbound_frames) {
                auto wrapped = send_l2cap(kClientCid, frame_out);
                out.insert(out.end(), wrapped.begin(), wrapped.end());
            }
            for (const auto& sdu : result.delivered_sdu) {
                auto replies = accept_pipe_sdu(sdu);
                for (const auto& reply : replies) {
                    const auto i_frame = pipe->send_information(reply);
                    auto wrapped = send_l2cap(kClientCid, i_frame);
                    out.insert(out.end(), wrapped.begin(), wrapped.end());
                }
            }
            return out;
        }
        return {};
    }

    [[nodiscard]] std::vector<Bytes> accept_pipe_sdu(const Bytes& sdu) {
        const auto packets = decoder.push(sdu);
        std::vector<Bytes> frames;
        for (const auto& packet : packets) {
            auto replies = accept_ike_packet(packet);
            for (const auto& reply : replies) frames.push_back(aw::encode_uike_packet(reply));
        }
        return frames;
    }

    [[nodiscard]] std::vector<Bytes> accept_ike_packet(const Bytes& packet) {
        // The first packet of each SA cannot be routed by SPI yet: the watch
        // records the initiator SPI from the SA_INIT it is awaiting.
        if (control_stage == Control::AwaitSaInit) {
            return accept_control_packet(packet);
        }
        const bool control_packet = packet.size() >= 8 &&
                                    std::equal(packet.begin(), packet.begin() + 8,
                                               control_spi_i.begin());
        if (control_packet) {
            // The engine's ACK of the C546 challenge needs no reply.
            if (control_stage == Control::Done) return {};
            return accept_control_packet(packet);
        }
        // The first packet of the PIN SA arrives on a fresh SPI and cannot be
        // routed by SPI yet; the watch records the initiator SPI from it.
        if (pin_stage == Pin::AwaitSaInit || pin_stage == Pin::Inactive) {
            return accept_pin_packet(packet);
        }
        const bool pin_packet = packet.size() >= 8 &&
                                std::equal(packet.begin(), packet.begin() + 8, pin_spi_i.begin());
        if (pin_packet) {
            return accept_pin_packet(packet);
        }
        check(false, "watch packet matches a known SA");
        return {};
    }

    [[nodiscard]] std::vector<Bytes> accept_control_packet(const Bytes& packet) {
        if (control_stage == Control::AwaitSaInit) {
            std::copy(packet.begin(), packet.begin() + 8, control_spi_i.begin());
            initial_packet_i = packet;
            std::array<std::uint8_t, 56> public_i{};
            for (const auto& part : aw::parse_ike_payload_chain(
                     packet[16], std::span<const std::uint8_t>(packet).subspan(28))) {
                if (part.payload_type == 40 && part.body.size() == 32) {
                    std::copy(part.body.begin(), part.body.end(), control_ni.begin());
                }
                if (part.payload_type == 34 && part.body.size() == 60 && part.body[0] == 0 &&
                    part.body[1] == 32 && part.body[2] == 0 && part.body[3] == 0) {
                    std::copy(part.body.begin() + 4, part.body.end(), public_i.begin());
                }
            }
            check(control_ni != std::array<std::uint8_t, 32>{},
                  "watch extracted the initiator nonce");
            control_keys = IkeSaKeys::from_x448(control_secret_r, public_i, control_spi_i,
                                                 control_spi_r, control_ni, control_nr);
            control_response =
                build_sa_init_response(x448_public_key(control_secret_r), control_nr,
                                       control_spi_i, control_spi_r, false);
            control_stage = Control::AwaitKem;
            return {control_response};
        }
        if (control_stage == Control::AwaitKem) {
            if (!control_channel) {
                control_channel = aw::IkeProtectedChannel::for_test_vectors(
                    control_spi_i, control_spi_r, control_keys->sk_er(), control_keys->sk_ei(), 0);
            }
            auto part = control_channel->receive(packet, 43, 1, 8);
            if (!part) return {};
            check(part->first_payload == 34, "watch reassembled the KEM request");
            control_int_i =
                aw::ike_intermediate_auth(control_spi_i, control_spi_r, control_keys->sk_pi(),
                                          false, 34, part->plaintext);
            std::array<std::uint8_t, kMlKem1024PublicKeyLength> kem_public{};
            bool found = false;
            for (const auto& item :
                 aw::parse_ike_payload_chain(part->first_payload, part->plaintext)) {
                if (item.payload_type == 34 &&
                    item.body.size() == 4 + kMlKem1024PublicKeyLength && item.body[0] == 0 &&
                    item.body[1] == 37 && item.body[2] == 0 && item.body[3] == 0) {
                    std::copy(item.body.begin() + 4, item.body.end(), kem_public.begin());
                    found = true;
                }
            }
            check(found, "watch extracted the control ML-KEM public key");
            const auto encapsulated = aw::mlkem::encapsulate_to_public_key(kem_public);
            check(encapsulated.has_value(), "watch encapsulated the control key");
            kem_shared.assign(encapsulated->shared_secret.begin(),
                              encapsulated->shared_secret.end());
            Bytes body{0, 37, 0, 0};
            body.insert(body.end(), encapsulated->ciphertext.begin(),
                        encapsulated->ciphertext.end());
            const Bytes plain = aw::encode_ike_payload_chain(
                std::vector<IkePayload>{IkePayload{0, false, 34, std::move(body)}});
            control_int_r = aw::ike_intermediate_auth(control_spi_i, control_spi_r,
                                                      control_keys->sk_pr(), true, 34, plain);
            std::vector<Bytes> replies;
            for (const auto& sealed : control_channel->seal(43, 1, 32, 34, plain)) {
                replies.push_back(sealed);
            }
            control_stage = Control::AwaitAuth;
            return replies;
        }
        if (control_stage == Control::AwaitAuth) {
            auto updated = control_keys->after_additional_exchange(
                std::span<const std::uint8_t, aw::mlkem::kMlKemSharedSecretLength>(
                    kem_shared.data(), kem_shared.size()));
            control_channel = aw::IkeProtectedChannel::for_test_vectors(
                control_spi_i, control_spi_r, updated->sk_er(), updated->sk_ei(), 100);
            auto part = control_channel->receive(packet, 35, 2, 8);
            check(part && part->first_payload == 35, "watch opened the control AUTH");
            if (!part) return {};
            const IkePayload* idr = nullptr;
            const IkePayload* auth = nullptr;
            const auto payloads = aw::parse_ike_payload_chain(part->first_payload, part->plaintext);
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
            check(idr != nullptr && auth != nullptr, "control AUTH carries identity and AUTH");
            if (idr == nullptr || auth == nullptr) return {};
            check(std::equal(kControlId.begin(), kControlId.end(), idr->body.begin() + 4),
                  "initiator selected the control identity");
            const Bytes idi_body{13, 0, 0, 0};
            const auto id_auth_i = aw::hmac_sha512(updated->sk_pi(), idi_body);
            const std::array<std::uint8_t, 4> exchange_number{0, 0, 0, 2};
            const std::array<std::span<const std::uint8_t>, 6> signed_parts{
                std::span<const std::uint8_t>(initial_packet_i),
                std::span<const std::uint8_t>(control_nr),
                std::span<const std::uint8_t>(id_auth_i),
                std::span<const std::uint8_t>(control_int_i),
                std::span<const std::uint8_t>(control_int_r),
                std::span<const std::uint8_t>(exchange_number)};
            const auto expected_auth = aw::ike_null_auth(updated->sk_pi(), signed_parts);
            check(CRYPTO_memcmp(expected_auth.data(), auth->body.data() + 4,
                                expected_auth.size()) == 0,
                  "watch verifies the initiator NULL AUTH");
            const auto id_auth_r = aw::hmac_sha512(updated->sk_pr(), idr->body);
            const std::array<std::span<const std::uint8_t>, 6> responder_parts{
                std::span<const std::uint8_t>(control_response),
                std::span<const std::uint8_t>(control_ni),
                std::span<const std::uint8_t>(id_auth_r),
                std::span<const std::uint8_t>(control_int_i),
                std::span<const std::uint8_t>(control_int_r),
                std::span<const std::uint8_t>(exchange_number)};
            auto auth_r = aw::ike_null_auth(updated->sk_pr(), responder_parts);
            Bytes auth_body{13, 0, 0, 0};
            auth_body.insert(auth_body.end(), auth_r.begin(), auth_r.end());
            Bytes idr_copy(idr->body.begin(), idr->body.end());
            const Bytes chain = aw::encode_ike_payload_chain(std::vector<IkePayload>{
                IkePayload{0, false, 36, std::move(idr_copy)},
                IkePayload{0, false, 39, std::move(auth_body)},
            });
            control_channel = aw::IkeProtectedChannel::for_test_vectors(
                control_spi_i, control_spi_r, updated->sk_er(), updated->sk_ei(), 200);
            control_keys = std::move(updated);
            std::vector<Bytes> replies;
            for (const auto& sealed : control_channel->seal(35, 2, 32, 36, chain)) {
                replies.push_back(sealed);
            }
            control_stage = Control::AwaitSelect;
            return replies;
        }
        if (control_stage == Control::AwaitSelect) {
            auto part = control_channel->receive(packet, 37, 3, 8);
            check(part && part->first_payload == 41, "watch opened the C545 selection");
            if (!part) return {};
            bool selected = false;
            for (const auto& item :
                 aw::parse_ike_payload_chain(part->first_payload, part->plaintext)) {
                if (item.payload_type == 41 && item.body.size() >= 8 && item.body[0] == 0 &&
                    item.body[1] == 0 && item.body[2] == 0xc5 && item.body[3] == 0x45 &&
                    item.body[4] == 1 && item.body[5] == 0 && item.body[6] == 1 &&
                    item.body[7] == 2) {
                    selected = true;
                }
            }
            check(selected, "watch saw the code-pairing selection C545");
            const auto ack = control_channel->seal(37, 3, 32, 0, {});
            check(ack.size() == 1, "watch produced one control ACK");
            Bytes tlv{1, 0, 1, 2, 2, 0, static_cast<std::uint8_t>(salt.size())};
            tlv.insert(tlv.end(), salt.begin(), salt.end());
            const Bytes challenge_chain = aw::encode_ike_payload_chain(std::vector<IkePayload>{
                IkePayload{0, false, 41, t_notify_body(0xc546, tlv)}});
            const auto sealed = control_channel->seal(37, 0, 0, 41, challenge_chain);
            control_stage = Control::Done;
            return {ack[0], sealed[0]};
        }
        return {};
    }

    [[nodiscard]] std::vector<Bytes> accept_pin_packet(const Bytes& packet) {
        if (pin_stage == Pin::AwaitSaInit || pin_stage == Pin::Inactive) {
            std::copy(packet.begin(), packet.begin() + 8, pin_spi_i.begin());
            std::array<std::uint8_t, 56> public_i{};
            for (const auto& part : aw::parse_ike_payload_chain(
                     packet[16], std::span<const std::uint8_t>(packet).subspan(28))) {
                if (part.payload_type == 40 && part.body.size() == 32) {
                    std::copy(part.body.begin(), part.body.end(), pin_ni.begin());
                }
                if (part.payload_type == 34 && part.body.size() == 60 && part.body[0] == 0 &&
                    part.body[1] == 32 && part.body[2] == 0 && part.body[3] == 0) {
                    std::copy(part.body.begin() + 4, part.body.end(), public_i.begin());
                }
            }
            check(pin_ni != std::array<std::uint8_t, 32>{},
                  "watch extracted the PIN SA nonce");
            pin_keys = IkeSaKeys::from_x448(pin_secret_r, public_i, pin_spi_i, pin_spi_r,
                                             pin_ni, pin_nr);
            pin_response = build_sa_init_response(x448_public_key(pin_secret_r), pin_nr,
                                                  pin_spi_i, pin_spi_r, true);
            pin_stage = Pin::AwaitKem;
            return {pin_response};
        }
        if (pin_stage == Pin::AwaitKem) {
            if (!pin_channel) {
                pin_channel = aw::IkeProtectedChannel::for_test_vectors(
                    pin_spi_i, pin_spi_r, pin_keys->sk_er(), pin_keys->sk_ei(), 0);
            }
            auto part = pin_channel->receive(packet, 43, 1, 8);
            if (!part) return {};
            check(part->first_payload == 34, "watch reassembled the PIN SA KEM request");
            pin_kem_request_plain = part->plaintext;
            Bytes kem_public;
            for (const auto& item :
                 aw::parse_ike_payload_chain(part->first_payload, part->plaintext)) {
                if (item.payload_type == 34 && item.body.size() == 1572) {
                    kem_public.assign(item.body.begin() + 4, item.body.end());
                }
            }
            auto encapsulated = aw::mlkem::encapsulate_to_public_key(
                std::span<const std::uint8_t, kMlKem1024PublicKeyLength>(kem_public.data(),
                                                                         1568));
            check(encapsulated.has_value(), "watch encapsulated the PIN SA key");
            pin_encapsulated_shared.assign(encapsulated->shared_secret.begin(),
                                           encapsulated->shared_secret.end());
            Bytes kem_body{0, 37, 0, 0};
            kem_body.insert(kem_body.end(), encapsulated->ciphertext.begin(),
                            encapsulated->ciphertext.end());
            pin_kem_plain = aw::encode_ike_payload_chain(
                std::vector<IkePayload>{IkePayload{0, false, 34, std::move(kem_body)}});
            std::vector<Bytes> replies;
            for (const auto& sealed : pin_channel->seal(43, 1, 32, 34, pin_kem_plain)) {
                replies.push_back(sealed);
            }
            pin_stage = Pin::AwaitShare;
            return replies;
        }
        if (pin_stage == Pin::AwaitShare) {
            const auto derived = aw::derive_watch_pin_material(
                pin_digits, salt,
                std::span<const std::uint8_t, 12>(setup_binding.data(), setup_binding.size()));
            check(derived.has_value(), "watch derived the PIN material");
            if (!pin_updated) {
                pin_updated = pin_keys->after_additional_exchange(
                    std::span<const std::uint8_t, aw::mlkem::kMlKemSharedSecretLength>(
                        pin_encapsulated_shared.data(), pin_encapsulated_shared.size()))
                                   ->after_ppk(derived->ppk);
                pin_channel = aw::IkeProtectedChannel::for_test_vectors(
                    pin_spi_i, pin_spi_r, pin_updated->sk_er(), pin_updated->sk_ei(), 100);
            }
            auto part = pin_channel->receive(packet, 35, 2, 8);
            if (!part) return {};
            Bytes share_i;
            for (const auto& item :
                 aw::parse_ike_payload_chain(part->first_payload, part->plaintext)) {
                if (item.payload_type == 49 && item.body.size() == 65) share_i = item.body;
            }
            check(!share_i.empty(), "watch received the initiator share");
            verifier_peer_share = share_i;
            Bytes context(pin_spi_i.begin(), pin_spi_i.end());
            context.insert(context.end(), pin_spi_r.begin(), pin_spi_r.end());
            Bytes spake_salt(pin_ni.begin(), pin_ni.end());
            spake_salt.insert(spake_salt.end(), pin_nr.begin(), pin_nr.end());
            Bytes idr{11, 0, 0, 0};
            idr.insert(idr.end(), kPinId.begin(), kPinId.end());
            verifier = aw::Spake2Verifier::create(derived->spake2_seed, spake_salt, context,
                                                  Bytes{13, 0, 0, 0}, idr);
            verifier_share = to_vector(verifier->share());
            verifier_confirmation = to_vector(verifier->process_peer_share(share_i));
            Bytes share_response = aw::encode_ike_payload_chain(std::vector<IkePayload>{
                IkePayload{0, false, 36, idr},
                IkePayload{0, false, 49, verifier_share},
                IkePayload{0, false, 41, t_notify_body(0x4034, Bytes{1})}});
            std::vector<Bytes> replies;
            for (const auto& sealed : pin_channel->seal(35, 2, 32, 36, share_response)) {
                replies.push_back(sealed);
            }
            pin_stage = Pin::AwaitConfirmation;
            return replies;
        }
        if (pin_stage == Pin::AwaitConfirmation) {
            auto part = pin_channel->receive(packet, 35, 3, 8);
            check(part.has_value(), "watch opened the confirmation");
            if (!part) return {};
            auto confirmation_u =
                aw::parse_ike_payload_chain(part->first_payload, part->plaintext)[0].body;
            pin_shared = to_vector(verifier->finish(confirmation_u));
            check(pin_shared.size() == 32, "watch finished the SPAKE2 exchange");
            Bytes confirmation_chain = aw::encode_ike_payload_chain(std::vector<IkePayload>{
                IkePayload{0, false, 49, verifier_confirmation}});
            std::vector<Bytes> replies;
            for (const auto& sealed : pin_channel->seal(35, 3, 32, 49, confirmation_chain)) {
                replies.push_back(sealed);
            }
            pin_stage = Pin::AwaitAuth;
            return replies;
        }
        if (pin_stage == Pin::AwaitAuth) {
            auto part = pin_channel->receive(packet, 35, 4, 8);
            check(part.has_value(), "watch opened the PIN SA AUTH");
            if (!part) return {};
            Bytes idr{11, 0, 0, 0};
            idr.insert(idr.end(), kPinId.begin(), kPinId.end());
            const auto id_auth = aw::hmac_sha512(pin_updated->sk_pr(), idr);
            Bytes ordered(verifier_share.begin(), verifier_share.end());
            ordered.insert(ordered.end(), verifier_peer_share.begin(), verifier_peer_share.end());
            auto gspm = aw::hmac_sha512(pin_updated->sk_pr(), ordered);
            Bytes input(pin_response.begin(), pin_response.end());
            input.insert(input.end(), pin_ni.begin(), pin_ni.end());
            input.insert(input.end(), id_auth.begin(), id_auth.end());
            auto int_i = aw::ike_intermediate_auth(pin_spi_i, pin_spi_r, pin_keys->sk_pi(),
                                                   false, 34, pin_kem_request_plain);
            auto int_r = aw::ike_intermediate_auth(pin_spi_i, pin_spi_r, pin_keys->sk_pr(),
                                                   true, 34, pin_kem_plain);
            input.insert(input.end(), int_i.begin(), int_i.end());
            input.insert(input.end(), int_r.begin(), int_r.end());
            const std::array<std::uint8_t, 4> number{0, 0, 0, 2};
            input.insert(input.end(), number.begin(), number.end());
            input.insert(input.end(), gspm.begin(), gspm.end());
            auto auth_r = aw::hmac_sha512(pin_shared, input);
            Bytes auth_body{12, 0, 0, 0};
            auth_body.insert(auth_body.end(), auth_r.begin(), auth_r.end());
            Bytes auth_response = aw::encode_ike_payload_chain(std::vector<IkePayload>{
                IkePayload{0, false, 41, t_notify_body(0x4000)},
                IkePayload{0, false, 39, std::move(auth_body)},
                IkePayload{0, false, 41, t_notify_body(0x4034)}});
            std::vector<Bytes> replies;
            for (const auto& sealed : pin_channel->seal(35, 4, 32, 41, auth_response)) {
                replies.push_back(sealed);
            }
            pin_stage = Pin::Authenticated;
            return replies;
        }
        return {};
    }
};

struct Client {
    std::unique_ptr<aw::SmpSession> smp;
    std::unique_ptr<aw::H4SmpPort> port;
    std::unique_ptr<aw::IkePairingEngine> engine;
    std::unique_ptr<aw::ErtmSession> pipe;
    aw::H4Link link{kHandle};
    bool smp_phase = true;

    [[nodiscard]] std::vector<Bytes> accept(const Bytes& frame) {
        if (frame.empty()) return {};
        if (frame[0] == 0x04) {
            if (smp_phase && smp) smp->observe_controller(frame);
            return {};
        }
        if (frame[0] != 0x02) return {};
        // During pairing the port owns reassembly: every ACL frame must reach
        // it so fragmented PDUs reassemble, and it ignores non-SMP channels.
        if (smp_phase) return port ? port->accept(frame) : std::vector<Bytes>{};
        const auto accepted = link.accept(frame);
        if (!accepted.pdu) return {};
        if (accepted.pdu->cid == aw::kCompanionLinkSignalingCid) return {};
        if (pipe && accepted.pdu->cid == kClientCid) {
            const auto result = pipe->accept(accepted.pdu->payload);
            std::vector<Bytes> out;
            for (const auto& frame_out : result.outbound_frames) {
                auto wrapped = link.send_l2cap(kWatchCid, frame_out, kAclMtu);
                out.insert(out.end(), wrapped.begin(), wrapped.end());
            }
            for (const auto& sdu : result.delivered_sdu) {
                const auto replies = engine->receive(sdu);
                for (const auto& reply : replies) {
                    const auto i_frame = pipe->send_information(reply);
                    auto wrapped = link.send_l2cap(kWatchCid, i_frame, kAclMtu);
                    out.insert(out.end(), wrapped.begin(), wrapped.end());
                }
            }
            return out;
        }
        return {};
    }

    [[nodiscard]] std::vector<Bytes> pipe_send(const Bytes& sdu) {
        const auto i_frame = pipe->send_information(sdu);
        return link.send_l2cap(kWatchCid, i_frame, kAclMtu);
    }
};

void pump(FakeWatch& watch, Client& client, std::vector<Bytes> to_watch,
         std::vector<Bytes> to_client = {}) {
    std::deque<Bytes> watch_queue(to_watch.begin(), to_watch.end());
    std::deque<Bytes> client_queue(to_client.begin(), to_client.end());
    int guard = 0;
    while (!watch_queue.empty() || !client_queue.empty()) {
        if (++guard > 20000) {
            check(false, "fake-watch exchange converged");
            return;
        }
        std::vector<Bytes> watch_replies;
        while (!watch_queue.empty()) {
            const auto frame = watch_queue.front();
            watch_queue.pop_front();
            auto replies = watch.accept_h4(frame);
            client_queue.insert(client_queue.end(), replies.begin(), replies.end());
        }
        std::vector<Bytes> client_replies;
        while (!client_queue.empty()) {
            const auto frame = client_queue.front();
            client_queue.pop_front();
            auto replies = client.accept(frame);
            watch_queue.insert(watch_queue.end(), replies.begin(), replies.end());
        }
    }
}
}  // namespace

int main() {
    FakeWatch watch;
    Client client;

    const auto watch_public = watch.key.public_key();
    std::array<std::uint8_t, 32> watch_x{};
    std::copy(watch_public.begin(), watch_public.begin() + 32, watch_x.begin());
    const auto watch_confirmation = aw::smp_crypto::f4(watch_x, watch_x, watch.randomizer, 0);
    aw::SmpSession::LocalIdentity identity{0, seq<6>(0x11), watch.client_irk};
    client.smp = aw::SmpSession::create(aw::smp_p256::KeyPair::generate(), seq<16>(0xa0),
                                        watch.randomizer, watch_confirmation, identity, 1,
                                        watch.address);
    client.port = std::make_unique<aw::H4SmpPort>(kHandle, *client.smp, kAclMtu);

    pump(watch, client, client.port->pairing_request());
    check(client.smp->stage() == aw::SmpStage::AwaitingLinkEncryption,
          "SMP exchange completes over H4 with an independent responder");
    check(watch.bonded, "watch completed its side of the bond");

    const auto command = client.smp->start_link_encryption(kHandle);
    pump(watch, client, {command});
    check(client.smp->stage() == aw::SmpStage::AwaitingIdentity,
          "encryption events advance the client");

    pump(watch, client, {}, watch.send_l2cap(aw::kSmpFixedChannel,
                                           aw::BluetoothSmpCodec::encode_identity_information(watch.irk)));
    pump(watch, client, {}, watch.send_l2cap(aw::kSmpFixedChannel,
                                           aw::BluetoothSmpCodec::encode_identity_address_information(
                                               1, watch.identity_address)));
    check(client.smp->bonded(), "client completes the bond after identity");
    check(client.smp->bond().long_term_key == watch.keys->ltk,
          "both sides derived the same LTK independently");

    aw::BondRecord record;
    record.local_address = seq<6>(0x11);
    record.peer_connection_address_type = 1;
    record.peer_connection_address = watch.address;
    record.peer_identity_address = watch.identity_address;
    record.long_term_key = client.smp->bond().long_term_key;
    record.local_identity_resolving_key = watch.client_irk;
    record.peer_identity_resolving_key = watch.irk;
    const auto encoded_record = record.encode();
    check(aw::BondRecord::decode(encoded_record).long_term_key == watch.keys->ltk,
          "the bonded record persists the shared LTK");

    auto cursor = aw::record_smp_bond(aw::SetupCursor{});
    check(cursor.state == aw::SetupState::smp_bonded_raw, "cursor records the SMP bond");

    // CompanionLink handshake on the fixed signaling CID, mirroring the
    // reference driver: VERSION_INFO, REMOTE_SERVICES with the terminusPairing
    // record, COMMON_SERVICES, then CREATE_CHANNEL answered by ACCEPT_CHANNEL.
    const aw::CompanionLinkServiceRecord terminus_pairing{1, 1, kTerminusPairingName, 1};
    const auto version_frames = client.link.send_l2cap(
        aw::kCompanionLinkSignalingCid,
        aw::encode_companionlink_version_info(aw::kCompanionLinkCurrentVersion, 0x1521), kAclMtu);
    check(version_frames.size() == 1 &&
              version_frames[0] == Bytes({0x02, 0x41, 0x00, 0x0b, 0x00, 0x07, 0x00, 0x3a, 0x00,
                                         0x09, 0x05, 0x0b, 0x21, 0x15, 0x00, 0x00}),
          "version-info ACL uses the LE non-flushable first fragment");
    pump(watch, client, version_frames);
    check(watch.saw_version_exchange, "watch answered the version exchange");
    const auto remote_frames = client.link.send_l2cap(
        aw::kCompanionLinkSignalingCid,
        aw::encode_companionlink_pdu(
            aw::kCompanionLinkCurrentVersion, aw::kCompanionLinkRemoteServicesOpcode,
            aw::encode_companionlink_remote_services(
                std::span<const aw::CompanionLinkServiceRecord>(&terminus_pairing, 1))),
        kAclMtu);
    pump(watch, client, remote_frames);
    check(watch.saw_terminus_pairing, "watch offered the terminusPairing service");
    const auto create_frames = client.link.send_l2cap(
        aw::kCompanionLinkSignalingCid,
        aw::encode_companionlink_create_channel(kClientCid, 1), kAclMtu);
    pump(watch, client, create_frames);
    check(watch.channel_established, "channel accepted on the watch side");

    client.smp_phase = false;
    client.pipe = std::make_unique<aw::ErtmSession>(kClientCid, kWatchCid, false);
    watch.pipe = std::make_unique<aw::ErtmSession>(kWatchCid, kClientCid, false);
    client.engine = aw::IkePairingEngine::create(watch.setup_binding);

    pump(watch, client, client.pipe_send(client.engine->start()));
    check(client.engine->stage() == aw::IkePairingStage::PinRequired,
          "control SA reaches the PIN challenge through the pipe");
    check(watch.control_stage == FakeWatch::Control::Done,
          "watch finished the control SA with a C546 challenge");

    const auto challenge = client.engine->prepare_pin();
    check(challenge.salt == watch.salt, "the challenge salt is the one the watch sent");
    check(std::equal(challenge.setup.begin(), challenge.setup.end(),
                     watch.setup_binding.begin()),
          "the challenge carries the shared setup binding");

    pump(watch, client,
         client.pipe_send(client.engine->finish_pin_derivation(watch.pin_digits)));
    check(client.engine->stage() == aw::IkePairingStage::PinAuthenticated,
          "PIN SA authenticates through the pipe");
    check(watch.pin_stage == FakeWatch::Pin::Authenticated,
          "watch authenticated its side of the PIN SA");

    // The relay prelude, class D/C child SAs and the IDS transport above them
    // are not ported yet (docs/STATUS.md). This cursor step models the
    // checkpoint only: the pairing pipe finished, so the prelude role is
    // committed from the responder side with confirmed addresses.
    cursor = aw::negotiate_network_relay_prelude(cursor, aw::RelayRole::responder);
    check(cursor.state == aw::SetupState::network_relay_prelude && cursor.addresses_confirmed,
          "cursor marks the responder prelude with confirmed addresses");

    if (failures == 0) {
        std::cout << "fake watch pairing ok\n";
    }
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
