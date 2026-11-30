// The offline assembly of the ordinary Class-D session: ordinary IKE through
// AUTH, child ESP keys, the NetworkRelay data plane, a TCP connection carried
// over it, the IDS control channel, the account RPCs, and the activation
// archive pieces. Everything runs in memory; nothing opens a socket.
#include "aw/activation_archive.hpp"
#include "aw/activation_canonical.hpp"
#include "aw/bplist.hpp"
#include "aw/encrypted_key_id.hpp"
#include "aw/ike_auth.hpp"
#include "aw/ike_keys.hpp"
#include "aw/ike_protected.hpp"
#include "aw/ids_account.hpp"
#include "aw/ids_control.hpp"
#include "aw/inner_addresses.hpp"
#include "aw/ipv6_tcp_stream.hpp"
#include "aw/mlkem768.hpp"
#include "aw/network_relay.hpp"
#include "aw/ordinary_esp.hpp"
#include "aw/ordinary_ike.hpp"

#include <openssl/evp.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

int failures = 0;

void check(bool ok, std::string_view name) {
    if (!ok) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}

std::vector<std::uint8_t> read_fixture(const std::string& name) {
    const std::string path = std::string(AW_TEST_FIXTURE_DIR) + "/" + name;
    FILE* file = std::fopen(path.c_str(), "rb");
    check(file != nullptr, "fixture is missing");
    std::vector<std::uint8_t> bytes;
    int value = 0;
    while ((value = std::fgetc(file)) != EOF) bytes.push_back(static_cast<std::uint8_t>(value));
    std::fclose(file);
    return bytes;
}

struct RawKey {
    std::array<std::uint8_t, 56> priv{};
    std::array<std::uint8_t, 56> pub{};
};

RawKey generate_x448() {
    RawKey key;
    EVP_PKEY* pair = EVP_PKEY_Q_keygen(nullptr, nullptr, "X448");
    std::size_t private_length = key.priv.size(), public_length = key.pub.size();
    check(pair && EVP_PKEY_get_raw_private_key(pair, key.priv.data(), &private_length) == 1 &&
              EVP_PKEY_get_raw_public_key(pair, key.pub.data(), &public_length) == 1,
          "an X448 test key is available");
    EVP_PKEY_free(pair);
    return key;
}

struct ShortKey {
    std::array<std::uint8_t, 32> priv{};
    std::array<std::uint8_t, 32> pub{};
};

ShortKey generate_key(const char* type) {
    ShortKey key;
    EVP_PKEY* pair = EVP_PKEY_Q_keygen(nullptr, nullptr, type);
    std::size_t private_length = key.priv.size(), public_length = key.pub.size();
    check(pair && EVP_PKEY_get_raw_private_key(pair, key.priv.data(), &private_length) == 1 &&
              EVP_PKEY_get_raw_public_key(pair, key.pub.data(), &public_length) == 1,
          "a test key is available");
    EVP_PKEY_free(pair);
    return key;
}

constexpr std::string_view kServiceKeyId = "com.apple.networkrelay.companionlink.classD";

std::array<std::uint8_t, 16> class_d_address(std::span<const std::uint8_t, 6> host) {
    std::array<std::uint8_t, 16> address{0xfd, 0x74, 0x65, 0x72, 0x6d, 0x6e, 0x75, 0x73, 0x00, 0x0d};
    std::copy(host.begin(), host.end(), address.begin() + 10);
    return address;
}

// One direction of the offline data plane: TCP segments go through the
// NetworkRelay known-header framing and then the child ESP encryption.
class DataPlane {
public:
    DataPlane(std::array<std::uint8_t, 16> sender_class_d, std::array<std::uint8_t, 16> receiver_class_d,
              std::array<std::uint8_t, 4> spi, std::array<std::uint8_t, 36> key)
        : decoder_(sender_class_d, receiver_class_d), spi_(spi), key_(key) {}

    [[nodiscard]] std::vector<std::uint8_t> seal(std::span<const std::uint8_t> ip_packet) {
        // The known-header relay payload is the TCP segment; the decoder
        // rebuilds the IPv6 header from the Class-D pair.
        const auto segment = ip_packet.subspan(40);
        const auto frame = aw::encode_network_relay_frame(aw::kNetworkRelayKnownIpv6Tcp, segment);
        ++sequence_;
        return aw::encrypt_ordinary_esp(spi_, key_, sequence_, frame, 0);
    }

    [[nodiscard]] std::vector<std::vector<std::uint8_t>> open(std::span<const std::uint8_t> packet) {
        const auto plain = aw::decrypt_ordinary_esp(spi_, key_, packet);
        std::vector<std::vector<std::uint8_t>> packets;
        for (auto& frame : decoder_.push(plain.payload)) {
            if (!frame.ip_packet.empty()) packets.push_back(std::move(frame.ip_packet));
        }
        return packets;
    }

private:
    aw::NetworkRelayDecoder decoder_;
    std::array<std::uint8_t, 4> spi_{};
    std::array<std::uint8_t, 36> key_{};
    std::uint32_t sequence_ = 0;
};

}  // namespace

int main() {
    const aw::IkeSaKeys::Spi spi_i{1, 2, 3, 4, 5, 6, 7, 8};
    const aw::IkeSaKeys::Spi spi_r{9, 10, 11, 12, 13, 14, 15, 16};
    const auto [priv_i, pub_i] = generate_x448();
    const auto [priv_r, pub_r] = generate_x448();
    aw::IkeSaKeys::Nonce ni{};
    ni.fill(0x11);
    aw::IkeSaKeys::Nonce nr{};
    nr.fill(0x22);

    // SA_INIT both directions.
    const auto sa_init_request = aw::encode_ordinary_sa_init_request(spi_i, ni, pub_i);
    const auto parsed_request = aw::parse_ordinary_sa_init_request(sa_init_request);
    check(parsed_request.nonce == ni && parsed_request.public_key == pub_i, "the SA_INIT request round-trips");
    const auto sa_init_response = aw::encode_ordinary_sa_init_response(spi_i, spi_r, nr, pub_r);
    const auto parsed_response = aw::parse_ordinary_sa_init_response(sa_init_response, spi_i);
    check(parsed_response.nonce == nr, "the SA_INIT response round-trips");
    auto keys_i = aw::IkeSaKeys::from_x448(priv_i, pub_r, spi_i, spi_r, ni, nr);
    auto keys_r = aw::IkeSaKeys::from_x448(priv_r, pub_i, spi_i, spi_r, ni, nr);
    check(keys_i && keys_r && keys_i->sk_d() == keys_r->sk_d(), "both endpoints derive the same SK_d");

    // ML-KEM-768 IKE_INTERMEDIATE.
    auto kem = aw::mlkem768::PrivateKey::generate();
    check(kem.has_value(), "an ML-KEM-768 test key is available");
    const auto kem_public = kem->public_key();
    const auto intermediate_plain = aw::encode_ordinary_mlkem768_ke(kem_public);
    const std::array<std::uint8_t, 8> iv_i{1, 2, 3, 4, 5, 6, 7, 8};
    const auto intermediate_request =
        aw::encrypt_ike_protected_packet(spi_i, spi_r, keys_i->sk_ei(), 43, 0x08, 1, 34, intermediate_plain, iv_i);
    const auto opened = aw::decrypt_ike_protected_packet(intermediate_request, spi_i, spi_r, keys_r->sk_ei(), 0x08, 43, 1);
    const auto opened_key = aw::parse_ordinary_mlkem768_ke(opened.plaintext, 1184);
    check(opened_key.size() == 1184, "the intermediate KE payload round-trips");
    // The responder encapsulates to the initiator's public key and answers with the ciphertext.
    const auto encapsulated = aw::mlkem768::encapsulate_to_public_key(
        std::span<const std::uint8_t, aw::mlkem768::kPublicKeyLength>(opened_key.data(), opened_key.size()));
    check(encapsulated.has_value(), "the responder encapsulates");
    auto updated_r = keys_r->after_additional_exchange(encapsulated->shared_secret);
    const auto response_plain = aw::encode_ordinary_mlkem768_ke(encapsulated->ciphertext);
    const std::array<std::uint8_t, 8> iv_r{8, 7, 6, 5, 4, 3, 2, 1};
    const auto intermediate_response =
        aw::encrypt_ike_protected_packet(spi_i, spi_r, keys_r->sk_er(), 43, 0x20, 1, 34, response_plain, iv_r);
    const auto opened_response =
        aw::decrypt_ike_protected_packet(intermediate_response, spi_i, spi_r, keys_i->sk_er(), 0x20, 43, 1);
    const auto initiator_secret = kem->decapsulate(std::span<const std::uint8_t, aw::mlkem768::kCiphertextLength>(
        aw::parse_ordinary_mlkem768_ke(opened_response.plaintext, 1088).data(), 1088));
    check(initiator_secret && *initiator_secret == encapsulated->shared_secret,
          "the initiator recovers the same intermediate secret");
    auto updated_i = keys_i->after_additional_exchange(*initiator_secret);
    check(updated_i->sk_d() == updated_r->sk_d(), "the full intermediate exchange converges");

    const auto int_i = aw::ike_intermediate_auth(spi_i, spi_r, keys_i->sk_pi(), false, 34, intermediate_plain);
    const auto int_r = aw::ike_intermediate_auth(spi_i, spi_r, keys_r->sk_pr(), true, 34, response_plain);

    // IKE_AUTH: HPKE-sealed Key IDs, Ed25519 AUTH over RFC 7427 octets.
    const auto x25519 = generate_key("X25519");
    const auto ed25519 = generate_key("ED25519");
    std::array<std::uint8_t, 79> padding{};
    const std::array<std::uint8_t, 16> identity_uuid{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                                     0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    const auto id_plaintext = aw::encrypted_key_id_plaintext(identity_uuid, padding);
    std::array<std::uint8_t, 32> ephemeral{};
    ephemeral.fill(0x30);
    const auto sealed_id = aw::seal_encrypted_key_id(x25519.pub, kServiceKeyId, ni, nr, spi_i, spi_r, id_plaintext, ephemeral);
    const auto identity_body = aw::encrypted_key_id_body(sealed_id);
    const auto opened_uuid = aw::open_encrypted_key_id(x25519.priv, kServiceKeyId, ni, nr, spi_i, spi_r, sealed_id, identity_uuid);
    check(opened_uuid == identity_uuid, "the responder opens the initiator Key ID");

    const auto octets_i = aw::ordinary_ike_signed_octets(sa_init_request, nr, updated_i->sk_pi(), identity_body, int_i, int_r, 2);
    const auto signature_i = aw::sign_ordinary_ed25519(ed25519.priv, octets_i);
    const auto auth_body_i = aw::encode_ordinary_ed25519_auth_body(signature_i);
    const std::array<std::uint8_t, 4> child_spi_i{0xa0, 0xa1, 0xa2, 0xa3};
    const std::array<std::uint8_t, 4> child_spi_r{0xb0, 0xb1, 0xb2, 0xb3};
    const auto auth_request = aw::encode_ordinary_ike_auth_request(identity_body, auth_body_i, child_spi_i, false);
    check(auth_request.size() == 543, "the IKE_AUTH request is 543 bytes");
    check(aw::parse_ordinary_ike_auth_request(auth_request, identity_body, auth_body_i, false) == child_spi_i,
          "the responder reads the proposed child SPI");

    const auto responder_identity = aw::encrypted_key_id_body(aw::seal_encrypted_key_id(
        x25519.pub, kServiceKeyId, ni, nr, spi_i, spi_r,
        aw::encrypted_key_id_plaintext(std::array<std::uint8_t, 16>{0x11, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}, padding),
        ephemeral));
    const auto octets_r = aw::ordinary_ike_signed_octets(sa_init_response, ni, updated_r->sk_pr(), responder_identity, int_i, int_r, 2);
    const auto auth_body_r = aw::encode_ordinary_ed25519_auth_body(aw::sign_ordinary_ed25519(ed25519.priv, octets_r));
    aw::OrdinaryResponderProfile profile;
    profile.device_name = "iPhone";
    profile.build_version = "23S303";
    profile.local_prelude = "prelude";
    profile.device_type = 1;
    profile.keys_after_first_unlock = true;
    profile.always_on_wifi = true;
    const std::array<std::uint8_t, 6> phone_host{0x93, 0x15, 0x0d, 0x5b, 0xa7, 0x6e};
    const std::array<std::uint8_t, 6> watch_host{0xc9, 0x32, 0x4f, 0x0b, 0x72, 0x64};
    const auto addresses =
        aw::make_inner_addresses(class_d_address(phone_host), class_d_address(watch_host));
    profile.initiator_class_d = addresses.initiator_class_d;
    profile.responder_class_d = addresses.responder_class_d;
    profile.initiator_class_c = addresses.initiator_class_c;
    profile.responder_class_c = addresses.responder_class_c;
    const auto auth_response = aw::encode_ordinary_ike_auth_response(responder_identity, auth_body_r, child_spi_r, profile, false);
    check(aw::parse_ordinary_ike_auth_response(auth_response, responder_identity, auth_body_r, profile, false) == child_spi_r,
          "the initiator reads the responder child SPI");

    // Child ESP keys protect the relay data plane in both directions.
    const auto child_keys = aw::derive_ordinary_child_keys(updated_i->sk_d(), ni, nr, child_spi_i, child_spi_r);
    DataPlane phone_to_watch(profile.initiator_class_d, profile.responder_class_d, child_spi_r, child_keys.initiator);
    DataPlane watch_to_phone(profile.responder_class_d, profile.initiator_class_d, child_spi_i, child_keys.responder);

    // TCP handshake over the ESP data plane.
    auto phone = aw::TcpStream::active(profile.initiator_class_d, profile.responder_class_d, 49152, aw::kIdsDataPort, 1000);
    const auto syn = phone.start_active_open();
    auto passive = aw::accept_tcp_passive(phone_to_watch.open(phone_to_watch.seal(syn)).at(0), 7000);
    auto& watch = passive.stream;
    const auto accepted = phone.accept(watch_to_phone.open(watch_to_phone.seal(passive.syn_ack)).at(0));
    check(accepted.outbound.size() == 1, "the active open answers the SYN-ACK with the final ACK");
    const auto watch_established =
        watch.accept(phone_to_watch.open(phone_to_watch.seal(accepted.outbound.at(0))).at(0));
    check(phone.state() == aw::TcpState::established && watch_established.state == aw::TcpState::established,
          "the TCP handshake converges over the child ESP");

    // IDS control channel: Hello and SetupChannel ride the established stream.
    aw::IdsControlHello hello;
    hello.control_channel_version = "5";
    hello.product_name = "awactiwow";
    hello.product_version = "0.1.0";
    hello.product_build_version = "1";
    hello.model = "Watch7,18";
    hello.pairing_protocol_version = 5;
    hello.min_compatibility_version = 1;
    hello.max_compatibility_version = 5;
    hello.instance_id = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    hello.device_unique_id = {15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0};
    hello.capability_flags = 0x1234;
    hello.service_min_compatibility_version = 1;
    for (const auto& segment : phone.send(aw::encode_ids_control_hello(hello))) {
        for (const auto& ip : phone_to_watch.open(phone_to_watch.seal(segment))) (void)watch.accept(ip);
    }

    aw::IdsControlSetup setup;
    setup.local_port = 61314;
    setup.remote_port = 61314;
    setup.remote_guid = "00112233-4455-6677-8899-AABBCCDDEEFF";
    setup.account = "account";
    setup.service = "com.apple.madrid";
    setup.name = "iPhone";
    const auto setup_frame = aw::encode_ids_control_setup(setup);
    const auto round_setup = aw::decode_ids_control_setup(setup_frame);
    check(round_setup.service == "com.apple.madrid" && round_setup.local_port == 61314,
          "the SetupChannel frame round-trips");

    // The account RPC crosses the same pipe: fetch, then an SPS sync receipt.
    aw::BplistValue fetch = aw::BplistValue::make_dictionary({
        {"command", aw::BplistValue::make_integer(17)},
        {"unique-id", aw::BplistValue::make_string("00112233-4455-6677-8899-aabbccddeeff")},
        {"serviceTypes", aw::BplistValue::make_array({aw::BplistValue::make_string("com.apple.madrid")})},
    });
    std::optional<aw::IdsAccountReply> reply;
    for (const auto& segment : phone.send(aw::encode_bplist(fetch))) {
        for (const auto& ip : phone_to_watch.open(phone_to_watch.seal(segment))) {
            const auto inbound = watch.accept(ip);
            if (!inbound.delivered.empty()) {
                reply = aw::ids_remote_account_accept(inbound.delivered, [](const aw::SpsCompanionInfo&) {});
            }
        }
    }
    check(reply.has_value() && reply->command == 18, "the watch answers the account fetch");
    const auto fetch_reply = aw::decode_bplist(reply->payload);
    bool saw_account_map = false;
    for (const auto& entry : fetch_reply.dictionary) saw_account_map |= entry.key == "accountMap";
    check(saw_account_map, "the fetch reply carries the account map");

    aw::BplistValue sync = aw::BplistValue::make_dictionary({
        {"command", aw::BplistValue::make_integer(15)},
        {"unique-id", aw::BplistValue::make_string("00112233-4455-6677-8899-aabbccddeeff")},
        {"sync-payload", aw::BplistValue::make_dictionary({
            {"command", aw::BplistValue::make_integer(5)},
            {"sps-device-udid", aw::BplistValue::make_string("00008020-0011223344556677")},
            {"sps-phone-numbers", aw::BplistValue::make_array({})},
        })},
    });
    std::optional<aw::IdsAccountReply> sync_reply;
    for (const auto& segment : phone.send(aw::encode_bplist(sync))) {
        for (const auto& ip : phone_to_watch.open(phone_to_watch.seal(segment))) {
            const auto inbound = watch.accept(ip);
            if (!inbound.delivered.empty()) sync_reply = aw::ids_remote_account_accept(inbound.delivered);
        }
    }
    check(sync_reply.has_value() &&
              aw::decode_bplist(sync_reply->payload).dictionary.size() == 3,
          "the sync receipt is acknowledged");

    // The activation archive and canonicalizer close the chain.
    const auto archive_request = aw::decode_activation_request(read_fixture("activation_request_archive.bplist"));
    check(archive_request.method == "POST" && archive_request.url == "https://example.invalid/deviceActivation",
          "the activation request archive decodes inside the session");
    const auto canonical = aw::canonicalize_activation_response(read_fixture("activation-resolved-body-synthetic.bin"), "bplist");
    check(canonical.changed && canonical.body == read_fixture("activation-record-synthetic-canonical.bplist"),
          "the activation record canonicalizes");

    if (failures == 0) std::cout << "ordinary session ok\n";
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
