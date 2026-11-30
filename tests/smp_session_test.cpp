#include "aw/bond_record.hpp"
#include "aw/hci.hpp"
#include "aw/oob.hpp"
#include "aw/smp.hpp"
#include "aw/smp_crypto.hpp"
#include "aw/smp_p256.hpp"
#include "aw/smp_session.hpp"

#include <openssl/crypto.h>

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
    if (!ok) { std::cerr << "FAIL: " << name << '\n'; ++failures; }
}
template <typename F> void rejects(F callback, std::string_view name) {
    try { callback(); check(false, name); } catch (const std::exception&) {}
}
template <std::size_t N> std::array<std::uint8_t, N> seq(std::uint8_t first) {
    std::array<std::uint8_t, N> out{};
    for (std::size_t i = 0; i < N; ++i) out[i] = static_cast<std::uint8_t>(first + i);
    return out;
}
std::array<std::uint8_t, 7> typed(std::span<const std::uint8_t, 6> address, std::uint8_t type) {
    std::array<std::uint8_t, 7> out{};
    std::copy(address.begin(), address.end(), out.begin());
    out[6] = type;
    return out;
}

void bond_record_vector() {
    aw::BondRecord record;
    record.local_address = seq<6>(0x10);
    record.peer_connection_address_type = 1;
    record.peer_connection_address = seq<6>(0x20);
    record.peer_identity_address = seq<6>(0x30);
    record.long_term_key = seq<16>(0x40);
    record.local_identity_resolving_key = seq<16>(0x50);
    record.peer_identity_resolving_key = seq<16>(0x60);
    const auto encoded = record.encode();
    check(encoded.size() == 75, "bond record length");
    check(aw::BondRecord::peer_identity_address_text(encoded) == "35:34:33:32:31:30", "address text");
    const auto decoded = aw::BondRecord::decode(encoded);
    check(decoded.long_term_key == record.long_term_key && decoded.peer_connection_address_type == 1,
          "bond record round trip");
    auto bad = encoded; bad[0] ^= 1;
    rejects([&] { (void)aw::BondRecord::decode(bad); }, "bad magic rejected");
}

void full_exchange(bool corrupt_check) {
    auto local = aw::smp_p256::KeyPair::generate();
    auto peer = aw::smp_p256::KeyPair::generate();
    const auto peer_public = peer.public_key();
    std::array<std::uint8_t, 32> peer_x{};
    std::copy(peer_public.begin(), peer_public.begin() + 32, peer_x.begin());
    const auto peer_randomizer = seq<16>(0x90);
    const auto local_randomizer = seq<16>(0xa0);
    const auto peer_confirmation = aw::smp_crypto::f4(peer_x, peer_x, peer_randomizer, 0);
    const auto local_address = seq<6>(0x11);
    const auto peer_address = seq<6>(0x22);
    const auto peer_identity_address = seq<6>(0x33);
    const auto local_irk = seq<16>(0x50);
    const auto peer_irk = seq<16>(0x60);
    aw::SmpSession::LocalIdentity identity{0, local_address, local_irk};
    auto session = aw::SmpSession::create(std::move(local), local_randomizer, peer_randomizer,
                                          peer_confirmation, identity, 1, peer_address);
    const auto request = session->pairing_request();
    check(request.size() == 7 && request[0] == 1, "pairing request");
    Bytes response = request;
    response[0] = 2;
    response[1] = 3;
    auto replies = session->handle(response);
    check(replies.size() == 1 && replies[0][0] == aw::BluetoothSmpCodec::pairing_public_key_opcode,
          "public key sent");
    const auto local_public = aw::BluetoothSmpCodec::parse_pairing_public_key(replies[0]);
    replies = session->handle(aw::BluetoothSmpCodec::encode_pairing_public_key(peer_public));
    check(replies.size() == 1 && replies[0][0] == aw::BluetoothSmpCodec::pairing_random_opcode, "nonce sent");
    const auto local_nonce = aw::BluetoothSmpCodec::parse_pairing_random(replies[0]);
    const auto peer_nonce = seq<16>(0xb0);
    replies = session->handle(aw::BluetoothSmpCodec::encode_pairing_random(peer_nonce));
    check(replies.size() == 1 && replies[0][0] == aw::BluetoothSmpCodec::pairing_dhkey_check_opcode,
          "DHKey check sent");
    const auto local_check = aw::BluetoothSmpCodec::parse_pairing_dhkey_check(replies[0]);
    const auto dh = peer.shared_secret(local_public);
    const auto local_typed = typed(local_address, 0);
    const auto peer_typed = typed(peer_address, 1);
    const auto keys = aw::smp_crypto::f5(dh, local_nonce, peer_nonce, local_typed, peer_typed);
    const std::array<std::uint8_t, 3> local_io{1, 1, 0x2d};
    const std::array<std::uint8_t, 3> peer_io{3, 1, 0x2d};
    const auto expected_local = aw::smp_crypto::f6(keys.mac_key, local_nonce, peer_nonce, peer_randomizer,
                                                   local_io, local_typed, peer_typed);
    check(CRYPTO_memcmp(expected_local.data(), local_check.data(), local_check.size()) == 0,
          "initiator DHKey check matches independent responder");
    auto peer_check = aw::smp_crypto::f6(keys.mac_key, peer_nonce, local_nonce, local_randomizer,
                                          peer_io, peer_typed, local_typed);
    if (corrupt_check) peer_check[0] ^= 1;
    if (corrupt_check) {
        rejects([&] { (void)session->handle(aw::BluetoothSmpCodec::encode_pairing_dhkey_check(peer_check)); },
                "tampered DHKey check rejected");
        check(!session->bonded(), "bad check leaves session unbonded");
        return;
    }
    replies = session->handle(aw::BluetoothSmpCodec::encode_pairing_dhkey_check(peer_check));
    check(replies.empty() && session->stage() == aw::SmpStage::AwaitingLinkEncryption,
          "DHKey check waits for link encryption");
    const auto identity_pdu = aw::BluetoothSmpCodec::encode_identity_information(peer_irk);
    rejects([&] { (void)session->handle(identity_pdu); }, "identity before encryption rejected");
    const auto command = session->start_link_encryption(0x0041);
    check(command.size() == 32 && std::equal(keys.ltk.begin(), keys.ltk.end(), command.end() - 16),
          "HCI command uses the independent LTK with zero RAND and EDIV");
    check(std::count(command.begin() + 6, command.begin() + 16, 0) == 10, "RAND and EDIV are zero");
    session->observe_controller(Bytes{0x04, 0x0f, 0x04, 0x00, 0x01, 0x19, 0x20});
    check(session->stage() == aw::SmpStage::AwaitingLinkEncryption, "Command Status is not the link yet");
    session->observe_controller(Bytes{0x04, 0x08, 0x04, 0x00, 0x41, 0x00, 0x01});
    check(session->stage() == aw::SmpStage::AwaitingIdentity, "encryption gates identity");
    replies = session->handle(identity_pdu);
    check(replies.empty(), "identity key accepted");
    replies = session->handle(aw::BluetoothSmpCodec::encode_identity_address_information(0, peer_identity_address));
    check(replies.size() == 2 && session->bonded(), "local identity returned and bond complete");
    check(session->bond().long_term_key == keys.ltk, "LTK matches independent f5");
    aw::BondRecord record;
    record.local_address = local_address;
    record.peer_connection_address_type = 1;
    record.peer_connection_address = peer_address;
    record.peer_identity_address = peer_identity_address;
    record.long_term_key = session->bond().long_term_key;
    record.local_identity_resolving_key = local_irk;
    record.peer_identity_resolving_key = peer_irk;
    const auto encoded = record.encode();
    check(aw::BondRecord::decode(encoded).long_term_key == keys.ltk, "bond record stores LTK");
}
}  // namespace

int main() {
    bond_record_vector();
    full_exchange(false);
    full_exchange(true);
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
