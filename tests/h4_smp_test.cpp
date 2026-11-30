#include "aw/h4_link.hpp"
#include "aw/h4_smp.hpp"
#include "aw/smp.hpp"
#include "aw/smp_crypto.hpp"
#include "aw/smp_p256.hpp"

#include <array>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
using Bytes = std::vector<std::uint8_t>;
int failures = 0;
void check(bool ok, std::string_view name) {
    if (!ok) { std::cerr << "FAIL: " << name << '\n'; ++failures; }
}
template <std::size_t N> std::array<std::uint8_t, N> seq(std::uint8_t first) {
    std::array<std::uint8_t, N> out{};
    for (std::size_t i = 0; i < N; ++i) out[i] = static_cast<std::uint8_t>(first + i);
    return out;
}
std::optional<Bytes> reassemble(std::uint16_t handle, const std::vector<Bytes>& frames) {
    aw::H4Link link(handle);
    std::optional<Bytes> payload;
    for (const auto& frame : frames) {
        const auto accepted = link.accept(frame);
        if (accepted.pdu) payload = accepted.pdu->payload;
    }
    return payload;
}
}  // namespace

int main() {
    const auto peer_randomizer = seq<16>(0x90);
    const auto local_randomizer = seq<16>(0xa0);
    auto peer = aw::smp_p256::KeyPair::generate();
    const auto peer_public = peer.public_key();
    std::array<std::uint8_t, 32> peer_x{};
    std::copy(peer_public.begin(), peer_public.begin() + 32, peer_x.begin());
    const auto confirmation = aw::smp_crypto::f4(peer_x, peer_x, peer_randomizer, 0);
    aw::SmpSession::LocalIdentity identity{0, seq<6>(0x11), seq<16>(0x50)};
    auto session = aw::SmpSession::create(aw::smp_p256::KeyPair::generate(), local_randomizer,
                                          peer_randomizer, confirmation, identity, 1, seq<6>(0x22));
    aw::H4SmpPort port(0x0041, *session, 4);
    const auto request_frames = port.pairing_request();
    const auto request = reassemble(0x0041, request_frames);
    check(request && request->size() == 7 && (*request)[0] == aw::BluetoothSmpCodec::pairing_request_opcode,
          "pairing request crosses H4");
    check(session->stage() == aw::SmpStage::AwaitingResponse, "request does not advance the session");

    const Bytes other{0x02, 0x41, 0x00, 0x05, 0x00, 0x01, 0x00, 0x40, 0x00, 0x99};
    check(port.accept(other).empty() && session->stage() == aw::SmpStage::AwaitingResponse,
          "non-SMP channel is ignored");
    const Bytes early_event{0x04, 0x08, 0x04, 0x00, 0x41, 0x00, 0x01};
    check(port.accept(early_event).empty() && session->stage() == aw::SmpStage::AwaitingResponse,
          "encryption event before the SMP stage is ignored");

    auto response = *request;
    response[0] = aw::BluetoothSmpCodec::pairing_response_opcode;
    aw::H4Link sender(0x0041);
    const auto response_frames = sender.send_l2cap(aw::kSmpFixedChannel, response, 4);
    std::vector<Bytes> public_key_frames;
    for (const auto& frame : response_frames) {
        auto outbound = port.accept(frame);
        public_key_frames.insert(public_key_frames.end(), outbound.begin(), outbound.end());
    }
    check(session->stage() == aw::SmpStage::AwaitingPublicKey, "fragmented response advances SMP");
    const auto public_key = reassemble(0x0041, public_key_frames);
    check(public_key && !public_key->empty() &&
              (*public_key)[0] == aw::BluetoothSmpCodec::pairing_public_key_opcode,
          "public key returns on the SMP channel");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
