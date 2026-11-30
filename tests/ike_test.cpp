#include "aw/ike.hpp"

#include <array>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {
using Bytes = std::vector<std::uint8_t>;
int failures = 0;

void check(bool value, std::string_view message) {
    if (!value) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

template <typename Callback>
void rejects(Callback callback, std::string_view message) {
    try {
        callback();
        check(false, message);
    } catch (const std::invalid_argument&) {
    }
}

Bytes hex(std::string_view value) {
    Bytes out;
    std::uint8_t high = 0;
    bool have_high = false;
    for (char ch : value) {
        if (ch == ' ' || ch == '\n' || ch == '\t' || ch == '\r') {
            continue;
        }
        int nibble = 0;
        if (ch >= '0' && ch <= '9') nibble = ch - '0';
        else if (ch >= 'a' && ch <= 'f') nibble = 10 + (ch - 'a');
        else if (ch >= 'A' && ch <= 'F') nibble = 10 + (ch - 'A');
        else throw std::invalid_argument("bad hex");
        if (!have_high) {
            high = static_cast<std::uint8_t>(nibble << 4U);
            have_high = true;
        } else {
            out.push_back(static_cast<std::uint8_t>(high | nibble));
            have_high = false;
        }
    }
    if (have_high) throw std::invalid_argument("odd hex");
    return out;
}
}  // namespace

int main() {
    const Bytes initiator_spi = hex("01 02 03 04 05 06 07 08");
    const Bytes responder_spi = hex("11 12 13 14 15 16 17 18");
    const Bytes payload = hex("00 00 00 08 12 34 56 78");

    const auto packet = aw::encode_ike_packet(initiator_spi, responder_spi, 0x22, 0x20, 0x22, 0x28, 0x01020304, payload);
    check(packet.size() == 36U, "encoded header length");
    check(packet[16] == 0x22 && packet[17] == 0x20 && packet[18] == 0x22 && packet[19] == 0x28, "header fields");
    check(packet[24] == 0x00 && packet[27] == 0x24, "length field");

    const auto header = aw::decode_ike_header(packet);
    check(header.initiator_spi == initiator_spi, "decode initiator spi");
    check(header.responder_spi == responder_spi, "decode responder spi");
    check(header.next_payload == 0x22 && header.version == 0x20 && header.exchange_type == 0x22 && header.flags == 0x28, "decode header fields");
    check(header.message_id == 0x01020304U && header.length == 36U, "decode id/length");

    const auto decoded = aw::decode_ike_packet(packet);
    check(decoded.payloads.size() == 1U, "payload count");
    check(decoded.payloads[0].payload_type == 0x22 && decoded.payloads[0].next_payload == 0x00, "payload chain links");
    check(decoded.payloads[0].body == hex("12 34 56 78"), "payload body");

    const auto chain = aw::parse_ike_payload_chain(0x22, payload);
    check(chain.size() == 1U && chain[0].payload_type == 0x22, "parse chain");
    check(aw::encode_ike_payload_chain(chain) == payload, "encode chain roundtrip");

    rejects([&] { (void)aw::encode_ike_packet({}, responder_spi, 0, 0x20, 0x22, 0, 0, {}); }, "short initiator spi");
    rejects([&] { (void)aw::encode_ike_packet(initiator_spi, responder_spi, 0, 0x10, 0x22, 0, 0, {}); }, "bad version");
    rejects([&] { (void)aw::encode_ike_packet(initiator_spi, responder_spi, 0, 0x20, 0x22, 0x40, 0, {}); }, "bad flags");

    auto bad_len = packet;
    bad_len[27] ^= 1;
    rejects([&] { (void)aw::decode_ike_header(bad_len); }, "length mismatch");

    auto bad_chain = payload;
    bad_chain[3] = 9;
    rejects([&] { (void)aw::parse_ike_payload_chain(0x22, bad_chain); }, "invalid payload length");

    const Bytes encrypted_wire{0x29, 0, 0, 8, 0xde, 0xad, 0xbe, 0xef};
    const auto encrypted = aw::parse_ike_payload_chain(46, encrypted_wire);
    check(encrypted.size() == 1 && encrypted[0].payload_type == 46 &&
          encrypted[0].next_payload == 0x29 && encrypted[0].body == Bytes({0xde, 0xad, 0xbe, 0xef}),
          "SK next payload refers to encrypted content");
    check(aw::encode_ike_payload_chain(encrypted) == encrypted_wire, "SK encrypted first type preserved");
    const auto fragment = aw::parse_ike_payload_chain(53, encrypted_wire);
    check(fragment.size() == 1 && fragment[0].next_payload == 0x29, "SKF next payload remains inside ciphertext");
    auto trailing_encrypted = encrypted_wire;
    trailing_encrypted.push_back(0);
    rejects([&] { (void)aw::parse_ike_payload_chain(46, trailing_encrypted); }, "SK must be last outer payload");
    Bytes many;
    for (int i = 0; i < 65; ++i) {
        many.insert(many.end(), {static_cast<std::uint8_t>(i == 64 ? 0 : 33), 0, 0, 4});
    }
    rejects([&] { (void)aw::parse_ike_payload_chain(33, many); }, "payload count bounded");
    const aw::IkePayload bad_type{0, false, 0, {1}};
    rejects([&] { (void)aw::encode_ike_payload_chain(std::span(&bad_type, 1)); }, "zero payload type rejected");
    const aw::IkePayload valid{0, false, 33, {1}};
    const std::array<aw::IkePayload, 2> invalid_order{encrypted[0], valid};
    rejects([&] { (void)aw::encode_ike_payload_chain(invalid_order); }, "SK must be last when encoding");
    auto extra = packet;
    extra.push_back(0);
    rejects([&] { (void)aw::decode_ike_header(extra); }, "trailing bytes");

    if (failures == 0) {
        std::cout << "IKE tests passed\n";
    }
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
