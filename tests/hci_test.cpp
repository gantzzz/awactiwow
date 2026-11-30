#include "aw/hci.hpp"

#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
using Bytes = std::vector<std::uint8_t>;
int failures = 0;
void check(bool condition, std::string_view label) {
    if (!condition) {
        std::cerr << "FAIL: " << label << '\n';
        ++failures;
    }
}
template <typename Callback>
void rejects(Callback callback, std::string_view label) {
    try {
        callback();
        check(false, label);
    } catch (const std::exception&) {
    }
}
Bytes event(std::uint8_t subevent) {
    const std::size_t size = subevent == 1 ? 22 : 34;
    Bytes packet(size, 0);
    packet[0] = 4;
    packet[1] = 0x3e;
    packet[2] = static_cast<std::uint8_t>(size - 3);
    packet[3] = subevent;
    packet[5] = 0x23;
    packet[6] = 0x01;
    return packet;
}
}  // namespace

int main() {
    for (const std::uint8_t type : {std::uint8_t{1}, std::uint8_t{10}}) {
        const auto packet = event(type);
        const auto decoded = aw::parse_le_connection_complete(packet);
        check(decoded.has_value(), "recognized completion");
        if (decoded) {
            check(decoded->handle == 0x0123, "handle decoded little-endian");
            check(decoded->enhanced == (type == 10), "event subtype");
        }
        for (std::size_t length = 0; length < packet.size(); ++length) {
            rejects([&] { (void)aw::parse_le_connection_complete(std::span(packet).first(length)); },
                    "truncated event rejected");
        }
        auto failed = packet;
        failed[4] = 1;
        rejects([&] { (void)aw::parse_le_connection_complete(failed); }, "controller failure rejected");
        auto invalid_handle = packet;
        invalid_handle[6] = 0xff;
        rejects([&] { (void)aw::parse_le_connection_complete(invalid_handle); }, "invalid handle rejected");
    }
    check(!aw::parse_le_connection_complete(Bytes{4, 0x0e, 0}), "unrelated event ignored");
    check(!aw::parse_le_connection_complete(Bytes{4, 0x3e, 1, 0x07}), "unrelated LE event ignored");
    check(aw::hci_set_data_length(0x0123) == Bytes({1, 0x22, 0x20, 6, 0x23, 1, 0xfb, 0, 0x48, 8}),
          "set data length command");
    check(aw::hci_set_phy_2m(0x0123) == Bytes({1, 0x32, 0x20, 7, 0x23, 1, 0, 2, 2, 0, 0}),
          "set 2M PHY command");
    rejects([] { (void)aw::hci_set_phy_2m(0x0f00); }, "invalid PHY handle rejected");
    {
        // Byte-exact against the live reference buildLeCreateConnectionParameters:
        // scan interval/window 0x0060, filter 0, random peer, public own,
        // intervals 0x0018..0x0028, latency 0, timeout 0x01F4.
        const std::array<std::uint8_t, 6> wire_address{0xe5, 0xea, 0x47, 0x95, 0x62, 0x79};
        check(aw::hci_le_create_connection(wire_address, 0x01, 0x00) ==
                  Bytes({1, 0x0d, 0x20, 0x19, 0x60, 0, 0x60, 0, 0x00, 0x01, 0xe5, 0xea, 0x47, 0x95,
                         0x62, 0x79, 0x00, 0x18, 0x00, 0x28, 0x00, 0x00, 0x00, 0xf4, 0x01, 0x00,
                         0x00, 0x00, 0x00}),
              "LE create connection command matches the live reference");
        const std::array<std::uint8_t, 6> public_address{0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
        check(aw::hci_le_create_connection(public_address, 0x00, 0x01) ==
                  Bytes({1, 0x0d, 0x20, 0x19, 0x60, 0, 0x60, 0, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04,
                         0x05, 0x06, 0x01, 0x18, 0x00, 0x28, 0x00, 0x00, 0x00, 0xf4, 0x01, 0x00,
                         0x00, 0x00, 0x00}),
              "public peer and random own address are encoded");
        rejects([] {
            const std::array<std::uint8_t, 6> any{1, 2, 3, 4, 5, 6};
            (void)aw::hci_le_create_connection(any, 0x02, 0x00);
        }, "an unknown address type is rejected");
        check(aw::hci_disconnect(0x0123) == Bytes({1, 0x06, 0x04, 3, 0x23, 1, 0x13}),
              "disconnect command carries reason 0x13");
        check(aw::parse_hci_command_complete(Bytes{4, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00}).has_value() &&
                  aw::parse_hci_command_complete(Bytes{4, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00})->opcode == 0x0c03 &&
                  aw::parse_hci_command_complete(Bytes{4, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00})->return_parameters.front() == 0,
              "reset command complete parses");
        check(!aw::parse_hci_command_complete(Bytes{4, 0x05, 0x04, 0x23, 1, 0x00, 0x13}).has_value(),
              "unrelated event ignored by command complete parser");
    }
    // Bluetooth Core Vol 4 Part E §7.8.24: LE Enable Encryption (opcode 0x2019,
    // parameter length 0x1c = 28 bytes: 2-byte LE handle, 8-byte zero random,
    // 2-byte zero EDIV, 16-byte LTK).
    std::array<std::uint8_t, 16> key{};
    for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<std::uint8_t>(0x51 + i);
    const Bytes expected_command{
        0x01, 0x19, 0x20, 0x1c, 0x7b, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60};
    check(aw::hci_le_start_encryption(0x007b, key) == expected_command,
          "LE Start Encryption matches Bluetooth Core Vol 4 Part E 7.8.24");
    const auto change = aw::parse_encryption_change(Bytes{0x04, 0x08, 0x04, 0x00, 0x7b, 0x00, 0x01});
    check(change && change->status == 0 && change->handle == 0x007b && change->enabled == 1 && !change->version2,
          "Encryption Change v1");
    const auto change_v2 = aw::parse_encryption_change(Bytes{0x04, 0x59, 0x05, 0x00, 0x7b, 0x00, 0x01, 0x10});
    check(change_v2 && change_v2->version2 && change_v2->key_size == 16, "Encryption Change v2 key size");
    const auto status = aw::parse_hci_command_status(Bytes{0x04, 0x0f, 0x04, 0x00, 0x01, 0x19, 0x20});
    check(status && status->opcode == 0x2019 && status->status == 0 && status->command_credits == 1,
          "Command Status for LE Start Encryption");
    rejects([] { (void)aw::hci_le_start_encryption(0x0f00, std::array<std::uint8_t, 16>{}); },
            "invalid encryption handle rejected");
    rejects([] { (void)aw::parse_encryption_change(Bytes{0x04, 0x08, 0x04, 0x00, 0x41}); },
            "truncated encryption change rejected");
    check(!aw::parse_encryption_change(Bytes{0x04, 0x0e, 0x04, 0, 0, 0, 0}), "unrelated event is not encryption change");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
