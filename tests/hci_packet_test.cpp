#include "aw/hci_transport.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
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
}  // namespace

int main() {
    using aw::HciDirection;
    const Bytes command{1, 0x03, 0x0c, 0};
    const Bytes event{4, 0x0e, 4, 1, 3, 0x0c, 0};
    const Bytes acl{2, 0x42, 0, 3, 0, 0x11, 0x22, 0x33};
    check(aw::valid_h4_packet(command, HciDirection::to_controller), "valid command");
    check(!aw::valid_h4_packet(command, HciDirection::from_controller), "command direction");
    check(aw::valid_h4_packet(event, HciDirection::from_controller), "valid event");
    check(!aw::valid_h4_packet(event, HciDirection::to_controller), "event direction");
    check(aw::valid_h4_packet(acl, HciDirection::to_controller), "valid outbound ACL");
    check(aw::valid_h4_packet(acl, HciDirection::from_controller), "valid inbound ACL");
    for (const auto& packet : {command, event, acl}) {
        for (std::size_t length = 0; length < packet.size(); ++length) {
            check(!aw::valid_h4_packet(std::span(packet).first(length), HciDirection::to_controller), "truncated outbound");
            check(!aw::valid_h4_packet(std::span(packet).first(length), HciDirection::from_controller), "truncated inbound");
        }
    }
    auto bad = acl;
    bad[3] = 4;
    check(!aw::valid_h4_packet(bad, HciDirection::to_controller), "ACL length mismatch");
    check(!aw::valid_h4_packet(Bytes{3, 0, 0, 0}, HciDirection::from_controller), "unsupported packet type");
    Bytes oversized(65540, 0);
    oversized[0] = 2;
    oversized[3] = 0xff;
    oversized[4] = 0xff;
    check(!aw::valid_h4_packet(oversized, HciDirection::to_controller), "oversized ACL packet");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
