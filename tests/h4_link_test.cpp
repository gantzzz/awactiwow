#include "aw/h4_link.hpp"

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
template <typename F> void rejects(F callback, std::string_view name) {
    try { callback(); check(false, name); } catch (const std::exception&) {}
}
}  // namespace

int main() {
    aw::H4Link link(0x0041);
    const Bytes event{0x04, 0x08, 0x04, 0x00, 0x41, 0x00, 0x01};
    auto accepted = link.accept(event);
    check(accepted.event && *accepted.event == event && !accepted.pdu, "HCI event stays an event");
    const Bytes other_handle{0x02, 0x42, 0x00, 0x04, 0x00, 0x00, 0x00, 0x06, 0x00};
    accepted = link.accept(other_handle);
    check(!accepted.event && !accepted.pdu && !link.poisoned(), "other ACL handle is ignored");

    aw::H4Link sender(0x0041);
    const Bytes smp{0x01, 0x04, 0x2d, 0x10};
    const auto frames = sender.send_l2cap(aw::kSmpFixedChannel, smp, 4);
    check(frames.size() > 1, "small MTU splits the SMP PDU");
    aw::H4Link receiver(0x0041);
    std::optional<aw::L2capPdu> pdu;
    for (const auto& frame : frames) {
        auto part = receiver.accept(frame);
        check(!part.event, "ACL fragment is not an HCI event");
        if (part.pdu) pdu = std::move(part.pdu);
    }
    check(pdu && pdu->cid == aw::kSmpFixedChannel && pdu->payload == smp, "SMP fixed channel reassembles");
    rejects([&] { (void)receiver.accept(Bytes{0x04, 0x08, 0x04, 0x00}); }, "truncated event rejected");
    rejects([&] { (void)aw::H4Link{0x0041}.accept(Bytes{0x01, 0x03, 0x0c, 0x00}); }, "HCI command rejected");
    rejects([&] { (void)sender.send_l2cap(0x0006, smp, 3); }, "MTU below the L2CAP header rejected");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
