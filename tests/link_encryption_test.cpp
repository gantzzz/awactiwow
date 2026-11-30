#include "aw/link_encryption.hpp"

#include <array>
#include <cstdlib>
#include <iostream>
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
Bytes status_event(std::uint16_t opcode, std::uint8_t status) {
    return {0x04, 0x0f, 0x04, status, 0x01, static_cast<std::uint8_t>(opcode),
            static_cast<std::uint8_t>(opcode >> 8U)};
}
Bytes change_event(std::uint16_t handle, std::uint8_t status, std::uint8_t enabled) {
    return {0x04, 0x08, 0x04, status, static_cast<std::uint8_t>(handle),
            static_cast<std::uint8_t>(handle >> 8U), enabled};
}
}  // namespace

int main() {
    const std::array<std::uint8_t, 16> key{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    aw::LeLinkEncryption link;
    rejects([&] { link.observe(change_event(0x0041, 0, 1)); }, "event before start rejected");
    const auto command = link.start(0x0041, key);
    check(command.size() == 32 && command[4] == 0x41 && command[16] == 1 && command[31] == 16,
          "command carries the handle and key");
    rejects([&] { (void)link.start(0x0041, key); }, "second start rejected");
    link.observe(Bytes{0x04, 0x13, 0x05, 0x01, 0x41, 0x00, 0x02, 0x00});
    link.observe(status_event(0x2022, 0));
    check(!link.encrypted(), "unrelated events do not encrypt");
    link.observe(change_event(0x0042, 0, 1));
    check(!link.encrypted(), "other handle ignored");
    link.observe(status_event(0x2019, 0));
    check(link.phase() == aw::LeLinkPhase::Pending, "accepted command still waits for the change");
    link.observe(change_event(0x0041, 0, 1));
    check(link.encrypted(), "encryption change enables the link");
    link.observe(change_event(0x0041, 0, 0));
    check(link.encrypted(), "later events do not reopen an encrypted link");

    aw::LeLinkEncryption early;
    (void)early.start(0x0041, key);
    early.observe(change_event(0x0041, 0, 2));
    check(early.encrypted(), "encryption before Command Status is accepted");

    aw::LeLinkEncryption refresh;
    (void)refresh.start(0x0010, key);
    refresh.observe(Bytes{0x04, 0x30, 0x03, 0x00, 0x10, 0x00});
    check(refresh.encrypted(), "key refresh completes encryption");

    aw::LeLinkEncryption rejected;
    (void)rejected.start(0x0041, key);
    rejects([&] { rejected.observe(status_event(0x2019, 0x1a)); }, "controller rejection fails closed");
    check(rejected.phase() == aw::LeLinkPhase::Failed, "rejection is terminal");
    rejects([&] { rejected.observe(change_event(0x0041, 0, 1)); }, "failed link ignores a late success");

    aw::LeLinkEncryption dropped;
    (void)dropped.start(0x0041, key);
    rejects([&] { dropped.observe(Bytes{0x04, 0x05, 0x04, 0x00, 0x41, 0x00, 0x13}); },
            "disconnect during encryption fails closed");
    aw::LeLinkEncryption disabled;
    (void)disabled.start(0x0041, key);
    rejects([&] { disabled.observe(change_event(0x0041, 0, 0)); }, "enabled=0 is not encryption");
    rejects([&] { (void)aw::LeLinkEncryption{}.start(0x0f00, key); }, "invalid handle rejected");
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
