#include "aw/hci_transport.hpp"

#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <vector>

namespace aw {
class HciTransportTestAccess {
public:
    static std::unique_ptr<LinuxHciTransport> adopt_socket_for_test(int fd) {
        return std::unique_ptr<LinuxHciTransport>(new LinuxHciTransport(fd));
    }
};
}  // namespace aw

namespace {
int failures = 0;
void check(bool condition, const char* name) {
    if (!condition) {
        std::cerr << "FAIL: " << name << '\n';
        ++failures;
    }
}
void send_packet(int fd, const std::vector<std::uint8_t>& bytes) {
    if (::send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(bytes.size())) {
        throw std::runtime_error("test socket send failed");
    }
}
}  // namespace

int main() {
    int pair[2]{};
    if (::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) != 0) {
        return EXIT_FAILURE;
    }
    try {
        auto transport = aw::HciTransportTestAccess::adopt_socket_for_test(pair[0]);
        const std::vector<std::uint8_t> command{1, 3, 0x0c, 0};
        const std::vector<std::uint8_t> event{4, 0x0e, 4, 1, 3, 0x0c, 0};
        const std::vector<std::uint8_t> acl{2, 0x42, 0, 2, 0, 0xaa, 0xbb};
        check(!transport->receive(std::chrono::milliseconds(0)), "zero timeout");
        send_packet(pair[1], event);
        check(transport->receive(std::chrono::milliseconds(100)) == event, "event receive");
        send_packet(pair[1], acl);
        check(transport->receive(std::chrono::milliseconds(100)) == acl, "ACL receive");
        transport->send(command);
        std::array<std::uint8_t, 32> buffer{};
        const auto length = ::recv(pair[1], buffer.data(), buffer.size(), 0);
        check(length == static_cast<ssize_t>(command.size()) &&
              std::equal(command.begin(), command.end(), buffer.begin()), "command datagram send");
        bool rejected = false;
        try { transport->send(event); } catch (const std::invalid_argument&) { rejected = true; }
        check(rejected, "outbound event rejected");
        send_packet(pair[1], {4, 0x0e, 7, 1});
        rejected = false;
        try { (void)transport->receive(std::chrono::milliseconds(100)); }
        catch (const std::runtime_error&) { rejected = true; }
        check(rejected, "malformed inbound event rejected");
        send_packet(pair[1], std::vector<std::uint8_t>(aw::kMaxH4PacketSize + 1, 0));
        rejected = false;
        try { (void)transport->receive(std::chrono::milliseconds(100)); }
        catch (const std::runtime_error&) { rejected = true; }
        check(rejected, "oversized datagram rejected");
        rejected = false;
        try { (void)transport->receive(std::chrono::milliseconds(-1)); }
        catch (const std::invalid_argument&) { rejected = true; }
        check(rejected, "negative timeout rejected");
        rejected = false;
        try { (void)aw::LinuxHciTransport::open_user_channel(0xffff); }
        catch (const std::invalid_argument&) { rejected = true; }
        check(rejected, "unspecified adapter rejected before socket syscall");
        transport.reset();
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        ++failures;
    }
    (void)::close(pair[1]);
    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
