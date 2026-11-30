#include "aw/hci_transport.hpp"

#include <bluetooth/bluetooth.h>
#include <bluetooth/hci.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <climits>
#include <memory>
#include <stdexcept>
#include <string>
#include <system_error>

namespace aw {
namespace {

constexpr auto kMaxReceiveTimeout = std::chrono::hours(24);

[[noreturn]] void fail_system(const char* operation) {
    throw std::system_error(errno, std::generic_category(), operation);
}

}  // namespace

LinuxHciTransport::LinuxHciTransport(int fd) noexcept : fd_(fd) {}
LinuxHciTransport::~LinuxHciTransport() {
    if (fd_ >= 0) {
        (void)::close(fd_);
    }
}

std::unique_ptr<LinuxHciTransport> LinuxHciTransport::open_user_channel(std::uint16_t adapter_index) {
    if (adapter_index == 0xffffU) {
        throw std::invalid_argument("An explicit controller index is required");
    }
    auto result = std::unique_ptr<LinuxHciTransport>(new LinuxHciTransport(-1));
    const int fd = ::socket(AF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, BTPROTO_HCI);
    if (fd < 0) {
        fail_system("HCI user-channel socket");
    }
    result->fd_ = fd;
    sockaddr_hci address{};
    address.hci_family = AF_BLUETOOTH;
    address.hci_dev = adapter_index;
    address.hci_channel = HCI_CHANNEL_USER;
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) < 0) {
        fail_system("HCI user-channel bind");
    }
    return result;
}

void LinuxHciTransport::send(std::span<const std::uint8_t> packet) {
    if (packet.size() > kMaxH4PacketSize || !valid_h4_packet(packet, HciDirection::to_controller)) {
        throw std::invalid_argument("Invalid outbound H4 packet");
    }
    ssize_t written;
    do {
        written = ::send(fd_, packet.data(), packet.size(), MSG_NOSIGNAL);
    } while (written < 0 && errno == EINTR);
    if (written < 0) {
        fail_system("HCI user-channel send");
    }
    if (static_cast<std::size_t>(written) != packet.size()) {
        throw std::runtime_error("Partial HCI datagram send");
    }
}

std::optional<std::vector<std::uint8_t>> LinuxHciTransport::receive(std::chrono::milliseconds timeout) {
    if (timeout.count() < 0 || timeout > kMaxReceiveTimeout) {
        throw std::invalid_argument("Invalid HCI receive timeout");
    }
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    bool first_poll = true;
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        if (!first_poll && now >= deadline) {
            return std::nullopt;
        }
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - now).count();
        const auto millis = remaining > 0 ? static_cast<int>(remaining) : 0;
        pollfd event{fd_, POLLIN, 0};
        first_poll = false;
        const int ready = ::poll(&event, 1, millis);
        if (ready < 0 && errno == EINTR) {
            continue;
        }
        if (ready < 0) {
            fail_system("HCI user-channel poll");
        }
        if (ready == 0) {
            return std::nullopt;
        }
        if ((event.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            throw std::runtime_error("HCI user-channel closed or failed");
        }
        if ((event.revents & POLLIN) == 0) {
            continue;
        }
        std::array<std::uint8_t, kMaxH4PacketSize> bytes{};
        iovec buffer{bytes.data(), bytes.size()};
        msghdr message{};
        message.msg_iov = &buffer;
        message.msg_iovlen = 1;
        ssize_t received;
        do {
            received = ::recvmsg(fd_, &message, MSG_TRUNC);
        } while (received < 0 && errno == EINTR);
        if (received < 0) {
            fail_system("HCI user-channel receive");
        }
        if (received == 0 || (message.msg_flags & MSG_TRUNC) != 0 ||
            static_cast<std::size_t>(received) > bytes.size()) {
            throw std::runtime_error("Empty or truncated HCI datagram");
        }
        const auto size = static_cast<std::size_t>(received);
        const std::span<const std::uint8_t> packet(bytes.data(), size);
        if (!valid_h4_packet(packet, HciDirection::from_controller)) {
            throw std::runtime_error("Invalid inbound H4 packet");
        }
        return std::vector<std::uint8_t>(packet.begin(), packet.end());
    }
}

}  // namespace aw
