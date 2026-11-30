#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace aw {

// H4 packet boundary validation is platform-independent. It does not open an
// adapter, send packets, or establish a connection.
inline constexpr std::size_t kMaxH4PacketSize = 65535;
enum class HciDirection { to_controller, from_controller };
[[nodiscard]] bool valid_h4_packet(std::span<const std::uint8_t> packet, HciDirection direction) noexcept;

// Exclusive Linux HCI_CHANNEL_USER ownership. Opening is deliberately explicit:
// the caller must select and release the intended adapter before invoking this
// method. It never changes BlueZ configuration, powers an adapter down, falls
// back to a shared socket, or acquires a controller in its constructor.
//
// This is only a raw transport building block: callers must not use it for
// pairing until the remaining protocol and ownership safety gates exist.
class LinuxHciTransport final {
public:
    [[nodiscard]] static std::unique_ptr<LinuxHciTransport> open_user_channel(std::uint16_t adapter_index);
    ~LinuxHciTransport();
    LinuxHciTransport(const LinuxHciTransport&) = delete;
    LinuxHciTransport& operator=(const LinuxHciTransport&) = delete;
    LinuxHciTransport(LinuxHciTransport&&) = delete;
    LinuxHciTransport& operator=(LinuxHciTransport&&) = delete;

    // A single H4 command or ACL packet per call. On failure, throws and never
    // logs the packet: HCI payloads may contain pairing secrets.
    void send(std::span<const std::uint8_t> packet);

    // nullopt denotes timeout. Peer closure, malformed frames, and oversized
    // or truncated HCI datagrams are errors rather than silent success.
    [[nodiscard]] std::optional<std::vector<std::uint8_t>> receive(std::chrono::milliseconds timeout);

private:
    friend class HciTransportTestAccess;
    explicit LinuxHciTransport(int fd) noexcept;
    int fd_ = -1;
};

}  // namespace aw
