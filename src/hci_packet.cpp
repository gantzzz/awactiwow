#include "aw/hci_transport.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace aw {

bool valid_h4_packet(std::span<const std::uint8_t> packet, HciDirection direction) noexcept {
    if (packet.empty() || packet.size() > kMaxH4PacketSize) {
        return false;
    }

    switch (packet[0]) {
        case 0x01U:
            return direction == HciDirection::to_controller &&
                   packet.size() >= 4U &&
                   packet.size() == 4U + static_cast<std::size_t>(packet[3]);

        case 0x02U: {
            if (packet.size() < 5U) {
                return false;
            }
            const std::size_t payload_len =
                static_cast<std::size_t>(packet[3]) |
                (static_cast<std::size_t>(packet[4]) << 8U);
            return packet.size() == 5U + payload_len;
        }

        case 0x04U:
            return direction == HciDirection::from_controller &&
                   packet.size() >= 3U &&
                   packet.size() == 3U + static_cast<std::size_t>(packet[2]);

        default:
            return false;
    }
}

}  // namespace aw
