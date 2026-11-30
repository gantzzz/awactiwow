#pragma once

#include "aw/acl.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace aw {

inline constexpr std::uint16_t kSmpFixedChannel = 0x0006;

struct L2capPdu {
    std::uint16_t cid = 0;
    std::vector<std::uint8_t> payload;
};

// One connection's H4 stream. HCI events stay intact. ACL bytes are reassembled
// into L2CAP PDUs. This class does not open a socket or claim a controller.
class H4Link final {
public:
    explicit H4Link(std::uint16_t handle);

    struct Accepted {
        std::optional<std::vector<std::uint8_t>> event;
        std::optional<L2capPdu> pdu;
    };

    [[nodiscard]] Accepted accept(std::span<const std::uint8_t> h4_packet);
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> send_l2cap(
        std::uint16_t cid, std::span<const std::uint8_t> payload, std::size_t acl_mtu) const;
    [[nodiscard]] bool poisoned() const noexcept { return reassembler_.poisoned(); }
    [[nodiscard]] std::uint16_t handle() const noexcept { return reassembler_.handle(); }

private:
    AclL2capReassembler reassembler_;
};

}  // namespace aw
