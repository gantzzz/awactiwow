#pragma once

#include "aw/h4_link.hpp"
#include "aw/smp_session.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace aw {

// Moves SMP PDUs for one LE connection between H4 frames and SmpSession.
// HCI events are forwarded only while link encryption is pending. No socket
// is opened and no controller is claimed.
class H4SmpPort final {
public:
    H4SmpPort(std::uint16_t handle, SmpSession& session, std::size_t acl_mtu);

    [[nodiscard]] std::vector<std::vector<std::uint8_t>> pairing_request() const;
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> accept(std::span<const std::uint8_t> h4_packet);
    [[nodiscard]] SmpStage stage() const noexcept { return session_.stage(); }

private:
    H4Link link_;
    SmpSession& session_;
    std::size_t acl_mtu_;
};

}  // namespace aw
