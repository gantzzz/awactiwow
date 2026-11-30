#include "aw/h4_smp.hpp"

#include <cstddef>
#include <cstdint>
#include <iterator>
#include <span>
#include <stdexcept>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kMinAclMtu = 4U;

}  // namespace

H4SmpPort::H4SmpPort(std::uint16_t handle, SmpSession& session, std::size_t acl_mtu)
    : link_(handle), session_(session), acl_mtu_(acl_mtu) {
    if (acl_mtu_ < kMinAclMtu) {
        throw std::invalid_argument("ACL MTU must be at least 4 bytes for basic L2CAP header");
    }
}

std::vector<std::vector<std::uint8_t>> H4SmpPort::pairing_request() const {
    return link_.send_l2cap(kSmpFixedChannel, session_.pairing_request(), acl_mtu_);
}

std::vector<std::vector<std::uint8_t>> H4SmpPort::accept(std::span<const std::uint8_t> h4_packet) {
    const H4Link::Accepted accepted = link_.accept(h4_packet);
    if (accepted.event.has_value() && session_.stage() == SmpStage::AwaitingLinkEncryption) {
        session_.observe_controller(*accepted.event);
    }
    if (!accepted.pdu.has_value() || accepted.pdu->cid != kSmpFixedChannel) {
        return {};
    }

    const std::vector<std::vector<std::uint8_t>> replies = session_.handle(accepted.pdu->payload);
    std::vector<std::vector<std::uint8_t>> outbound_frames;
    for (const auto& reply : replies) {
        auto fragments = link_.send_l2cap(kSmpFixedChannel, reply, acl_mtu_);
        outbound_frames.insert(outbound_frames.end(),
                               std::make_move_iterator(fragments.begin()),
                               std::make_move_iterator(fragments.end()));
    }
    return outbound_frames;
}

}  // namespace aw
