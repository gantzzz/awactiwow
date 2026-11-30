#include "aw/h4_link.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace aw {
namespace {

constexpr std::uint8_t kH4AclIndicator = 0x02U;
constexpr std::uint8_t kH4EventIndicator = 0x04U;
constexpr std::size_t kHciEventHeaderSize = 3U;

[[nodiscard]] std::uint16_t read_le16(std::span<const std::uint8_t> bytes, std::size_t offset) noexcept {
    return static_cast<std::uint16_t>(bytes[offset]) |
           static_cast<std::uint16_t>(static_cast<std::uint16_t>(bytes[offset + 1U]) << 8U);
}

}  // namespace

H4Link::H4Link(std::uint16_t handle) : reassembler_(handle) {}

H4Link::Accepted H4Link::accept(std::span<const std::uint8_t> h4_packet) {
    if (h4_packet.empty()) {
        throw std::invalid_argument("empty H4 packet");
    }
    if (poisoned()) {
        throw std::runtime_error("H4 link stream is poisoned");
    }

    const std::uint8_t indicator = h4_packet[0];
    if (indicator == kH4EventIndicator) {
        if (h4_packet.size() < kHciEventHeaderSize ||
            h4_packet.size() != kHciEventHeaderSize + static_cast<std::size_t>(h4_packet[2])) {
            throw std::invalid_argument("malformed HCI event H4 packet");
        }
        Accepted out;
        out.event.emplace(h4_packet.begin(), h4_packet.end());
        return out;
    }

    if (indicator != kH4AclIndicator) {
        throw std::invalid_argument("unsupported H4 packet indicator");
    }

    const std::optional<AclFrame> decoded = decode_acl_h4(h4_packet);
    if (!decoded.has_value()) {
        throw std::invalid_argument("malformed ACL H4 packet");
    }
    if (decoded->handle != handle()) {
        return {};
    }

    const std::optional<std::vector<std::uint8_t>> complete = reassembler_.accept(h4_packet);
    if (!complete.has_value()) {
        if (reassembler_.poisoned()) {
            throw std::runtime_error("ACL L2CAP reassembler poisoned");
        }
        return {};
    }

    if (complete->size() < kAclBasicHeaderLength) {
        throw std::runtime_error("L2CAP PDU shorter than basic header");
    }
    const std::uint16_t pdu_length = read_le16(*complete, 0);
    if (complete->size() != kAclBasicHeaderLength + static_cast<std::size_t>(pdu_length)) {
        throw std::runtime_error("L2CAP PDU length mismatch");
    }
    const std::uint16_t cid = read_le16(*complete, 2);

    Accepted out;
    out.pdu = L2capPdu{
        cid,
        std::vector<std::uint8_t>(complete->begin() + kAclBasicHeaderLength, complete->end()),
    };
    return out;
}

std::vector<std::vector<std::uint8_t>> H4Link::send_l2cap(std::uint16_t cid,
                                                          std::span<const std::uint8_t> payload,
                                                          std::size_t acl_mtu) const {
    return fragment_l2cap_h4(handle(), cid, payload, acl_mtu, true);
}

}  // namespace aw
