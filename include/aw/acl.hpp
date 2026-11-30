#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace aw {

inline constexpr std::size_t kAclHandleBits = 12;
inline constexpr std::uint16_t kAclHandleMask = 0x0fffU;
inline constexpr std::uint16_t kAclMaxConnectionHandle = 0x0effU;
inline constexpr std::size_t kAclBasicHeaderLength = 4;
inline constexpr std::size_t kAclMaxL2capPdu = 65535;
inline constexpr std::size_t kAclMaxPayload = kAclBasicHeaderLength + kAclMaxL2capPdu;

struct AclFrame {
    std::uint16_t handle = 0;
    std::uint8_t pb_flag = 0;
    std::uint8_t bc_flag = 0;
    std::vector<std::uint8_t> payload;
};

// Decodes one H4 ACL packet (type 0x02). Rejects invalid H4 framing, malformed
// 12-bit handle/flags, truncated payload, and payload length mismatches.
[[nodiscard]] std::optional<AclFrame> decode_acl_h4(std::span<const std::uint8_t> packet);

// Encodes one H4 ACL fragment. `payload` may be part of an L2CAP PDU.
// Only unicast ACL and PB start/continuation values are accepted.
[[nodiscard]] std::vector<std::uint8_t> encode_acl_h4(
    std::uint16_t handle, std::uint8_t pb_flag, std::uint8_t bc_flag,
    std::span<const std::uint8_t> payload);

// Builds H4 ACL fragments with a four-byte L2CAP basic header. The LE and
// dynamic-CID first frame is non-flushable; continuation uses PB=01. Returned
// frames can contain secrets and the caller must protect and wipe them.
[[nodiscard]] std::vector<std::vector<std::uint8_t>> fragment_l2cap_h4(
    std::uint16_t handle, std::uint16_t destination_cid, std::span<const std::uint8_t> l2cap_payload,
    std::size_t max_acl_data_length, bool low_energy);

// Reassembles a single connection's L2CAP PDU stream from ACL packets.
// start/fragment rules:
// - PB 0b00 or 0b10 starts a new PDU with a 4-byte L2CAP basic header
// - PB 0b01 continues the current PDU
// - any other PB, wrong handle, bad order, or length error poisons the stream
//   and returns std::nullopt.
class AclL2capReassembler final {
public:
    explicit AclL2capReassembler(std::uint16_t handle);
    ~AclL2capReassembler();
    AclL2capReassembler(const AclL2capReassembler&) = delete;
    AclL2capReassembler& operator=(const AclL2capReassembler&) = delete;

    [[nodiscard]] std::optional<std::vector<std::uint8_t>> accept(std::span<const std::uint8_t> acl_h4_packet);
    [[nodiscard]] bool poisoned() const noexcept { return poisoned_; }
    [[nodiscard]] bool has_partial() const noexcept { return !partial_.empty(); }
    [[nodiscard]] std::uint16_t handle() const noexcept { return handle_; }

    void reset() noexcept;

private:
    void wipe_partial() noexcept;
    void poison() noexcept;
    [[nodiscard]] bool append_fragment(std::span<const std::uint8_t> fragment);

    std::uint16_t handle_;
    std::vector<std::uint8_t> partial_;
    std::size_t expected_total_ = 0;
    bool have_header_ = false;
    bool poisoned_ = false;
};

}  // namespace aw
