#include "aw/acl.hpp"

#include <algorithm>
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
constexpr std::size_t kH4AclHeaderBytes = 5U;
constexpr std::size_t kMaxAclDataLength = 65530U;
constexpr std::uint16_t kDynamicCidMinimum = 0x0040U;

void secure_wipe(std::vector<std::uint8_t>& buffer) noexcept {
    volatile std::uint8_t* ptr = buffer.data();
    for (std::size_t i = 0U; i < buffer.size(); ++i) {
        ptr[i] = 0U;
    }
    buffer.clear();
}

struct ScopedBufferWiper {
    std::vector<std::uint8_t>* target = nullptr;
    ~ScopedBufferWiper() {
        if (target != nullptr) {
            secure_wipe(*target);
        }
    }
    void release() noexcept { target = nullptr; }
};

struct ScopedFramesWiper {
    std::vector<std::vector<std::uint8_t>>* frames = nullptr;
    ~ScopedFramesWiper() {
        if (frames != nullptr) {
            for (auto& frame : *frames) {
                secure_wipe(frame);
            }
        }
    }
    void release() noexcept { frames = nullptr; }
};

std::uint16_t read_le16(std::span<const std::uint8_t> bytes) noexcept {
    return static_cast<std::uint16_t>(bytes[0]) |
           (static_cast<std::uint16_t>(bytes[1]) << 8U);
}

void append_le16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
}

}  // namespace

std::optional<AclFrame> decode_acl_h4(std::span<const std::uint8_t> packet) {
    if (packet.size() < kH4AclHeaderBytes || packet[0] != kH4AclIndicator) {
        return std::nullopt;
    }

    const std::uint16_t handle_flags = read_le16(packet.subspan(1U, 2U));
    const std::uint16_t handle = static_cast<std::uint16_t>(handle_flags & kAclHandleMask);
    const std::uint8_t pb_flag = static_cast<std::uint8_t>((handle_flags >> 12U) & 0x03U);
    const std::uint8_t bc_flag = static_cast<std::uint8_t>((handle_flags >> 14U) & 0x03U);

    if (handle > kAclMaxConnectionHandle || pb_flag > 2U || bc_flag != 0U) {
        return std::nullopt;
    }

    const std::size_t payload_len = static_cast<std::size_t>(read_le16(packet.subspan(3U, 2U)));
    if (packet.size() != kH4AclHeaderBytes + payload_len) {
        return std::nullopt;
    }

    AclFrame frame{};
    frame.handle = handle;
    frame.pb_flag = pb_flag;
    frame.bc_flag = bc_flag;
    frame.payload.assign(packet.begin() + static_cast<std::ptrdiff_t>(kH4AclHeaderBytes), packet.end());
    return frame;
}

std::vector<std::uint8_t> encode_acl_h4(
    std::uint16_t handle, std::uint8_t pb_flag, std::uint8_t bc_flag,
    std::span<const std::uint8_t> payload) {
    if (handle > kAclMaxConnectionHandle || pb_flag > 2U || bc_flag != 0U ||
        payload.size() > kMaxAclDataLength) {
        throw std::invalid_argument("Invalid H4 ACL packet parameters");
    }

    const std::uint16_t handle_flags =
        static_cast<std::uint16_t>(handle & kAclHandleMask) |
        static_cast<std::uint16_t>(static_cast<std::uint16_t>(pb_flag) << 12U) |
        static_cast<std::uint16_t>(static_cast<std::uint16_t>(bc_flag) << 14U);

    std::vector<std::uint8_t> packet;
    packet.reserve(kH4AclHeaderBytes + payload.size());
    packet.push_back(kH4AclIndicator);
    append_le16(packet, handle_flags);
    append_le16(packet, static_cast<std::uint16_t>(payload.size()));
    packet.insert(packet.end(), payload.begin(), payload.end());
    return packet;
}

std::vector<std::vector<std::uint8_t>> fragment_l2cap_h4(
    std::uint16_t handle, std::uint16_t destination_cid, std::span<const std::uint8_t> l2cap_payload,
    std::size_t max_acl_data_length, bool low_energy) {
    if (handle > kAclMaxConnectionHandle ||
        max_acl_data_length < kAclBasicHeaderLength ||
        max_acl_data_length > kMaxAclDataLength ||
        l2cap_payload.size() > kAclMaxL2capPdu) {
        throw std::invalid_argument("Invalid L2CAP H4 fragmentation parameters");
    }

    std::vector<std::uint8_t> l2cap_pdu;
    ScopedBufferWiper pdu_wiper{&l2cap_pdu};
    l2cap_pdu.reserve(kAclBasicHeaderLength + l2cap_payload.size());
    append_le16(l2cap_pdu, static_cast<std::uint16_t>(l2cap_payload.size()));
    append_le16(l2cap_pdu, destination_cid);
    l2cap_pdu.insert(l2cap_pdu.end(), l2cap_payload.begin(), l2cap_payload.end());

    const std::uint8_t start_pb =
        (low_energy || destination_cid >= kDynamicCidMinimum) ? 0x00U : 0x02U;

    std::vector<std::vector<std::uint8_t>> frames;
    ScopedFramesWiper frames_wiper{&frames};

    std::size_t offset = 0U;
    while (offset < l2cap_pdu.size()) {
        const std::size_t chunk_len = std::min(max_acl_data_length, l2cap_pdu.size() - offset);
        const std::uint8_t pb_flag = (offset == 0U) ? start_pb : 0x01U;
        frames.push_back(encode_acl_h4(
            handle, pb_flag, 0x00U,
            std::span<const std::uint8_t>(l2cap_pdu.data() + offset, chunk_len)));
        offset += chunk_len;
    }

    frames_wiper.release();
    return frames;
}

AclL2capReassembler::AclL2capReassembler(std::uint16_t handle) : handle_(handle) {
    if (handle > kAclMaxConnectionHandle) {
        throw std::invalid_argument("ACL reassembler handle exceeds 0x0EFF");
    }
}

AclL2capReassembler::~AclL2capReassembler() {
    wipe_partial();
}

void AclL2capReassembler::wipe_partial() noexcept {
    secure_wipe(partial_);
    expected_total_ = 0U;
    have_header_ = false;
}

void AclL2capReassembler::poison() noexcept {
    wipe_partial();
    poisoned_ = true;
}

void AclL2capReassembler::reset() noexcept {
    wipe_partial();
    poisoned_ = false;
}

bool AclL2capReassembler::append_fragment(std::span<const std::uint8_t> fragment) {
    if (fragment.size() > kAclMaxPayload - partial_.size()) {
        return false;
    }

    const std::size_t new_size = partial_.size() + fragment.size();
    if (new_size > partial_.capacity()) {
        const std::size_t target_cap = std::min(std::max(new_size, expected_total_), kAclMaxPayload);
        std::vector<std::uint8_t> grown;
        grown.reserve(target_cap);
        grown.insert(grown.end(), partial_.begin(), partial_.end());
        grown.insert(grown.end(), fragment.begin(), fragment.end());
        secure_wipe(partial_);
        partial_.swap(grown);
    } else {
        partial_.insert(partial_.end(), fragment.begin(), fragment.end());
    }

    return true;
}

std::optional<std::vector<std::uint8_t>> AclL2capReassembler::accept(
    std::span<const std::uint8_t> acl_h4_packet) {
    if (poisoned_) {
        return std::nullopt;
    }

    try {
        auto frame_opt = decode_acl_h4(acl_h4_packet);
        if (!frame_opt.has_value()) {
            poison();
            return std::nullopt;
        }

        AclFrame frame = std::move(*frame_opt);
        ScopedBufferWiper payload_wiper{&frame.payload};

        if (frame.handle != handle_) {
            poison();
            return std::nullopt;
        }

        if (frame.pb_flag == 0x01U) {
            if (!have_header_ || partial_.empty() || frame.payload.empty() ||
                !append_fragment(frame.payload)) {
                poison();
                return std::nullopt;
            }

            if (partial_.size() == expected_total_) {
                std::vector<std::uint8_t> completed;
                completed.swap(partial_);
                wipe_partial();
                return completed;
            }

            if (partial_.size() > expected_total_) {
                poison();
                return std::nullopt;
            }

            return std::nullopt;
        }

        if (!partial_.empty() ||
            frame.payload.size() < kAclBasicHeaderLength ||
            frame.payload.size() > kAclMaxPayload) {
            poison();
            return std::nullopt;
        }

        const std::size_t l2cap_len =
            static_cast<std::size_t>(read_le16(std::span<const std::uint8_t>(frame.payload.data(), 2U)));
        expected_total_ = l2cap_len + kAclBasicHeaderLength;

        if (frame.payload.size() == expected_total_) {
            expected_total_ = 0U;
            payload_wiper.release();
            return std::move(frame.payload);
        }

        if (frame.payload.size() > expected_total_ || !append_fragment(frame.payload)) {
            poison();
            return std::nullopt;
        }

        have_header_ = true;
        return std::nullopt;
    } catch (...) {
        poison();
        throw;
    }
}

}  // namespace aw
