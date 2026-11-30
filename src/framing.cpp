#include "aw/framing.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <vector>

namespace aw {
namespace {

constexpr std::uint16_t kErtmCrcPoly = 0xA001U;
constexpr std::size_t kMaxL2capPayloadBytes = 65535U;
constexpr std::size_t kErtmControlBytes = 2U;
constexpr std::size_t kErtmFcsBytes = 2U;
constexpr std::uint8_t kUikeProtocolByte = 0x04U;
constexpr std::size_t kUikeOverheadBytes = 5U;
constexpr std::uint16_t kDynamicCidMinimum = 0x0040U;
constexpr std::size_t kMaxServiceNameBytes = 250U;

void append_le16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
}

void append_le32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((value >> 24U) & 0xFFU));
}

void append_be16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>(value & 0xFFU));
}

std::uint16_t read_le16(std::span<const std::uint8_t> bytes) noexcept {
    return static_cast<std::uint16_t>(bytes[0]) |
           (static_cast<std::uint16_t>(bytes[1]) << 8U);
}

std::uint32_t read_le32(std::span<const std::uint8_t> bytes) noexcept {
    return static_cast<std::uint32_t>(bytes[0]) |
           (static_cast<std::uint32_t>(bytes[1]) << 8U) |
           (static_cast<std::uint32_t>(bytes[2]) << 16U) |
           (static_cast<std::uint32_t>(bytes[3]) << 24U);
}

std::uint16_t read_be16(std::span<const std::uint8_t> bytes) noexcept {
    return (static_cast<std::uint16_t>(bytes[0]) << 8U) |
           static_cast<std::uint16_t>(bytes[1]);
}

std::uint16_t crc16_step(std::uint16_t crc, std::uint8_t byte) noexcept {
    crc ^= static_cast<std::uint16_t>(byte);
    for (int bit = 0; bit < 8; ++bit) {
        if ((crc & 0x0001U) != 0U) {
            crc = static_cast<std::uint16_t>((crc >> 1U) ^ kErtmCrcPoly);
        } else {
            crc = static_cast<std::uint16_t>(crc >> 1U);
        }
    }
    return crc;
}

std::uint16_t compute_ertm_fcs(
    std::uint16_t destination_cid, std::span<const std::uint8_t> body) {
    if (body.size() > kMaxL2capPayloadBytes - kErtmFcsBytes) {
        throw std::invalid_argument("ERTM body exceeds maximum L2CAP length with FCS");
    }

    const std::uint16_t l2cap_length = static_cast<std::uint16_t>(body.size() + kErtmFcsBytes);
    std::uint16_t crc = 0x0000U;
    crc = crc16_step(crc, static_cast<std::uint8_t>(l2cap_length & 0xFFU));
    crc = crc16_step(crc, static_cast<std::uint8_t>((l2cap_length >> 8U) & 0xFFU));
    crc = crc16_step(crc, static_cast<std::uint8_t>(destination_cid & 0xFFU));
    crc = crc16_step(crc, static_cast<std::uint8_t>((destination_cid >> 8U) & 0xFFU));
    for (const std::uint8_t byte : body) {
        crc = crc16_step(crc, byte);
    }
    return crc;
}

bool uses_short_companionlink_length(std::uint8_t peer_version, std::uint8_t opcode) noexcept {
    return peer_version < kCompanionLinkWideLengthVersion ||
           opcode == kCompanionLinkSignalingErrorOpcode ||
           opcode == kCompanionLinkVersionInfoOpcode;
}

}  // namespace

std::uint16_t l2cap_ertm_crc16(std::span<const std::uint8_t> bytes) {
    std::uint16_t crc = 0x0000U;
    for (const std::uint8_t byte : bytes) {
        crc = crc16_step(crc, byte);
    }
    return crc;
}

std::vector<std::uint8_t> encode_l2cap_ertm_information_frame(
    std::uint16_t destination_cid, std::uint8_t tx_sequence,
    std::uint8_t request_sequence, std::span<const std::uint8_t> sdu, bool fcs_enabled) {
    return encode_l2cap_ertm_segment(
        destination_cid, tx_sequence, request_sequence, 0U, sdu, fcs_enabled);
}

std::vector<std::uint8_t> encode_l2cap_ertm_segment(
    std::uint16_t destination_cid, std::uint8_t tx_sequence, std::uint8_t request_sequence,
    std::uint8_t sar, std::span<const std::uint8_t> part, bool fcs_enabled) {
    if (tx_sequence >= 64U || request_sequence >= 64U || sar > 3U) {
        throw std::invalid_argument("Invalid ERTM I-frame control field parameter");
    }

    const std::size_t fcs_overhead = fcs_enabled ? kErtmFcsBytes : 0U;
    if (part.size() > kMaxL2capPayloadBytes - kErtmControlBytes - fcs_overhead) {
        throw std::invalid_argument("ERTM information payload exceeds L2CAP limit");
    }

    const std::uint16_t control =
        static_cast<std::uint16_t>(static_cast<std::uint16_t>(tx_sequence) << 1U) |
        static_cast<std::uint16_t>(static_cast<std::uint16_t>(request_sequence) << 8U) |
        static_cast<std::uint16_t>(static_cast<std::uint16_t>(sar) << 14U);

    std::vector<std::uint8_t> out;
    out.reserve(kErtmControlBytes + part.size() + fcs_overhead);
    append_le16(out, control);
    out.insert(out.end(), part.begin(), part.end());

    if (fcs_enabled) {
        const std::uint16_t fcs = compute_ertm_fcs(destination_cid, out);
        append_le16(out, fcs);
    }

    return out;
}

std::vector<std::uint8_t> encode_l2cap_ertm_supervisory(
    std::uint16_t destination_cid, std::uint8_t function, std::uint8_t request_sequence,
    bool poll, bool final_bit, bool fcs_enabled) {
    if (function > 3U || request_sequence >= 64U || (poll && final_bit)) {
        throw std::invalid_argument("Invalid ERTM S-frame control field parameter");
    }

    const std::uint16_t control =
        0x0001U |
        static_cast<std::uint16_t>(static_cast<std::uint16_t>(function) << 2U) |
        (poll ? 0x0010U : 0x0000U) |
        (final_bit ? 0x0080U : 0x0000U) |
        static_cast<std::uint16_t>(static_cast<std::uint16_t>(request_sequence) << 8U);

    std::vector<std::uint8_t> out;
    out.reserve(kErtmControlBytes + (fcs_enabled ? kErtmFcsBytes : 0U));
    append_le16(out, control);

    if (fcs_enabled) {
        const std::uint16_t fcs = compute_ertm_fcs(destination_cid, out);
        append_le16(out, fcs);
    }

    return out;
}

std::vector<std::uint8_t> update_l2cap_ertm_request_sequence(
    std::uint16_t destination_cid, std::span<const std::uint8_t> frame,
    std::uint8_t request_sequence, bool fcs_enabled) {
    if (request_sequence >= 64U) {
        throw std::invalid_argument("ERTM request sequence out of range");
    }

    const L2capErtmFrame decoded = decode_l2cap_ertm_frame(destination_cid, frame, fcs_enabled);
    if (decoded.supervisory) {
        throw std::invalid_argument("Cannot update ReqSeq on a supervisory ERTM frame");
    }

    std::vector<std::uint8_t> updated(frame.begin(), frame.end());
    updated[1] = static_cast<std::uint8_t>((updated[1] & 0xC0U) | request_sequence);

    if (fcs_enabled) {
        const std::size_t body_len = updated.size() - kErtmFcsBytes;
        const std::uint16_t fcs = compute_ertm_fcs(
            destination_cid, std::span<const std::uint8_t>(updated.data(), body_len));
        updated[body_len] = static_cast<std::uint8_t>(fcs & 0xFFU);
        updated[body_len + 1U] = static_cast<std::uint8_t>((fcs >> 8U) & 0xFFU);
    }

    return updated;
}

std::vector<std::uint8_t> encode_l2cap_ertm_receiver_ready(
    std::uint16_t destination_cid, std::uint8_t request_sequence,
    bool final_bit, bool fcs_enabled) {
    return encode_l2cap_ertm_supervisory(
        destination_cid, 0U, request_sequence, false, final_bit, fcs_enabled);
}

L2capErtmFrame decode_l2cap_ertm_frame(
    std::uint16_t destination_cid, std::span<const std::uint8_t> l2cap_payload, bool fcs_enabled) {
    const std::size_t optional_fcs = fcs_enabled ? kErtmFcsBytes : 0U;
    if (l2cap_payload.size() < kErtmControlBytes + optional_fcs ||
        l2cap_payload.size() > kMaxL2capPayloadBytes) {
        throw std::invalid_argument("Invalid ERTM L2CAP payload size");
    }

    const std::size_t info_end = l2cap_payload.size() - optional_fcs;
    L2capErtmFrame frame{};

    if (fcs_enabled) {
        const std::uint16_t received_fcs = read_le16(l2cap_payload.subspan(info_end, kErtmFcsBytes));
        const std::uint16_t expected_fcs =
            compute_ertm_fcs(destination_cid, l2cap_payload.subspan(0U, info_end));
        if (received_fcs != expected_fcs) {
            throw std::invalid_argument("ERTM FCS mismatch");
        }
        frame.fcs_present = true;
        frame.fcs = received_fcs;
    }

    const std::uint16_t control = read_le16(l2cap_payload.subspan(0U, kErtmControlBytes));
    frame.final_bit = (control & 0x0080U) != 0U;
    frame.request_sequence = static_cast<std::uint8_t>((control >> 8U) & 0x3FU);

    if ((control & 0x0001U) != 0U) {
        if (info_end != kErtmControlBytes) {
            throw std::invalid_argument("Supervisory ERTM frame contains information bytes");
        }
        frame.supervisory = true;
        frame.supervisory_function = static_cast<std::uint8_t>((control >> 2U) & 0x03U);
        frame.poll = (control & 0x0010U) != 0U;
    } else {
        frame.supervisory = false;
        frame.tx_sequence = static_cast<std::uint8_t>((control >> 1U) & 0x3FU);
        frame.sar = static_cast<std::uint8_t>((control >> 14U) & 0x03U);
        frame.information.assign(
            l2cap_payload.begin() + static_cast<std::ptrdiff_t>(kErtmControlBytes),
            l2cap_payload.begin() + static_cast<std::ptrdiff_t>(info_end));
    }

    return frame;
}

std::uint16_t internet_checksum(std::span<const std::uint8_t> bytes) {
    std::uint64_t sum = 0U;
    std::size_t index = 0U;
    while (index + 1U < bytes.size()) {
        sum += static_cast<std::uint64_t>(read_be16(bytes.subspan(index, 2U)));
        index += 2U;
    }
    if (index < bytes.size()) {
        sum += static_cast<std::uint64_t>(bytes[index]) << 8U;
    }

    while ((sum >> 16U) != 0U) {
        sum = (sum & 0xFFFFU) + (sum >> 16U);
    }

    return static_cast<std::uint16_t>(~sum & 0xFFFFU);
}

std::vector<std::uint8_t> encode_uike_packet(std::span<const std::uint8_t> ike_packet) {
    if (ike_packet.size() > 65535U) {
        throw std::invalid_argument("uIKE packet exceeds 65535 bytes");
    }

    std::vector<std::uint8_t> out;
    out.reserve(kUikeOverheadBytes + ike_packet.size());
    out.push_back(kUikeProtocolByte);
    append_be16(out, static_cast<std::uint16_t>(ike_packet.size()));
    out.insert(out.end(), ike_packet.begin(), ike_packet.end());

    const std::uint16_t cksum = internet_checksum(out);
    append_be16(out, cksum);
    return out;
}

std::vector<std::uint8_t> decode_uike_packet(std::span<const std::uint8_t> frame) {
    if (frame.size() < kUikeOverheadBytes || frame[0] != kUikeProtocolByte) {
        throw std::invalid_argument("Invalid uIKE frame header");
    }

    const std::size_t payload_length = static_cast<std::size_t>(read_be16(frame.subspan(1U, 2U)));
    if (frame.size() != kUikeOverheadBytes + payload_length) {
        throw std::invalid_argument("uIKE frame length mismatch");
    }

    const std::size_t cksum_offset = frame.size() - 2U;
    const std::uint16_t expected = internet_checksum(frame.subspan(0U, cksum_offset));
    const std::uint16_t actual = read_be16(frame.subspan(cksum_offset, 2U));
    if (actual != expected) {
        throw std::invalid_argument("uIKE checksum mismatch");
    }

    return std::vector<std::uint8_t>(
        frame.begin() + 3, frame.begin() + static_cast<std::ptrdiff_t>(cksum_offset));
}

std::vector<std::uint8_t> encode_companionlink_pdu(
    std::uint8_t peer_version, std::uint8_t opcode, std::span<const std::uint8_t> payload) {
    const bool short_len = uses_short_companionlink_length(peer_version, opcode);
    const std::size_t max_payload = short_len ? 255U : 65535U;
    if (payload.size() > max_payload) {
        throw std::invalid_argument("CompanionLink PDU payload exceeds header limit");
    }

    std::vector<std::uint8_t> out;
    out.reserve((short_len ? 2U : 3U) + payload.size());
    out.push_back(opcode);
    if (short_len) {
        out.push_back(static_cast<std::uint8_t>(payload.size()));
    } else {
        append_le16(out, static_cast<std::uint16_t>(payload.size()));
    }
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

CompanionLinkPdu decode_companionlink_pdu(
    std::uint8_t peer_version, std::span<const std::uint8_t> bytes) {
    if (bytes.size() < 2U) {
        throw std::invalid_argument("CompanionLink PDU is truncated");
    }

    const std::uint8_t opcode = bytes[0];
    const bool short_len = uses_short_companionlink_length(peer_version, opcode);
    const std::size_t header_size = short_len ? 2U : 3U;
    if (bytes.size() < header_size) {
        throw std::invalid_argument("CompanionLink PDU header is truncated");
    }

    const std::size_t declared_len = short_len
        ? static_cast<std::size_t>(bytes[1])
        : static_cast<std::size_t>(read_le16(bytes.subspan(1U, 2U)));

    if (declared_len == bytes.size() - header_size) {
        return CompanionLinkPdu{
            opcode,
            std::vector<std::uint8_t>(
                bytes.begin() + static_cast<std::ptrdiff_t>(header_size), bytes.end()),
        };
    }

    if (!short_len && static_cast<std::size_t>(bytes[1]) == bytes.size() - 2U) {
        return CompanionLinkPdu{
            opcode,
            std::vector<std::uint8_t>(bytes.begin() + 2, bytes.end()),
        };
    }

    throw std::invalid_argument("CompanionLink PDU length mismatch");
}

std::vector<std::uint8_t> encode_companionlink_version_info(
    std::uint8_t version, std::uint32_t features) {
    std::vector<std::uint8_t> out;
    out.reserve(7U);
    out.push_back(kCompanionLinkVersionInfoOpcode);
    out.push_back(0x05U);
    out.push_back(version);
    append_le32(out, features);
    return out;
}

CompanionLinkVersionInfo decode_companionlink_version_info(std::span<const std::uint8_t> bytes) {
    if (bytes.size() != 7U || bytes[0] != kCompanionLinkVersionInfoOpcode || bytes[1] != 0x05U) {
        throw std::invalid_argument("Invalid CompanionLink VERSION_INFO PDU");
    }

    return CompanionLinkVersionInfo{bytes[2], read_le32(bytes.subspan(3U, 4U))};
}

std::vector<std::uint8_t> encode_companionlink_create_channel(
    std::uint16_t local_cid, std::uint16_t service_id) {
    if (local_cid < kDynamicCidMinimum) {
        throw std::invalid_argument("CompanionLink CREATE_CHANNEL requires dynamic CID");
    }

    std::vector<std::uint8_t> out;
    out.reserve(7U);
    out.push_back(kCompanionLinkCreateChannelOpcode);
    append_le16(out, 4U);
    append_le16(out, local_cid);
    append_le16(out, service_id);
    return out;
}

CompanionLinkCreateChannel decode_companionlink_create_channel(std::span<const std::uint8_t> bytes) {
    if (bytes.size() != 7U || bytes[0] != kCompanionLinkCreateChannelOpcode ||
        read_le16(bytes.subspan(1U, 2U)) != 4U) {
        throw std::invalid_argument("Invalid CompanionLink CREATE_CHANNEL PDU");
    }

    const std::uint16_t local_cid = read_le16(bytes.subspan(3U, 2U));
    if (local_cid < kDynamicCidMinimum) {
        throw std::invalid_argument("CompanionLink CREATE_CHANNEL has non-dynamic CID");
    }

    const std::uint16_t service_id = read_le16(bytes.subspan(5U, 2U));
    return CompanionLinkCreateChannel{local_cid, service_id};
}

std::vector<std::uint8_t> encode_companionlink_accept_channel(
    std::uint8_t status, std::uint16_t service_id, std::uint16_t remote_cid) {
    if (status == 0U && remote_cid < kDynamicCidMinimum) {
        throw std::invalid_argument("CompanionLink ACCEPT_CHANNEL success requires dynamic CID");
    }

    std::vector<std::uint8_t> out;
    out.reserve(8U);
    out.push_back(kCompanionLinkAcceptChannelOpcode);
    append_le16(out, 5U);
    out.push_back(status);
    append_le16(out, service_id);
    append_le16(out, remote_cid);
    return out;
}

CompanionLinkAcceptChannel decode_companionlink_accept_channel(std::span<const std::uint8_t> bytes) {
    if (bytes.size() != 8U || bytes[0] != kCompanionLinkAcceptChannelOpcode ||
        read_le16(bytes.subspan(1U, 2U)) != 5U) {
        throw std::invalid_argument("Invalid CompanionLink ACCEPT_CHANNEL PDU");
    }

    const std::uint8_t status = bytes[3];
    const std::uint16_t service_id = read_le16(bytes.subspan(4U, 2U));
    const std::uint16_t remote_cid = read_le16(bytes.subspan(6U, 2U));
    if (status == 0U && remote_cid < kDynamicCidMinimum) {
        throw std::invalid_argument("CompanionLink ACCEPT_CHANNEL success has non-dynamic CID");
    }

    return CompanionLinkAcceptChannel{status, service_id, remote_cid};
}

std::vector<std::uint8_t> encode_companionlink_remote_services(
    std::span<const CompanionLinkServiceRecord> records) {
    if (records.size() > 255U) {
        throw std::invalid_argument("CompanionLink REMOTE_SERVICES exceeds 255 records");
    }

    std::vector<std::uint8_t> out;
    out.push_back(static_cast<std::uint8_t>(records.size()));

    for (const auto& rec : records) {
        if (rec.name.size() > kMaxServiceNameBytes) {
            throw std::invalid_argument("CompanionLink service name exceeds 250 bytes");
        }
        out.push_back(static_cast<std::uint8_t>(rec.name.size() + 5U));
        append_le16(out, rec.service_id);
        out.push_back(rec.service_type);
        out.push_back(static_cast<std::uint8_t>(rec.name.size()));
        out.insert(out.end(), rec.name.begin(), rec.name.end());
        out.push_back(rec.flags);
    }

    return out;
}

std::vector<CompanionLinkServiceRecord> decode_companionlink_remote_services(
    std::span<const std::uint8_t> payload) {
    if (payload.empty()) {
        throw std::invalid_argument("CompanionLink REMOTE_SERVICES payload is empty");
    }

    const std::size_t count = static_cast<std::size_t>(payload[0]);
    std::size_t offset = 1U;
    std::vector<CompanionLinkServiceRecord> records;
    records.reserve(count);

    for (std::size_t i = 0U; i < count; ++i) {
        if (offset >= payload.size()) {
            throw std::invalid_argument("CompanionLink REMOTE_SERVICES record truncated");
        }

        const std::size_t record_len = static_cast<std::size_t>(payload[offset++]);
        if (record_len < 5U || payload.size() - offset < record_len) {
            throw std::invalid_argument("CompanionLink REMOTE_SERVICES record length invalid");
        }

        const std::uint16_t service_id = read_le16(payload.subspan(offset, 2U));
        const std::uint8_t service_type = payload[offset + 2U];
        const std::size_t name_len = static_cast<std::size_t>(payload[offset + 3U]);
        if (record_len != name_len + 5U) {
            throw std::invalid_argument("CompanionLink REMOTE_SERVICES name length mismatch");
        }

        CompanionLinkServiceRecord rec{};
        rec.service_id = service_id;
        rec.service_type = service_type;
        rec.name.assign(
            payload.begin() + static_cast<std::ptrdiff_t>(offset + 4U),
            payload.begin() + static_cast<std::ptrdiff_t>(offset + 4U + name_len));
        rec.flags = payload[offset + 4U + name_len];
        records.push_back(std::move(rec));

        offset += record_len;
    }

    if (offset != payload.size()) {
        throw std::invalid_argument("CompanionLink REMOTE_SERVICES has trailing bytes");
    }

    return records;
}

std::vector<std::uint8_t> encode_companionlink_common_services(
    std::span<const std::uint16_t> service_ids) {
    if (service_ids.size() > 255U) {
        throw std::invalid_argument("CompanionLink COMMON_SERVICES exceeds 255 entries");
    }

    std::vector<std::uint8_t> out;
    out.reserve(1U + 2U * service_ids.size());
    out.push_back(static_cast<std::uint8_t>(service_ids.size()));
    for (const std::uint16_t id : service_ids) {
        append_le16(out, id);
    }
    return out;
}

std::vector<std::uint16_t> decode_companionlink_common_services(
    std::span<const std::uint8_t> payload) {
    if (payload.empty()) {
        throw std::invalid_argument("CompanionLink COMMON_SERVICES payload is empty");
    }

    const std::size_t count = static_cast<std::size_t>(payload[0]);
    if (payload.size() != 1U + 2U * count) {
        throw std::invalid_argument("CompanionLink COMMON_SERVICES length mismatch");
    }

    std::vector<std::uint16_t> service_ids;
    service_ids.reserve(count);
    for (std::size_t i = 0U; i < count; ++i) {
        service_ids.push_back(read_le16(payload.subspan(1U + 2U * i, 2U)));
    }
    return service_ids;
}

std::vector<std::uint8_t> encode_companionlink_service_added(
    const CompanionLinkServiceRecord& record) {
    if (record.name.size() > kMaxServiceNameBytes) {
        throw std::invalid_argument("CompanionLink SERVICE_ADDED name exceeds 250 bytes");
    }

    std::vector<std::uint8_t> out;
    out.reserve(5U + record.name.size());
    append_le16(out, record.service_id);
    out.push_back(record.service_type);
    out.push_back(static_cast<std::uint8_t>(record.name.size()));
    out.insert(out.end(), record.name.begin(), record.name.end());
    out.push_back(record.flags);
    return out;
}

CompanionLinkServiceRecord decode_companionlink_service_added(
    std::span<const std::uint8_t> payload) {
    if (payload.size() < 5U) {
        throw std::invalid_argument("CompanionLink SERVICE_ADDED payload is too short");
    }

    const std::size_t name_len = static_cast<std::size_t>(payload[3]);
    if (payload.size() != name_len + 5U) {
        throw std::invalid_argument("CompanionLink SERVICE_ADDED length mismatch");
    }

    CompanionLinkServiceRecord rec{};
    rec.service_id = read_le16(payload.subspan(0U, 2U));
    rec.service_type = payload[2];
    rec.name.assign(
        payload.begin() + 4,
        payload.begin() + static_cast<std::ptrdiff_t>(4U + name_len));
    rec.flags = payload[4U + name_len];
    return rec;
}

std::vector<std::uint8_t> encode_companionlink_service_removed(std::uint16_t service_id) {
    std::vector<std::uint8_t> out;
    out.reserve(2U);
    append_le16(out, service_id);
    return out;
}

std::uint16_t decode_companionlink_service_removed(std::span<const std::uint8_t> payload) {
    if (payload.size() != 2U) {
        throw std::invalid_argument("Invalid CompanionLink SERVICE_REMOVED payload size");
    }
    return read_le16(payload);
}

std::vector<std::uint8_t> encode_companionlink_remove_confirmation(
    std::uint16_t service_id, std::uint8_t status) {
    std::vector<std::uint8_t> out;
    out.reserve(3U);
    append_le16(out, service_id);
    out.push_back(status);
    return out;
}

CompanionLinkRemoveConfirmation decode_companionlink_remove_confirmation(
    std::span<const std::uint8_t> payload) {
    if (payload.size() != 3U) {
        throw std::invalid_argument("Invalid CompanionLink REMOVE_CONFIRMATION payload size");
    }
    return CompanionLinkRemoveConfirmation{
        read_le16(payload.subspan(0U, 2U)),
        payload[2],
    };
}

}  // namespace aw
