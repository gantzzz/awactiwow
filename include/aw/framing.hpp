#pragma once

#include <cstdint>
#include <span>
#include <vector>

namespace aw {

struct L2capErtmFrame {
    bool supervisory = false;
    std::uint8_t supervisory_function = 0;
    bool poll = false;
    bool final_bit = false;
    std::uint8_t request_sequence = 0;
    std::uint8_t tx_sequence = 0;
    std::uint8_t sar = 0;
    std::vector<std::uint8_t> information;
    bool fcs_present = false;
    std::uint16_t fcs = 0;
};

struct CompanionLinkVersionInfo {
    std::uint8_t version;
    std::uint32_t features;
};
struct CompanionLinkCreateChannel {
    std::uint16_t local_cid;
    std::uint16_t service_id;
};
struct CompanionLinkAcceptChannel {
    std::uint8_t status;
    std::uint16_t service_id;
    std::uint16_t remote_cid;
};

// ERTM functions operate on the L2CAP payload (control + information + FCS),
// not the 4-byte basic L2CAP header. CID participates in FCS calculation.
[[nodiscard]] std::uint16_t l2cap_ertm_crc16(std::span<const std::uint8_t> bytes);
[[nodiscard]] std::vector<std::uint8_t> encode_l2cap_ertm_information_frame(
    std::uint16_t destination_cid, std::uint8_t tx_sequence,
    std::uint8_t request_sequence, std::span<const std::uint8_t> sdu, bool fcs_enabled);
// One SAR segment of a segmented SDU: 1 start, 2 continue, 3 end.
[[nodiscard]] std::vector<std::uint8_t> encode_l2cap_ertm_segment(
    std::uint16_t destination_cid, std::uint8_t tx_sequence, std::uint8_t request_sequence,
    std::uint8_t sar, std::span<const std::uint8_t> part, bool fcs_enabled);
// Supervisory functions: 0=RR, 1=REJ, 2=RNR, 3=SREJ. Poll and Final
// cannot both be set. All packets include only the L2CAP payload.
[[nodiscard]] std::vector<std::uint8_t> encode_l2cap_ertm_supervisory(
    std::uint16_t destination_cid, std::uint8_t function, std::uint8_t request_sequence,
    bool poll, bool final_bit, bool fcs_enabled);
// Rewrites ReqSeq on a retained I-frame and recalculates FCS if present.
[[nodiscard]] std::vector<std::uint8_t> update_l2cap_ertm_request_sequence(
    std::uint16_t destination_cid, std::span<const std::uint8_t> frame,
    std::uint8_t request_sequence, bool fcs_enabled);
[[nodiscard]] std::vector<std::uint8_t> encode_l2cap_ertm_receiver_ready(
    std::uint16_t destination_cid, std::uint8_t request_sequence,
    bool final_bit, bool fcs_enabled);
[[nodiscard]] L2capErtmFrame decode_l2cap_ertm_frame(
    std::uint16_t destination_cid, std::span<const std::uint8_t> l2cap_payload, bool fcs_enabled);

// uIKE uses the Internet one's-complement checksum, not the ERTM CRC.
[[nodiscard]] std::uint16_t internet_checksum(std::span<const std::uint8_t> bytes);
[[nodiscard]] std::vector<std::uint8_t> encode_uike_packet(std::span<const std::uint8_t> ike_packet);
[[nodiscard]] std::vector<std::uint8_t> decode_uike_packet(std::span<const std::uint8_t> frame);

// CompanionLink examples use the short VERSION_INFO header and the wide
// little-endian length header used by version 8 and newer for channel messages.
//
// BT_CL signaling rides on the fixed LE signaling CID 0x003a. A negotiated
// service never uses RAW_DATA (0x91): its dynamic CID carries the pipe byte
// stream directly. The envelope length is one byte below peer version 8 and
// a little-endian u16 from version 8 on, except opcodes 0x08 and 0x09, which
// always keep the legacy one-byte length.
inline constexpr std::uint16_t kCompanionLinkSignalingCid = 0x003a;
inline constexpr std::uint8_t kCompanionLinkCurrentVersion = 0x0b;
inline constexpr std::uint8_t kCompanionLinkWideLengthVersion = 8;
inline constexpr std::uint8_t kCompanionLinkRemoteServicesOpcode = 0x01;
inline constexpr std::uint8_t kCompanionLinkCommonServicesOpcode = 0x02;
inline constexpr std::uint8_t kCompanionLinkCreateChannelOpcode = 0x03;
inline constexpr std::uint8_t kCompanionLinkAcceptChannelOpcode = 0x04;
inline constexpr std::uint8_t kCompanionLinkServiceAddedOpcode = 0x05;
inline constexpr std::uint8_t kCompanionLinkServiceRemovedOpcode = 0x06;
inline constexpr std::uint8_t kCompanionLinkRemoveConfirmationOpcode = 0x07;
inline constexpr std::uint8_t kCompanionLinkSignalingErrorOpcode = 0x08;
inline constexpr std::uint8_t kCompanionLinkVersionInfoOpcode = 0x09;
inline constexpr std::uint16_t kCompanionLinkTerminusPairingCid = 0x0040;
inline constexpr std::uint16_t kCompanionLinkTerminusLinkCid = 0x0041;

// The name keeps its exact wire bytes: Apple endpoint names normally include
// the final NUL byte, and nameLength includes it.
struct CompanionLinkServiceRecord {
    std::uint16_t service_id = 0;
    std::uint8_t service_type = 0;
    std::vector<std::uint8_t> name;
    std::uint8_t flags = 0;
};

struct CompanionLinkPdu {
    std::uint8_t opcode = 0;
    std::vector<std::uint8_t> payload;
};

[[nodiscard]] std::vector<std::uint8_t> encode_companionlink_pdu(
    std::uint8_t peer_version, std::uint8_t opcode, std::span<const std::uint8_t> payload);
[[nodiscard]] CompanionLinkPdu decode_companionlink_pdu(
    std::uint8_t peer_version, std::span<const std::uint8_t> bytes);
[[nodiscard]] std::vector<std::uint8_t> encode_companionlink_version_info(
    std::uint8_t version, std::uint32_t features);
[[nodiscard]] CompanionLinkVersionInfo decode_companionlink_version_info(std::span<const std::uint8_t> bytes);
[[nodiscard]] std::vector<std::uint8_t> encode_companionlink_create_channel(
    std::uint16_t local_cid, std::uint16_t service_id);
[[nodiscard]] CompanionLinkCreateChannel decode_companionlink_create_channel(std::span<const std::uint8_t> bytes);
[[nodiscard]] std::vector<std::uint8_t> encode_companionlink_accept_channel(
    std::uint8_t status, std::uint16_t service_id, std::uint16_t remote_cid);
[[nodiscard]] CompanionLinkAcceptChannel decode_companionlink_accept_channel(std::span<const std::uint8_t> bytes);
[[nodiscard]] std::vector<std::uint8_t> encode_companionlink_remote_services(
    std::span<const CompanionLinkServiceRecord> records);
[[nodiscard]] std::vector<CompanionLinkServiceRecord> decode_companionlink_remote_services(
    std::span<const std::uint8_t> payload);
[[nodiscard]] std::vector<std::uint8_t> encode_companionlink_common_services(
    std::span<const std::uint16_t> service_ids);
[[nodiscard]] std::vector<std::uint16_t> decode_companionlink_common_services(
    std::span<const std::uint8_t> payload);
[[nodiscard]] std::vector<std::uint8_t> encode_companionlink_service_added(
    const CompanionLinkServiceRecord& record);
[[nodiscard]] CompanionLinkServiceRecord decode_companionlink_service_added(
    std::span<const std::uint8_t> payload);
[[nodiscard]] std::vector<std::uint8_t> encode_companionlink_service_removed(
    std::uint16_t service_id);
[[nodiscard]] std::uint16_t decode_companionlink_service_removed(
    std::span<const std::uint8_t> payload);
struct CompanionLinkRemoveConfirmation {
    std::uint16_t service_id = 0;
    std::uint8_t status = 0;
};
[[nodiscard]] std::vector<std::uint8_t> encode_companionlink_remove_confirmation(
    std::uint16_t service_id, std::uint8_t status);
[[nodiscard]] CompanionLinkRemoveConfirmation decode_companionlink_remove_confirmation(
    std::span<const std::uint8_t> payload);

}  // namespace aw
