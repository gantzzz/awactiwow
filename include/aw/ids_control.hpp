#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace aw {

inline constexpr std::uint8_t kIdsControlHello = 0x01;
inline constexpr std::uint8_t kIdsControlSetup = 0x02;
inline constexpr std::uint8_t kIdsControlEncryptedSetup = 0x06;
inline constexpr std::uint8_t kIdsControlDirectSetup = 0x0d;
inline constexpr std::uint8_t kIdsControlDirectMsgInfo = 0x0e;
inline constexpr std::uint8_t kIdsProtocolTcp = 6;
inline constexpr std::uint8_t kIdsProtocolUdp = 17;
inline constexpr std::uint16_t kIdsDataPort = 61314;
inline constexpr std::size_t kIdsContributionLength = 60;

// Outer frame is a big-endian uint16 length plus the payload.
struct IdsControlHello {
    std::string control_channel_version;
    std::string product_name;
    std::string product_version;
    std::string product_build_version;
    std::string model;
    std::uint32_t pairing_protocol_version = 0;
    std::uint32_t min_compatibility_version = 0;
    std::uint32_t max_compatibility_version = 0;
    std::array<std::uint8_t, 16> instance_id{};
    std::array<std::uint8_t, 16> device_unique_id{};
    std::uint64_t capability_flags = 0;
    std::uint16_t service_min_compatibility_version = 0;
};

[[nodiscard]] std::vector<std::uint8_t> encode_ids_control_hello(const IdsControlHello& hello);
[[nodiscard]] IdsControlHello decode_ids_control_hello(std::span<const std::uint8_t> frame);

// DirectMsgInfo (0x0e): the IDSDaemon.writeIDSDirectMessageInfo 16-byte
// structure; byte 0 is the version, bytes 8..15 a big-endian feature mask.
// The reference advertises version 1 with no features (basic protocol only).
struct IdsControlDirectMsgInfo {
    std::uint8_t version = 1;
    std::uint64_t features = 0;
};

[[nodiscard]] std::vector<std::uint8_t> encode_ids_control_direct_msg_info(const IdsControlDirectMsgInfo& info);
[[nodiscard]] IdsControlDirectMsgInfo decode_ids_control_direct_msg_info(std::span<const std::uint8_t> frame);

// SetupChannel (0x02) or the direct-message variant (0x0d). An empty
// for_local_guid is the absent field. Direct flags are exactly eight bytes.
struct IdsControlSetup {
    std::uint8_t type = kIdsControlSetup;
    std::uint8_t protocol = kIdsProtocolTcp;
    std::uint16_t local_port = 0;
    std::uint16_t remote_port = 0;
    std::string remote_guid;
    std::string for_local_guid;
    std::string account;
    std::string service;
    std::string name;
    std::vector<std::uint8_t> direct_flags;
};

struct IdsControlEncryptedSetup {
    std::uint8_t protocol = kIdsProtocolUdp;
    std::uint16_t local_port = 0;
    std::uint16_t remote_port = 0;
    std::string remote_guid;
    std::string for_local_guid;
    std::string account;
    std::string service;
    std::string name;
    std::uint32_t ssrc = 0;
    std::uint16_t start_sequence = 0;
    std::array<std::uint8_t, kIdsContributionLength> key_material{};
};

[[nodiscard]] std::vector<std::uint8_t> encode_ids_control_setup(const IdsControlSetup& setup);
[[nodiscard]] IdsControlSetup decode_ids_control_setup(std::span<const std::uint8_t> frame);
[[nodiscard]] std::vector<std::uint8_t> encode_ids_control_encrypted_setup(const IdsControlEncryptedSetup& setup);
[[nodiscard]] IdsControlEncryptedSetup decode_ids_control_encrypted_setup(std::span<const std::uint8_t> frame);
[[nodiscard]] std::array<std::uint8_t, kIdsContributionLength> mix_ids_contributions(
    std::span<const std::uint8_t, kIdsContributionLength> local,
    std::span<const std::uint8_t, kIdsContributionLength> remote);

// Splits the IDS control channel byte stream into frames: a big-endian
// uint16 length plus payload. Throws when the buffer exceeds the guard
// limit, like the reference stream parsers.
class IdsControlFrameSplitter final {
public:
    [[nodiscard]] std::vector<std::vector<std::uint8_t>> push(std::span<const std::uint8_t> bytes);
    [[nodiscard]] std::size_t buffered() const noexcept { return buffer_.size(); }

private:
    std::vector<std::uint8_t> buffer_;
};

}  // namespace aw
