#include "aw/ids_control.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kOuterLenBytes = 2;
constexpr std::size_t kMaxPayloadBytes = 65535;
constexpr std::size_t kSplitterMaxBuffer = 2 * (65536 + 2);  // 131076 bytes
constexpr std::size_t kDirectMsgInfoPayloadBytes = 17;
constexpr std::size_t kSetupHeaderBytes = 16;
constexpr std::size_t kEncryptedSetupHeaderBytes = 24;
constexpr std::size_t kDirectFlagsLength = 8;

constexpr std::uint8_t kTlvMinCompat = 0;
constexpr std::uint8_t kTlvMaxCompat = 1;
constexpr std::uint8_t kTlvInstanceId = 2;
constexpr std::uint8_t kTlvCapabilityFlags = 3;
constexpr std::uint8_t kTlvServiceMinCompat = 4;
constexpr std::uint8_t kTlvDeviceUniqueId = 5;

[[nodiscard]] bool is_ascii_hex(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

[[nodiscard]] bool is_canonical_uuid_str(std::string_view value) noexcept {
    if (value.size() != 36) {
        return false;
    }
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (value[i] != '-') {
                return false;
            }
        } else if (!is_ascii_hex(value[i])) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] std::uint16_t read_be16(const std::uint8_t* ptr) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(ptr[0]) << 8) |
                                      static_cast<std::uint16_t>(ptr[1]));
}

[[nodiscard]] std::uint32_t read_be32(const std::uint8_t* ptr) noexcept {
    return (static_cast<std::uint32_t>(ptr[0]) << 24) |
           (static_cast<std::uint32_t>(ptr[1]) << 16) |
           (static_cast<std::uint32_t>(ptr[2]) << 8) |
           static_cast<std::uint32_t>(ptr[3]);
}

[[nodiscard]] std::uint64_t read_be64(const std::uint8_t* ptr) noexcept {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        value = (value << 8) | static_cast<std::uint64_t>(ptr[i]);
    }
    return value;
}

void write_be16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xffU));
    out.push_back(static_cast<std::uint8_t>(value & 0xffU));
}

void write_be32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    out.push_back(static_cast<std::uint8_t>((value >> 24) & 0xffU));
    out.push_back(static_cast<std::uint8_t>((value >> 16) & 0xffU));
    out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xffU));
    out.push_back(static_cast<std::uint8_t>(value & 0xffU));
}

void write_be64(std::vector<std::uint8_t>& out, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<std::uint8_t>((value >> shift) & 0xffU));
    }
}

void write_required_u16_string(std::vector<std::uint8_t>& out, std::string_view text, const char* field) {
    if (text.empty() || text.size() > kMaxPayloadBytes) {
        throw std::invalid_argument(std::string("ids_control: invalid string length for ") + field);
    }
    write_be16(out, static_cast<std::uint16_t>(text.size()));
    out.insert(out.end(), text.begin(), text.end());
}

void write_tlv_bytes(std::vector<std::uint8_t>& out, std::uint8_t id, std::span<const std::uint8_t> value) {
    out.push_back(id);
    write_be16(out, static_cast<std::uint16_t>(value.size()));
    out.insert(out.end(), value.begin(), value.end());
}

void write_tlv_u16(std::vector<std::uint8_t>& out, std::uint8_t id, std::uint16_t value) {
    out.push_back(id);
    write_be16(out, 2);
    write_be16(out, value);
}

void write_tlv_u32(std::vector<std::uint8_t>& out, std::uint8_t id, std::uint32_t value) {
    out.push_back(id);
    write_be16(out, 4);
    write_be32(out, value);
}

void write_tlv_u64(std::vector<std::uint8_t>& out, std::uint8_t id, std::uint64_t value) {
    out.push_back(id);
    write_be16(out, 8);
    write_be64(out, value);
}

[[nodiscard]] std::vector<std::uint8_t> wrap_outer_frame(const std::vector<std::uint8_t>& payload) {
    if (payload.empty() || payload.size() > kMaxPayloadBytes) {
        throw std::invalid_argument("ids_control: payload length out of range 1..65535");
    }
    std::vector<std::uint8_t> frame;
    frame.reserve(kOuterLenBytes + payload.size());
    write_be16(frame, static_cast<std::uint16_t>(payload.size()));
    frame.insert(frame.end(), payload.begin(), payload.end());
    return frame;
}

[[nodiscard]] std::span<const std::uint8_t> unwrap_outer_frame(std::span<const std::uint8_t> frame) {
    if (frame.size() < kOuterLenBytes + 1) {
        throw std::invalid_argument("ids_control: frame shorter than 3 bytes");
    }
    const std::size_t declared = read_be16(frame.data());
    if (declared == 0 || declared != frame.size() - kOuterLenBytes) {
        throw std::invalid_argument("ids_control: outer frame length mismatch");
    }
    return frame.subspan(kOuterLenBytes);
}

[[nodiscard]] std::string read_required_u16_string(std::span<const std::uint8_t> payload,
                                                   std::size_t& offset,
                                                   const char* field) {
    if (payload.size() - offset < 2) {
        throw std::invalid_argument(std::string("ids_control: truncated string header for ") + field);
    }
    const std::size_t len = read_be16(payload.data() + offset);
    offset += 2;
    if (len == 0 || payload.size() - offset < len) {
        throw std::invalid_argument(std::string("ids_control: invalid or truncated string for ") + field);
    }
    std::string result(reinterpret_cast<const char*>(payload.data() + offset), len);
    offset += len;
    return result;
}

[[nodiscard]] std::string slice_string(std::span<const std::uint8_t> payload,
                                       std::size_t& offset,
                                       std::size_t len) {
    std::string result(reinterpret_cast<const char*>(payload.data() + offset), len);
    offset += len;
    return result;
}

void validate_protocol(std::uint8_t protocol) {
    if (protocol != kIdsProtocolTcp && protocol != kIdsProtocolUdp) {
        throw std::invalid_argument("ids_control: invalid transport protocol");
    }
}

void validate_common_setup_fields(std::uint8_t protocol,
                                  std::string_view remote_guid,
                                  std::string_view for_local_guid,
                                  std::string_view account,
                                  std::string_view service,
                                  std::string_view name) {
    validate_protocol(protocol);
    if (!is_canonical_uuid_str(remote_guid)) {
        throw std::invalid_argument("ids_control: remote_guid is not a canonical UUID");
    }
    if (for_local_guid.size() > kMaxPayloadBytes) {
        throw std::invalid_argument("ids_control: for_local_guid exceeds maximum length");
    }
    if (account.empty() || account.size() > kMaxPayloadBytes) {
        throw std::invalid_argument("ids_control: invalid account length");
    }
    if (service.empty() || service.size() > kMaxPayloadBytes) {
        throw std::invalid_argument("ids_control: invalid service length");
    }
    if (name.empty() || name.size() > kMaxPayloadBytes) {
        throw std::invalid_argument("ids_control: invalid name length");
    }
}

}  // namespace

std::vector<std::uint8_t> encode_ids_control_hello(const IdsControlHello& hello) {
    std::vector<std::uint8_t> payload;
    payload.reserve(128);
    payload.push_back(kIdsControlHello);

    write_required_u16_string(payload, hello.control_channel_version, "control_channel_version");
    write_required_u16_string(payload, hello.product_name, "product_name");
    write_required_u16_string(payload, hello.product_version, "product_version");
    write_required_u16_string(payload, hello.product_build_version, "product_build_version");
    write_required_u16_string(payload, hello.model, "model");
    write_be32(payload, hello.pairing_protocol_version);

    write_tlv_u32(payload, kTlvMinCompat, hello.min_compatibility_version);
    write_tlv_u32(payload, kTlvMaxCompat, hello.max_compatibility_version);
    write_tlv_bytes(payload, kTlvInstanceId, hello.instance_id);
    write_tlv_bytes(payload, kTlvDeviceUniqueId, hello.device_unique_id);
    write_tlv_u64(payload, kTlvCapabilityFlags, hello.capability_flags);
    write_tlv_u16(payload, kTlvServiceMinCompat, hello.service_min_compatibility_version);

    return wrap_outer_frame(payload);
}

IdsControlHello decode_ids_control_hello(std::span<const std::uint8_t> frame) {
    const std::span<const std::uint8_t> payload = unwrap_outer_frame(frame);
    if (payload[0] != kIdsControlHello) {
        throw std::invalid_argument("ids_control: expected Hello command 0x01");
    }

    std::size_t offset = 1;
    IdsControlHello hello;
    hello.control_channel_version = read_required_u16_string(payload, offset, "control_channel_version");
    hello.product_name = read_required_u16_string(payload, offset, "product_name");
    hello.product_version = read_required_u16_string(payload, offset, "product_version");
    hello.product_build_version = read_required_u16_string(payload, offset, "product_build_version");
    hello.model = read_required_u16_string(payload, offset, "model");

    if (payload.size() - offset < 4) {
        throw std::invalid_argument("ids_control: truncated pairing_protocol_version");
    }
    hello.pairing_protocol_version = read_be32(payload.data() + offset);
    offset += 4;

    std::array<bool, 6> seen{};
    while (offset < payload.size()) {
        if (payload.size() - offset < 3) {
            throw std::invalid_argument("ids_control: truncated TLV header in Hello");
        }
        const std::uint8_t tlv_id = payload[offset];
        const std::size_t tlv_len = read_be16(payload.data() + offset + 1);
        offset += 3;
        if (payload.size() - offset < tlv_len) {
            throw std::invalid_argument("ids_control: truncated TLV value in Hello");
        }
        const std::span<const std::uint8_t> val = payload.subspan(offset, tlv_len);
        offset += tlv_len;

        if (tlv_id > kTlvDeviceUniqueId || seen[tlv_id]) {
            continue;
        }
        switch (tlv_id) {
            case kTlvMinCompat:
                if (val.size() != 4) {
                    throw std::invalid_argument("ids_control: invalid TLV 0 length");
                }
                hello.min_compatibility_version = read_be32(val.data());
                break;
            case kTlvMaxCompat:
                if (val.size() != 4) {
                    throw std::invalid_argument("ids_control: invalid TLV 1 length");
                }
                hello.max_compatibility_version = read_be32(val.data());
                break;
            case kTlvInstanceId:
                if (val.size() != 16) {
                    throw std::invalid_argument("ids_control: invalid TLV 2 length");
                }
                std::copy_n(val.data(), 16, hello.instance_id.data());
                break;
            case kTlvCapabilityFlags:
                if (val.size() != 8) {
                    throw std::invalid_argument("ids_control: invalid TLV 3 length");
                }
                hello.capability_flags = read_be64(val.data());
                break;
            case kTlvServiceMinCompat:
                if (val.size() != 2) {
                    throw std::invalid_argument("ids_control: invalid TLV 4 length");
                }
                hello.service_min_compatibility_version = read_be16(val.data());
                break;
            case kTlvDeviceUniqueId:
                if (val.size() != 16) {
                    throw std::invalid_argument("ids_control: invalid TLV 5 length");
                }
                std::copy_n(val.data(), 16, hello.device_unique_id.data());
                break;
            default:
                break;
        }
        seen[tlv_id] = true;
    }

    if (!std::all_of(seen.begin(), seen.end(), [](bool present) { return present; })) {
        throw std::invalid_argument("ids_control: missing required Hello TLVs");
    }
    return hello;
}

std::vector<std::uint8_t> encode_ids_control_direct_msg_info(const IdsControlDirectMsgInfo& info) {
    std::vector<std::uint8_t> payload;
    payload.reserve(kDirectMsgInfoPayloadBytes);
    payload.push_back(kIdsControlDirectMsgInfo);
    payload.push_back(info.version);
    payload.insert(payload.end(), 7, 0x00);
    write_be64(payload, info.features);
    return wrap_outer_frame(payload);
}

IdsControlDirectMsgInfo decode_ids_control_direct_msg_info(std::span<const std::uint8_t> frame) {
    const std::span<const std::uint8_t> payload = unwrap_outer_frame(frame);
    if (payload.size() < 2 || payload[0] != kIdsControlDirectMsgInfo) {
        throw std::invalid_argument("ids_control: invalid DirectMsgInfo frame");
    }
    IdsControlDirectMsgInfo info;
    info.version = payload[1];
    info.features = 0;
    const std::size_t end = std::min<std::size_t>(payload.size(), kDirectMsgInfoPayloadBytes);
    for (std::size_t i = 9; i < end; ++i) {
        info.features = (info.features << 8) | static_cast<std::uint64_t>(payload[i]);
    }
    return info;
}

std::vector<std::uint8_t> encode_ids_control_setup(const IdsControlSetup& setup) {
    if (setup.type != kIdsControlSetup && setup.type != kIdsControlDirectSetup) {
        throw std::invalid_argument("ids_control: invalid Setup command type");
    }
    validate_common_setup_fields(setup.protocol, setup.remote_guid, setup.for_local_guid,
                                 setup.account, setup.service, setup.name);
    if (setup.type == kIdsControlDirectSetup && setup.direct_flags.size() != kDirectFlagsLength) {
        throw std::invalid_argument("ids_control: DirectSetup requires 8-byte direct_flags");
    }
    if (setup.type == kIdsControlSetup && !setup.direct_flags.empty()) {
        throw std::invalid_argument("ids_control: Setup must not contain direct_flags");
    }

    std::vector<std::uint8_t> payload;
    payload.reserve(kSetupHeaderBytes + setup.remote_guid.size() + setup.for_local_guid.size() +
                    setup.account.size() + setup.service.size() + setup.name.size() +
                    setup.direct_flags.size());
    payload.push_back(setup.type);
    payload.push_back(setup.protocol);
    write_be16(payload, setup.local_port);
    write_be16(payload, setup.remote_port);
    write_be16(payload, static_cast<std::uint16_t>(setup.remote_guid.size()));
    write_be16(payload, static_cast<std::uint16_t>(setup.for_local_guid.size()));
    write_be16(payload, static_cast<std::uint16_t>(setup.account.size()));
    write_be16(payload, static_cast<std::uint16_t>(setup.service.size()));
    write_be16(payload, static_cast<std::uint16_t>(setup.name.size()));

    payload.insert(payload.end(), setup.remote_guid.begin(), setup.remote_guid.end());
    payload.insert(payload.end(), setup.for_local_guid.begin(), setup.for_local_guid.end());
    payload.insert(payload.end(), setup.account.begin(), setup.account.end());
    payload.insert(payload.end(), setup.service.begin(), setup.service.end());
    payload.insert(payload.end(), setup.name.begin(), setup.name.end());
    payload.insert(payload.end(), setup.direct_flags.begin(), setup.direct_flags.end());

    return wrap_outer_frame(payload);
}

IdsControlSetup decode_ids_control_setup(std::span<const std::uint8_t> frame) {
    const std::span<const std::uint8_t> payload = unwrap_outer_frame(frame);
    if (payload.size() < kSetupHeaderBytes) {
        throw std::invalid_argument("ids_control: Setup frame truncated");
    }

    IdsControlSetup setup;
    setup.type = payload[0];
    setup.protocol = payload[1];
    if (setup.type != kIdsControlSetup && setup.type != kIdsControlDirectSetup) {
        throw std::invalid_argument("ids_control: invalid Setup command type");
    }
    validate_protocol(setup.protocol);

    setup.local_port = read_be16(payload.data() + 2);
    setup.remote_port = read_be16(payload.data() + 4);
    const std::size_t len_remote_guid = read_be16(payload.data() + 6);
    const std::size_t len_for_local_guid = read_be16(payload.data() + 8);
    const std::size_t len_account = read_be16(payload.data() + 10);
    const std::size_t len_service = read_be16(payload.data() + 12);
    const std::size_t len_name = read_be16(payload.data() + 14);

    const std::size_t expected_flags_len =
        (setup.type == kIdsControlDirectSetup) ? kDirectFlagsLength : 0;
    const std::size_t expected_body = len_remote_guid + len_for_local_guid + len_account +
                                      len_service + len_name + expected_flags_len;
    if (payload.size() - kSetupHeaderBytes != expected_body) {
        throw std::invalid_argument("ids_control: Setup payload length mismatch");
    }

    std::size_t offset = kSetupHeaderBytes;
    setup.remote_guid = slice_string(payload, offset, len_remote_guid);
    setup.for_local_guid = slice_string(payload, offset, len_for_local_guid);
    setup.account = slice_string(payload, offset, len_account);
    setup.service = slice_string(payload, offset, len_service);
    setup.name = slice_string(payload, offset, len_name);
    if (expected_flags_len > 0) {
        setup.direct_flags.assign(payload.begin() + static_cast<std::ptrdiff_t>(offset), payload.end());
    }

    validate_common_setup_fields(setup.protocol, setup.remote_guid, setup.for_local_guid,
                                 setup.account, setup.service, setup.name);
    return setup;
}

std::vector<std::uint8_t> encode_ids_control_encrypted_setup(const IdsControlEncryptedSetup& setup) {
    validate_common_setup_fields(setup.protocol, setup.remote_guid, setup.for_local_guid,
                                 setup.account, setup.service, setup.name);

    std::vector<std::uint8_t> payload;
    payload.reserve(kEncryptedSetupHeaderBytes + setup.remote_guid.size() +
                    setup.for_local_guid.size() + setup.account.size() + setup.service.size() +
                    setup.name.size() + kIdsContributionLength);
    payload.push_back(kIdsControlEncryptedSetup);
    payload.push_back(setup.protocol);
    write_be16(payload, setup.local_port);
    write_be16(payload, setup.remote_port);
    write_be16(payload, static_cast<std::uint16_t>(setup.remote_guid.size()));
    write_be16(payload, static_cast<std::uint16_t>(setup.for_local_guid.size()));
    write_be16(payload, static_cast<std::uint16_t>(setup.account.size()));
    write_be16(payload, static_cast<std::uint16_t>(setup.service.size()));
    write_be16(payload, static_cast<std::uint16_t>(setup.name.size()));
    write_be32(payload, setup.ssrc);
    write_be16(payload, setup.start_sequence);
    write_be16(payload, static_cast<std::uint16_t>(kIdsContributionLength));

    payload.insert(payload.end(), setup.remote_guid.begin(), setup.remote_guid.end());
    payload.insert(payload.end(), setup.for_local_guid.begin(), setup.for_local_guid.end());
    payload.insert(payload.end(), setup.account.begin(), setup.account.end());
    payload.insert(payload.end(), setup.service.begin(), setup.service.end());
    payload.insert(payload.end(), setup.name.begin(), setup.name.end());
    payload.insert(payload.end(), setup.key_material.begin(), setup.key_material.end());

    return wrap_outer_frame(payload);
}

IdsControlEncryptedSetup decode_ids_control_encrypted_setup(std::span<const std::uint8_t> frame) {
    const std::span<const std::uint8_t> payload = unwrap_outer_frame(frame);
    if (payload.size() < kEncryptedSetupHeaderBytes || payload[0] != kIdsControlEncryptedSetup) {
        throw std::invalid_argument("ids_control: invalid EncryptedSetup frame");
    }

    IdsControlEncryptedSetup setup;
    setup.protocol = payload[1];
    validate_protocol(setup.protocol);

    setup.local_port = read_be16(payload.data() + 2);
    setup.remote_port = read_be16(payload.data() + 4);
    const std::size_t len_remote_guid = read_be16(payload.data() + 6);
    const std::size_t len_for_local_guid = read_be16(payload.data() + 8);
    const std::size_t len_account = read_be16(payload.data() + 10);
    const std::size_t len_service = read_be16(payload.data() + 12);
    const std::size_t len_name = read_be16(payload.data() + 14);
    setup.ssrc = read_be32(payload.data() + 16);
    setup.start_sequence = read_be16(payload.data() + 20);
    const std::size_t key_length = read_be16(payload.data() + 22);
    if (key_length != kIdsContributionLength) {
        throw std::invalid_argument("ids_control: invalid EncryptedSetup key length");
    }

    const std::size_t expected_body = len_remote_guid + len_for_local_guid + len_account +
                                      len_service + len_name + kIdsContributionLength;
    if (payload.size() - kEncryptedSetupHeaderBytes != expected_body) {
        throw std::invalid_argument("ids_control: EncryptedSetup payload length mismatch");
    }

    std::size_t offset = kEncryptedSetupHeaderBytes;
    setup.remote_guid = slice_string(payload, offset, len_remote_guid);
    setup.for_local_guid = slice_string(payload, offset, len_for_local_guid);
    setup.account = slice_string(payload, offset, len_account);
    setup.service = slice_string(payload, offset, len_service);
    setup.name = slice_string(payload, offset, len_name);
    std::copy_n(payload.data() + offset, kIdsContributionLength, setup.key_material.data());

    validate_common_setup_fields(setup.protocol, setup.remote_guid, setup.for_local_guid,
                                 setup.account, setup.service, setup.name);
    return setup;
}

std::array<std::uint8_t, kIdsContributionLength> mix_ids_contributions(
    std::span<const std::uint8_t, kIdsContributionLength> local,
    std::span<const std::uint8_t, kIdsContributionLength> remote) {
    std::array<std::uint8_t, kIdsContributionLength> mixed{};
    for (std::size_t i = 0; i < kIdsContributionLength; ++i) {
        mixed[i] = static_cast<std::uint8_t>(local[i] ^ remote[i]);
    }
    return mixed;
}

std::vector<std::vector<std::uint8_t>> IdsControlFrameSplitter::push(std::span<const std::uint8_t> bytes) {
    if (bytes.size() > kSplitterMaxBuffer || buffer_.size() > kSplitterMaxBuffer - bytes.size()) {
        buffer_.clear();
        throw std::invalid_argument("ids_control: control channel buffer limit exceeded");
    }
    buffer_.insert(buffer_.end(), bytes.begin(), bytes.end());

    std::vector<std::vector<std::uint8_t>> frames;
    std::size_t consumed = 0;
    while (buffer_.size() - consumed >= kOuterLenBytes) {
        const std::size_t body_len = read_be16(buffer_.data() + consumed);
        const std::size_t frame_len = kOuterLenBytes + body_len;
        if (buffer_.size() - consumed < frame_len) {
            break;
        }
        frames.emplace_back(buffer_.begin() + static_cast<std::ptrdiff_t>(consumed),
                            buffer_.begin() + static_cast<std::ptrdiff_t>(consumed + frame_len));
        consumed += frame_len;
    }
    if (consumed > 0) {
        buffer_.erase(buffer_.begin(), buffer_.begin() + static_cast<std::ptrdiff_t>(consumed));
    }
    return frames;
}

}  // namespace aw
