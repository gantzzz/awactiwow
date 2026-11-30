#include "aw/nr_link_prelude.hpp"

#include "aw/framing.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/crypto.h>

namespace aw {
namespace {

constexpr std::array<std::uint8_t, 8> kTerminusMagic = {'T', 'E', 'R', 'M', 'I', 'N', 'U', 'S'};
constexpr std::size_t kPreludeHeaderLength = 12;
constexpr std::size_t kPreludeChecksumLength = 2;
constexpr std::size_t kPreludeMinLength = kPreludeHeaderLength + kPreludeChecksumLength;
constexpr std::size_t kPreludeStandardTlvLength = 24;
constexpr std::uint8_t kTlvTypeUuid = 4;
constexpr std::uint8_t kTlvTypeFlags = 5;

[[nodiscard]] std::uint16_t read_u16_be(std::span<const std::uint8_t> src) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(src[0]) << 8) |
                                      static_cast<std::uint16_t>(src[1]));
}

void write_u16_be(std::uint8_t* dst, std::uint16_t value) noexcept {
    dst[0] = static_cast<std::uint8_t>((value >> 8) & 0xffu);
    dst[1] = static_cast<std::uint8_t>(value & 0xffu);
}

[[nodiscard]] std::optional<NrLinkPairingState> state_from_byte(std::uint8_t raw) noexcept {
    switch (raw) {
    case 0:
        return NrLinkPairingState::invalid;
    case 10:
        return NrLinkPairingState::pair_with_oob_key;
    case 11:
        return NrLinkPairingState::pair_with_ids_keys;
    case 12:
        return NrLinkPairingState::pair_with_oob_key_or_ids_keys;
    case 13:
        return NrLinkPairingState::modern_pairing_key_confirmation;
    case 20:
        return NrLinkPairingState::has_completed_pairing;
    default:
        return std::nullopt;
    }
}

[[nodiscard]] std::optional<std::size_t> state_index(NrLinkPairingState state) noexcept {
    switch (state) {
    case NrLinkPairingState::invalid:
        return 0;
    case NrLinkPairingState::pair_with_oob_key:
        return 1;
    case NrLinkPairingState::pair_with_ids_keys:
        return 2;
    case NrLinkPairingState::pair_with_oob_key_or_ids_keys:
        return 3;
    case NrLinkPairingState::modern_pairing_key_confirmation:
        return 4;
    case NrLinkPairingState::has_completed_pairing:
        return 5;
    }
    return std::nullopt;
}

[[nodiscard]] std::optional<NrLinkPairingState> try_reconcile_states(
    NrLinkPairingState local, NrLinkPairingState remote) noexcept {
    const auto row = state_index(local);
    const auto col = state_index(remote);
    if (!row.has_value() || !col.has_value()) {
        return std::nullopt;
    }

    using S = NrLinkPairingState;
    static constexpr std::array<std::array<std::optional<S>, 6>, 6> kReconcileTable = {{
        // local \ remote: 0, 10, 11, 12, 13, 20
        {{S::invalid, std::nullopt, S::invalid, S::invalid, std::nullopt, S::invalid}},
        {{std::nullopt, S::pair_with_oob_key, std::nullopt, S::pair_with_oob_key, std::nullopt, std::nullopt}},
        {{std::nullopt, std::nullopt, S::pair_with_ids_keys, S::pair_with_ids_keys, std::nullopt, S::pair_with_ids_keys}},
        {{std::nullopt, S::pair_with_oob_key, S::pair_with_ids_keys, S::pair_with_oob_key_or_ids_keys, std::nullopt, S::pair_with_oob_key_or_ids_keys}},
        {{std::nullopt, std::nullopt, S::pair_with_ids_keys, S::pair_with_oob_key_or_ids_keys, S::modern_pairing_key_confirmation, S::modern_pairing_key_confirmation}},
        {{std::nullopt, std::nullopt, S::pair_with_ids_keys, S::pair_with_oob_key_or_ids_keys, std::nullopt, S::has_completed_pairing}},
    }};

    return kReconcileTable[*row][*col];
}

[[nodiscard]] std::string base64_encode_rfc4648(std::span<const std::uint8_t> bytes) {
    static constexpr char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((bytes.size() + 2) / 3) * 4);
    for (std::size_t i = 0; i < bytes.size(); i += 3) {
        const std::uint32_t b0 = bytes[i];
        const bool has_b1 = (i + 1) < bytes.size();
        const bool has_b2 = (i + 2) < bytes.size();
        const std::uint32_t b1 = has_b1 ? bytes[i + 1] : 0;
        const std::uint32_t b2 = has_b2 ? bytes[i + 2] : 0;
        const std::uint32_t triple = (b0 << 16) | (b1 << 8) | b2;

        out.push_back(kAlphabet[(triple >> 18) & 0x3fu]);
        out.push_back(kAlphabet[(triple >> 12) & 0x3fu]);
        out.push_back(has_b1 ? kAlphabet[(triple >> 6) & 0x3fu] : '=');
        out.push_back(has_b2 ? kAlphabet[triple & 0x3fu] : '=');
    }
    return out;
}

}  // namespace

bool NrLinkPrelude::companion_apl() const noexcept {
    return (flags & kNrLinkPreludeFlagCompanionApl) != 0;
}

bool NrLinkPrelude::uses_tls() const noexcept {
    return (flags & kNrLinkPreludeFlagUsesTls) != 0;
}

std::vector<std::uint8_t> encode_nr_link_prelude(NrLinkPairingState state,
                                                 const NrLinkUuid& uuid,
                                                 std::uint16_t flags) {
    if (!state_index(state).has_value()) {
        throw std::invalid_argument("invalid NRLink pairing state");
    }

    std::vector<std::uint8_t> out(kNrLinkPreludeExactLength, 0);
    std::copy(kTerminusMagic.begin(), kTerminusMagic.end(), out.begin());
    out[8] = kNrLinkPreludeVersion;
    out[9] = static_cast<std::uint8_t>(state);
    write_u16_be(out.data() + 10, static_cast<std::uint16_t>(kPreludeStandardTlvLength));

    // TLV 1: UUID (type 4, len 16)
    out[12] = kTlvTypeUuid;
    write_u16_be(out.data() + 13, static_cast<std::uint16_t>(kNrLinkUuidLength));
    std::copy(uuid.begin(), uuid.end(), out.data() + 15);

    // TLV 2: flags (type 5, len 2)
    out[31] = kTlvTypeFlags;
    write_u16_be(out.data() + 32, 2);
    write_u16_be(out.data() + 34, flags);

    const std::uint16_t cksum = internet_checksum(
        std::span<const std::uint8_t>(out.data(), kNrLinkPreludeExactLength - kPreludeChecksumLength));
    write_u16_be(out.data() + kNrLinkPreludeExactLength - kPreludeChecksumLength, cksum);
    return out;
}

std::vector<std::uint8_t> encode_nr_link_prelude_fresh_modern(const NrLinkUuid& uuid,
                                                              bool companion_apl,
                                                              bool uses_tls) {
    const std::uint16_t flags =
        static_cast<std::uint16_t>((companion_apl ? kNrLinkPreludeFlagCompanionApl : 0) |
                                   (uses_tls ? kNrLinkPreludeFlagUsesTls : 0));
    return encode_nr_link_prelude(NrLinkPairingState::modern_pairing_key_confirmation, uuid, flags);
}

std::vector<std::uint8_t> encode_nr_link_prelude_paired_modern(const NrLinkUuid& uuid,
                                                               bool companion_apl,
                                                               bool uses_tls) {
    const std::uint16_t flags =
        static_cast<std::uint16_t>((companion_apl ? kNrLinkPreludeFlagCompanionApl : 0) |
                                   (uses_tls ? kNrLinkPreludeFlagUsesTls : 0));
    return encode_nr_link_prelude(NrLinkPairingState::has_completed_pairing, uuid, flags);
}

NrLinkPrelude parse_nr_link_prelude(std::span<const std::uint8_t> encoded) {
    if (encoded.size() < kPreludeMinLength) {
        throw std::invalid_argument("NRLink prelude shorter than minimum 14 bytes");
    }
    if (!std::equal(kTerminusMagic.begin(), kTerminusMagic.end(), encoded.begin())) {
        throw std::invalid_argument("NRLink prelude missing TERMINUS magic");
    }

    const std::uint8_t version = encoded[8];
    const auto parsed_state = state_from_byte(encoded[9]);
    if (!parsed_state.has_value()) {
        throw std::invalid_argument("NRLink prelude has invalid pairing state byte");
    }

    const std::size_t tlv_len = read_u16_be(encoded.subspan(10, 2));
    if (kPreludeHeaderLength + tlv_len + kPreludeChecksumLength != encoded.size()) {
        throw std::invalid_argument("NRLink prelude TLV length does not match buffer size");
    }

    const std::size_t body_len = encoded.size() - kPreludeChecksumLength;
    const std::uint16_t expected_cksum = internet_checksum(encoded.subspan(0, body_len));
    const std::uint16_t actual_cksum = read_u16_be(encoded.subspan(body_len, 2));
    if (expected_cksum != actual_cksum) {
        throw std::invalid_argument("NRLink prelude Internet checksum mismatch");
    }

    NrLinkPrelude prelude;
    prelude.version = version;
    prelude.state = *parsed_state;

    bool seen_uuid = false;
    bool seen_flags = false;
    std::size_t pos = kPreludeHeaderLength;
    while (pos < body_len) {
        if (body_len - pos < 3) {
            throw std::invalid_argument("NRLink prelude truncated TLV header");
        }
        const std::uint8_t type = encoded[pos];
        const std::size_t len = read_u16_be(encoded.subspan(pos + 1, 2));
        pos += 3;
        if (body_len - pos < len) {
            throw std::invalid_argument("NRLink prelude truncated TLV value");
        }
        const auto val = encoded.subspan(pos, len);
        pos += len;

        if (type == kTlvTypeUuid) {
            if (seen_uuid || len != kNrLinkUuidLength) {
                throw std::invalid_argument("NRLink prelude invalid or duplicate UUID TLV");
            }
            std::copy(val.begin(), val.end(), prelude.uuid.begin());
            seen_uuid = true;
        } else if (type == kTlvTypeFlags) {
            if (seen_flags || len != 2) {
                throw std::invalid_argument("NRLink prelude invalid or duplicate flags TLV");
            }
            prelude.flags = read_u16_be(val);
            seen_flags = true;
        }
    }

    if (!seen_uuid || !seen_flags) {
        throw std::invalid_argument("NRLink prelude missing required UUID or flags TLV");
    }
    return prelude;
}

RelayRole elect_nr_link_role(const NrLinkUuid& local_uuid, const NrLinkUuid& remote_uuid) {
    if (local_uuid == remote_uuid) {
        throw std::invalid_argument("NRLink role election requires distinct local and remote UUIDs");
    }
    return (local_uuid > remote_uuid) ? RelayRole::responder : RelayRole::initiator;
}

NrLinkPairingState reconcile_nr_link_states(NrLinkPairingState local, NrLinkPairingState remote) {
    const auto reconciled = try_reconcile_states(local, remote);
    if (!reconciled.has_value()) {
        throw std::invalid_argument("incompatible NRLink pairing states");
    }
    return *reconciled;
}

bool nr_link_states_bilaterally_compatible(NrLinkPairingState first, NrLinkPairingState second) {
    return try_reconcile_states(first, second).has_value() &&
           try_reconcile_states(second, first).has_value();
}

std::string joint_nr_link_uuid_hash(const NrLinkUuid& local_uuid, const NrLinkUuid& remote_uuid) {
    NrLinkUuid joint{};
    for (std::size_t i = 0; i < kNrLinkUuidLength; ++i) {
        joint[i] = static_cast<std::uint8_t>(local_uuid[i] ^ remote_uuid[i]);
    }
    for (std::size_t i = 0; i < 4; ++i) {
        joint[i] = static_cast<std::uint8_t>(joint[i] ^ joint[i + 4] ^ joint[i + 8] ^ joint[i + 12]);
    }
    std::string encoded = base64_encode_rfc4648(joint);
    OPENSSL_cleanse(joint.data(), joint.size());
    std::string prefix = encoded.substr(0, 6);
    OPENSSL_cleanse(encoded.data(), encoded.size());
    return prefix;
}

}  // namespace aw
