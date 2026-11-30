#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "aw/setup_cursor.hpp"

namespace aw {

// NRLinkBluetooth prelude wire layout (watchOS 26.6, exactly 38 bytes):
// "TERMINUS" magic, version byte, pairing-state byte, a length-prefixed TLV
// region (UUID type 4 and flags type 5), closed by the Internet
// one's-complement checksum. The parser tolerates additional well-formed
// TLVs; the UUID and flags fields are required.
inline constexpr std::size_t kNrLinkUuidLength = 16;
inline constexpr std::size_t kNrLinkPreludeExactLength = 38;
inline constexpr std::uint8_t kNrLinkPreludeVersion = 1;
inline constexpr std::uint16_t kNrLinkPreludeFlagCompanionApl = 1;
inline constexpr std::uint16_t kNrLinkPreludeFlagUsesTls = 1 << 1;

using NrLinkUuid = std::array<std::uint8_t, kNrLinkUuidLength>;

enum class NrLinkPairingState : std::uint8_t {
    invalid = 0,
    pair_with_oob_key = 10,
    pair_with_ids_keys = 11,
    pair_with_oob_key_or_ids_keys = 12,
    modern_pairing_key_confirmation = 13,
    has_completed_pairing = 20,
};

struct NrLinkPrelude {
    std::uint8_t version = 0;
    NrLinkPairingState state = NrLinkPairingState::invalid;
    std::uint16_t flags = 0;
    NrLinkUuid uuid{};
    [[nodiscard]] bool companion_apl() const noexcept;
    [[nodiscard]] bool uses_tls() const noexcept;
};

[[nodiscard]] std::vector<std::uint8_t> encode_nr_link_prelude(
    NrLinkPairingState state, const NrLinkUuid& uuid, std::uint16_t flags);
[[nodiscard]] std::vector<std::uint8_t> encode_nr_link_prelude_fresh_modern(
    const NrLinkUuid& uuid, bool companion_apl, bool uses_tls);
[[nodiscard]] std::vector<std::uint8_t> encode_nr_link_prelude_paired_modern(
    const NrLinkUuid& uuid, bool companion_apl, bool uses_tls);
[[nodiscard]] NrLinkPrelude parse_nr_link_prelude(std::span<const std::uint8_t> encoded);

// Role election and pairing-state reconciliation recovered from
// NRIKEv2RoleInitiator: the larger unsigned UUID takes the responder side.
[[nodiscard]] RelayRole elect_nr_link_role(
    const NrLinkUuid& local_uuid, const NrLinkUuid& remote_uuid);
[[nodiscard]] NrLinkPairingState reconcile_nr_link_states(
    NrLinkPairingState local, NrLinkPairingState remote);
[[nodiscard]] bool nr_link_states_bilaterally_compatible(
    NrLinkPairingState first, NrLinkPairingState second);
[[nodiscard]] std::string joint_nr_link_uuid_hash(
    const NrLinkUuid& local_uuid, const NrLinkUuid& remote_uuid);

}  // namespace aw
