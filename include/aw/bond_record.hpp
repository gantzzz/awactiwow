#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace aw {

// Versioned plaintext bond record. Callers encrypt it before persistence.
// The layout matches the recovered AWB1 record: magic, version, three typed
// addresses, LTK, local IRK, peer IRK, key size. Total length is 75 bytes.
struct BondRecord {
    static constexpr std::size_t serialized_length = 75;
    std::uint8_t local_address_type = 0;
    std::array<std::uint8_t, 6> local_address{};
    std::uint8_t peer_connection_address_type = 0;
    std::array<std::uint8_t, 6> peer_connection_address{};
    std::uint8_t peer_identity_address_type = 0;
    std::array<std::uint8_t, 6> peer_identity_address{};
    std::array<std::uint8_t, 16> long_term_key{};
    std::array<std::uint8_t, 16> local_identity_resolving_key{};
    std::array<std::uint8_t, 16> peer_identity_resolving_key{};
    std::uint8_t encryption_key_size = 16;

    [[nodiscard]] std::vector<std::uint8_t> encode() const;
    [[nodiscard]] static BondRecord decode(std::span<const std::uint8_t> serialized);
    [[nodiscard]] static std::string peer_identity_address_text(std::span<const std::uint8_t> serialized);
};

}  // namespace aw
