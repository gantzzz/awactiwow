#pragma once

#include "aw/ike.hpp"
#include "aw/ike_keys.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace aw {

struct IkeProtectedFragment {
    std::uint16_t number = 0;
    std::uint16_t total = 0;
};

struct IkeProtectedPacket {
    std::uint8_t next_payload = 0;
    std::uint8_t first_inner_payload = 0;
    bool fragmented = false;
    std::uint8_t critical = 0;
    std::uint8_t exchange_type = 0;
    std::uint8_t flags = 0;
    std::uint32_t message_id = 0;
    IkeProtectedFragment fragment{};
    std::array<std::uint8_t, 8> iv{};
    // Authenticated, unpadded plaintext. Caller owns wiping this buffer.
    std::vector<std::uint8_t> plaintext;
};

// SK/SKF codec for Apple-style IKEv2 protected payloads.
// The caller must supply a unique 8-byte explicit IV for every encryption.
// Reusing an IV with the same 36-byte SK_e* material is dangerous and can
// compromise confidentiality and integrity.
[[nodiscard]] std::vector<std::uint8_t> encrypt_ike_protected_packet(
    std::span<const std::uint8_t, 8> initiator_spi,
    std::span<const std::uint8_t, 8> responder_spi,
    std::span<const std::uint8_t, 36> encryption_key_material,
    std::uint8_t exchange_type,
    std::uint8_t flags,
    std::uint32_t message_id,
    std::uint8_t first_inner_payload,
    std::span<const std::uint8_t> plaintext,
    std::span<const std::uint8_t, 8> explicit_iv,
    bool fragmented = false,
    std::uint16_t fragment_number = 0,
    std::uint16_t fragment_total = 0);

[[nodiscard]] IkeProtectedPacket decrypt_ike_protected_packet(
    std::span<const std::uint8_t> packet,
    std::span<const std::uint8_t, 8> initiator_spi,
    std::span<const std::uint8_t, 8> responder_spi,
    std::span<const std::uint8_t, 36> encryption_key_material,
    std::uint8_t expected_flags,
    std::uint8_t expected_exchange_type,
    std::uint32_t expected_message_id);

}  // namespace aw
