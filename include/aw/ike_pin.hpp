#pragma once

#include <cstdint>
#include <span>
#include <vector>

namespace aw {
// Inner IKE payload chain for selecting code pairing; seal it with the
// authenticated IKE control SA before transmission. This is NOT an IKE packet.
[[nodiscard]] std::vector<std::uint8_t> encode_pin_select_payload();
// Parse only bytes already authenticated and decrypted by the control SA.
// A caller must separately verify responder AUTH before accepting the result.
// Returned salt is sensitive; caller must wipe it after use.
[[nodiscard]] std::vector<std::uint8_t> parse_pin_salt_payload(
    std::uint8_t first_payload, std::span<const std::uint8_t> plaintext);
}  // namespace aw
