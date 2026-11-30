#pragma once

#include "aw/ike_keys.hpp"

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace aw {
using IkeAuthDigest = std::array<std::uint8_t, 64>;
// IKE_INTERMEDIATE transcript PRF. Accepts the plaintext payload chain, not
// ciphertext or the received fragment header. Returned digest is sensitive.
[[nodiscard]] IkeAuthDigest ike_intermediate_auth(
    const IkeSaKeys::Spi& initiator_spi, const IkeSaKeys::Spi& responder_spi,
    std::span<const std::uint8_t, 64> sk_p, bool responder,
    std::uint8_t first_payload, std::span<const std::uint8_t> plaintext);
// IKEv2 NULL AUTH: prf(prf(SK_p, "Key Pad for IKEv2"), signed_octets).
// Every part is concatenated exactly in the given order; callers own outputs.
[[nodiscard]] IkeAuthDigest ike_null_auth(
    std::span<const std::uint8_t, 64> sk_p,
    std::span<const std::span<const std::uint8_t>> signed_parts);
// Validate the claimed responder ID and exact 64-byte IKE NULL AUTH before
// accepting a control PIN challenge. The response is already AES-GCM-opened.
// NULL AUTH proves transcript/key consistency, NOT device identity or PIN
// ownership. Peer identity requires the separate PIN-authenticated exchange.
void verify_watch_control_auth(
    std::uint8_t first_payload, std::span<const std::uint8_t> plaintext,
    std::span<const std::uint8_t, 64> sk_pr,
    std::span<const std::uint8_t> responder_sa_packet,
    std::span<const std::uint8_t, 32> initiator_nonce,
    std::span<const std::uint8_t, 64> initiator_intermediate_auth,
    std::span<const std::uint8_t, 64> responder_intermediate_auth);
}  // namespace aw
