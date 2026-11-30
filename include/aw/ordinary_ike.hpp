#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace aw {

// Ordinary Class-D IKE_SA_INIT. The proposal, notify order and lengths are
// fixed by the watch. This does not derive keys or open a child SA.
inline constexpr std::uint8_t kOrdinaryCapabilityChildless = 1;
inline constexpr std::uint8_t kOrdinaryCapabilityUsePpk = 1U << 1U;

struct OrdinarySaInit {
    std::array<std::uint8_t, 8> initiator_spi{};
    std::array<std::uint8_t, 8> responder_spi{};
    std::array<std::uint8_t, 32> nonce{};
    std::array<std::uint8_t, 56> public_key{};
    std::uint8_t capability_flags = 0;
};

[[nodiscard]] std::vector<std::uint8_t> encode_ordinary_sa_init_request(
    std::span<const std::uint8_t, 8> initiator_spi, std::span<const std::uint8_t, 32> nonce,
    std::span<const std::uint8_t, 56> public_key);

[[nodiscard]] std::vector<std::uint8_t> encode_ordinary_sa_init_response(
    std::span<const std::uint8_t, 8> initiator_spi, std::span<const std::uint8_t, 8> responder_spi,
    std::span<const std::uint8_t, 32> nonce, std::span<const std::uint8_t, 56> public_key);

[[nodiscard]] OrdinarySaInit parse_ordinary_sa_init_request(std::span<const std::uint8_t> packet);

[[nodiscard]] OrdinarySaInit parse_ordinary_sa_init_response(
    std::span<const std::uint8_t> packet, std::span<const std::uint8_t, 8> expected_initiator_spi);

// Cleartext KE payload for the ordinary ML-KEM-768 IKE_INTERMEDIATE exchange.
// Accepts the 1184-byte public key or the 1088-byte ciphertext.
[[nodiscard]] std::vector<std::uint8_t> encode_ordinary_mlkem768_ke(std::span<const std::uint8_t> key_exchange);
[[nodiscard]] std::vector<std::uint8_t> parse_ordinary_mlkem768_ke(std::span<const std::uint8_t> payload,
                                                                  std::size_t expected_length);

// Cleartext IKE_AUTH request chain. IDi is the 148-byte encrypted Key ID body
// and AUTH is the 76-byte Ed25519 body. The caller still has to sign and seal.
[[nodiscard]] std::vector<std::uint8_t> encode_ordinary_ike_auth_request(
    std::span<const std::uint8_t> identity_body, std::span<const std::uint8_t> auth_body,
    std::span<const std::uint8_t, 4> child_spi, bool class_c);

[[nodiscard]] std::array<std::uint8_t, 4> parse_ordinary_ike_auth_request(
    std::span<const std::uint8_t> plaintext, std::span<const std::uint8_t> identity_body,
    std::span<const std::uint8_t> auth_body, bool class_c);

// Cleartext IKE_AUTH response. IDr is the 148-byte encrypted Key ID body. The
// CFG reply uses the Class D or Class C pair; the private notifies carry both.
struct OrdinaryResponderProfile {
    std::string_view device_name;
    std::string_view build_version;
    std::string_view local_prelude;
    std::span<const std::uint8_t> ids_device_id;
    std::uint8_t device_type = 0;
    bool keys_after_first_unlock = false;
    bool always_on_wifi = false;
    std::array<std::uint8_t, 16> initiator_class_d{};
    std::array<std::uint8_t, 16> responder_class_d{};
    std::array<std::uint8_t, 16> initiator_class_c{};
    std::array<std::uint8_t, 16> responder_class_c{};
};

[[nodiscard]] std::vector<std::uint8_t> encode_ordinary_ike_auth_response(
    std::span<const std::uint8_t> identity_body, std::span<const std::uint8_t> auth_body,
    std::span<const std::uint8_t, 4> child_spi, const OrdinaryResponderProfile& profile, bool class_c);

[[nodiscard]] std::array<std::uint8_t, 4> parse_ordinary_ike_auth_response(
    std::span<const std::uint8_t> plaintext, std::span<const std::uint8_t> identity_body,
    std::span<const std::uint8_t> auth_body, const OrdinaryResponderProfile& profile, bool class_c);

// Post-connect metadata INFORMATIONAL plaintext (initiator side): version,
// device name, build, type, unlock flag, local flags, wifi flag, local
// prelude and the optional IDS device id, as an IKE notify chain.
[[nodiscard]] std::vector<std::uint8_t> encode_ordinary_metadata_plaintext(const OrdinaryResponderProfile& profile);

// Class-C unlock INFORMATIONAL plaintext: a single 0xbe3d notify.
[[nodiscard]] std::vector<std::uint8_t> encode_class_c_unlock_plaintext(bool unlocked);

// Link Director announcement INFORMATIONAL plaintext: a single 0xc60e notify.
[[nodiscard]] std::vector<std::uint8_t> encode_link_director_plaintext(std::uint64_t identifier, int type);

[[nodiscard]] std::vector<std::uint8_t> encode_link_director_plaintext_with_value(
    std::uint64_t identifier, int type, std::span<const std::uint8_t> value);

// Log-safe observation of a post-connect INFORMATIONAL request body.
struct OrdinaryPostConnectObservation {
    bool has_unlock = false;
    bool unlocked = false;
    bool has_link_director = false;
    std::string link_director;  // Link Director description, no identifier/value bytes
    std::string notify_shape;   // "0xTYPE:length" list, no data bytes
};

[[nodiscard]] OrdinaryPostConnectObservation parse_ordinary_post_connect_plaintext(
    std::span<const std::uint8_t> plaintext);

// RFC 7427 signed octets: SA_INIT || opposite nonce || prf(SK_p, IDx body)
// || IntAuthI || IntAuthR || message id. Pass empty intermediate spans to omit them.
[[nodiscard]] std::vector<std::uint8_t> ordinary_ike_signed_octets(
    std::span<const std::uint8_t> sa_init_packet, std::span<const std::uint8_t, 32> opposite_nonce,
    std::span<const std::uint8_t, 64> prf_key, std::span<const std::uint8_t> identity_body,
    std::span<const std::uint8_t> initiator_intermediate_auth,
    std::span<const std::uint8_t> responder_intermediate_auth, std::uint32_t message_id);

[[nodiscard]] std::array<std::uint8_t, 64> sign_ordinary_ed25519(
    std::span<const std::uint8_t, 32> private_key, std::span<const std::uint8_t> signed_octets);
[[nodiscard]] bool verify_ordinary_ed25519(std::span<const std::uint8_t, 32> public_key,
                                           std::span<const std::uint8_t> signed_octets,
                                           std::span<const std::uint8_t, 64> signature);
[[nodiscard]] std::vector<std::uint8_t> encode_ordinary_ed25519_auth_body(
    std::span<const std::uint8_t, 64> signature);

// The 47-byte IDi/IDr service identifier body: tag byte 11, three reserved
// bytes, then "com.apple.networkrelay.companionlink.classC" or ".classD".
[[nodiscard]] std::vector<std::uint8_t> ordinary_service_identifier(bool class_c);

}  // namespace aw
