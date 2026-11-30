#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace aw {

// The IDS message-protection identity exchange (reference IdsDeviceInfoExchange):
// bplist dictionaries on the idscredentials service. Each class (A, C, D) carries
// a P-256 signing key and an RSA-1280 encryption key combined into one DER public
// identity blob, the exact legacy SecMP profile the reference validates.
inline constexpr const char* kIdsCredentialsTopic = "com.apple.private.alloy.idscredentials";
inline constexpr std::uint64_t kIdsCredentialsRequestDeviceInfo = 11;
inline constexpr std::uint64_t kIdsCredentialsResponseDeviceInfo = 12;

struct IdsProtectionIdentity {
    // Public identity blobs in class order A, C, D.
    std::array<std::vector<std::uint8_t>, 3> public_identity;
    // Private keys in class order A, C, D (EC P-256 then RSA-1280 per class).
    std::array<std::string, 3> ec_private_pem;
    std::array<std::string, 3> rsa_private_pem;
};

// Loads the persistent identity trio from `path` (six PEM blocks: per class EC
// then RSA) or generates and stores a fresh one (0600). A missing or incomplete
// file is regenerated.
[[nodiscard]] IdsProtectionIdentity load_or_create_ids_protection_identity(const std::string& path);

// Combines a 65-byte uncompressed P-256 point and a PKCS#1 RSAPublicKey DER into
// the canonical tagged identity blob (two implicit context-tagged octet strings
// with two-byte size prefixes inside a DER sequence).
[[nodiscard]] std::vector<std::uint8_t> encode_ids_public_identity(
    std::span<const std::uint8_t> ec_point, std::span<const std::uint8_t> rsa_pkcs1_der);

class IdsDeviceInfoExchange {
  public:
    IdsDeviceInfoExchange(std::array<std::uint8_t, 16> local_identifier,
                          const IdsProtectionIdentity& identity);

    // Command 11 request to the watch; empty when already started.
    [[nodiscard]] std::vector<std::uint8_t> begin();

    // Consumes one idscredentials payload; returns the command 12 reply when
    // the watch asked for device info.
    [[nodiscard]] std::optional<std::vector<std::uint8_t>> accept(
        std::span<const std::uint8_t> payload);

    [[nodiscard]] bool peer_info_received() const noexcept { return peer_info_received_; }

  private:
    std::array<std::uint8_t, 16> local_identifier_;
    const IdsProtectionIdentity* identity_;
    std::string request_id_;
    std::size_t watch_requests_ = 0;
    bool started_ = false;
    bool peer_info_received_ = false;
};

}  // namespace aw
