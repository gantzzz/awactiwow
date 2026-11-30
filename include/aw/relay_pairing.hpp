#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <vector>

namespace aw {

// Ephemeral companion identity and Class C/D public keys. C4AF is a 16-byte
// UUID followed by a raw X25519 public key. C548 and C549 are NRTLV type 1
// (Ed25519) then type 2 (X25519), 70 bytes each. Private keys stay inside
// this object and are wiped on destruction.
class RelayPairingMaterial final {
public:
    static constexpr std::size_t raw_key_length = 32;
    static constexpr std::size_t identity_payload_length = 48;
    static constexpr std::size_t public_keys_payload_length = 70;

    [[nodiscard]] static std::unique_ptr<RelayPairingMaterial> generate();

    ~RelayPairingMaterial();
    RelayPairingMaterial(const RelayPairingMaterial&) = delete;
    RelayPairingMaterial& operator=(const RelayPairingMaterial&) = delete;

    [[nodiscard]] std::vector<std::uint8_t> identity_payload() const;
    [[nodiscard]] std::vector<std::uint8_t> class_d_public_keys() const;
    [[nodiscard]] std::vector<std::uint8_t> class_c_public_keys() const;

    // Ordinary IKE_AUTH material. The identity X25519 pair opens the
    // responder key id; the Class D Ed25519 pair signs the initiator AUTH.
    [[nodiscard]] std::array<std::uint8_t, 16> uuid() const;
    [[nodiscard]] std::array<std::uint8_t, 32> identity_x25519_private() const;
    [[nodiscard]] std::array<std::uint8_t, 32> class_d_ed25519_private() const;
    // The Class C Ed25519 pair signs the initiator Class-C AUTH.
    [[nodiscard]] std::array<std::uint8_t, 32> class_c_ed25519_private() const;

    // Everything a later session needs to present the same companion identity
    // to a Watch that already knows it. Public keys are derived on restore.
    struct Secrets {
        std::array<std::uint8_t, 16> uuid{};
        std::array<std::uint8_t, 32> identity_x25519_private{};
        std::array<std::uint8_t, 32> class_d_ed25519_private{};
        std::array<std::uint8_t, 32> class_d_x25519_private{};
        std::array<std::uint8_t, 32> class_c_ed25519_private{};
        std::array<std::uint8_t, 32> class_c_x25519_private{};
    };
    [[nodiscard]] Secrets secrets() const;
    [[nodiscard]] static std::unique_ptr<RelayPairingMaterial> restore(const Secrets& secrets);

private:
    struct Keys;
    explicit RelayPairingMaterial(Keys keys);
    Keys* keys_;
};

}  // namespace aw
