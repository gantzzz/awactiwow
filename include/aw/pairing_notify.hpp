#pragma once

#include "aw/inner_addresses.hpp"
#include "aw/relay_pairing.hpp"
#include "aw/smp_p256.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace aw {

inline constexpr std::uint16_t kNotifyBluetoothOob = 0xc547;
inline constexpr std::uint16_t kNotifyClassDKeys = 0xc548;
inline constexpr std::uint16_t kNotifyClassCKeys = 0xc549;
inline constexpr std::uint16_t kNotifyDeviceIdentity = 0xc4af;
inline constexpr std::uint16_t kNotifyTerminusVersion = 0xbdda;
inline constexpr std::uint16_t kNotifyDeviceName = 0xbddb;
inline constexpr std::uint16_t kNotifyBuildVersion = 0xbddc;
inline constexpr std::uint16_t kNotifyDeviceType = 0xbdde;
inline constexpr std::uint16_t kNotifyIdsDeviceId = 0xbddf;
inline constexpr std::uint16_t kNotifyInitiatorClassD = 0xc671;
inline constexpr std::uint16_t kNotifyResponderClassD = 0xc672;
inline constexpr std::uint16_t kNotifyInitiatorClassC = 0xc67b;
inline constexpr std::uint16_t kNotifyResponderClassC = 0xc67c;
inline constexpr std::uint16_t kNotifyAlwaysOnWifi = 0xc8c9;
inline constexpr std::uint16_t kNotifyLocalFlags = 0xbddd;
inline constexpr std::uint16_t kNotifyKeysAfterFirstUnlock = 0xbe3d;
inline constexpr std::uint16_t kNotifyLocalPrelude = 0xbdd9;
inline constexpr std::uint16_t kNotifyLinkDirectorMessage = 0xc60e;
inline constexpr std::uint16_t kTerminusProtocolVersion = 24;
inline constexpr std::uint32_t kPairingNotifiesMessageId = 5;

struct PairingNotify {
    std::uint16_t type = 0;
    std::vector<std::uint8_t> data;
};

// Fields safe to log. Key and OOB bytes are not included.
struct PeerPairingSummary {
    int protocol_version = 0;
    std::string device_name;
    std::string build_version;
    int device_type = 0;
    bool always_on_wifi = false;
    bool has_ids_device_id = false;
    std::vector<std::uint16_t> types;
    std::vector<std::size_t> lengths;
};

struct DecodedPairingNotifies {
    PeerPairingSummary summary;
    std::vector<std::uint8_t> bluetooth_oob;
    std::vector<std::uint8_t> class_d_keys;
    std::vector<std::uint8_t> class_c_keys;
    std::vector<std::uint8_t> identity;
};

// Local companion batch: OOB, Class D/C, identity, profile, then four
// inner addresses. The plaintext is an IKE notify chain (payload type 41).
class LocalPairingMaterial final {
public:
    [[nodiscard]] static std::unique_ptr<LocalPairingMaterial> generate();

    ~LocalPairingMaterial();
    LocalPairingMaterial(const LocalPairingMaterial&) = delete;
    LocalPairingMaterial& operator=(const LocalPairingMaterial&) = delete;

    [[nodiscard]] std::vector<std::uint8_t> notify_plaintext() const;
    // C547-only plaintext: the Bluetooth OOB notify resent before SMP.
    [[nodiscard]] std::vector<std::uint8_t> bluetooth_oob_plaintext() const;
    // Ordinary IKE_AUTH material: this companion's identity uuid (the C4AF
    // uuid), the identity X25519 private key that opens the responder key id,
    // and the Class D Ed25519 private key that signs the initiator AUTH.
    [[nodiscard]] std::array<std::uint8_t, 16> identity_uuid() const;
    [[nodiscard]] std::array<std::uint8_t, 32> identity_x25519_private() const;
    [[nodiscard]] std::array<std::uint8_t, 32> class_d_ed25519_private() const;
    // The Class C Ed25519 pair signs the initiator Class-C AUTH.
    [[nodiscard]] std::array<std::uint8_t, 32> class_c_ed25519_private() const;
    [[nodiscard]] std::vector<std::uint16_t> notify_types() const;
    [[nodiscard]] std::vector<std::size_t> notify_lengths() const;

    // Local companion profile fields, as sent in the batch and in the
    // post-connect metadata INFORMATIONAL.
    [[nodiscard]] std::string device_name_data() const;
    [[nodiscard]] std::string build_version_data() const;
    [[nodiscard]] std::uint8_t device_type() const;
    [[nodiscard]] bool always_on_wifi() const;
    [[nodiscard]] std::string ids_device_id_data() const;

    // LE Secure Connections handoff: the 16-byte OOB randomizer ('r') that was
    // sent in the batch, and the OOB key pair behind the sent confirmation.
    // The SMP public key must be this key; the pair moves out once.
    [[nodiscard]] std::array<std::uint8_t, 16> local_oob_randomizer() const;
    [[nodiscard]] smp_p256::KeyPair take_oob_key();

    // What a later session needs to look like the companion the Watch already
    // paired with. The pairing-only OOB material is deliberately not included.
    struct Snapshot {
        RelayPairingMaterial::Secrets relay;
        InnerAddresses addresses;
        std::string ids_device_id;
    };
    [[nodiscard]] Snapshot snapshot() const;
    [[nodiscard]] static std::unique_ptr<LocalPairingMaterial> restore(Snapshot snapshot);

private:
    struct State;
    explicit LocalPairingMaterial(std::unique_ptr<State> state);
    std::unique_ptr<State> state_;
};

[[nodiscard]] std::vector<std::uint8_t> encode_notify_payloads(std::span<const PairingNotify> notifies);
[[nodiscard]] std::vector<PairingNotify> decode_notify_payloads(
    std::uint8_t first_payload, std::span<const std::uint8_t> plaintext);
[[nodiscard]] DecodedPairingNotifies parse_peer_pairing_notifies(std::span<const PairingNotify> notifies);

}  // namespace aw
