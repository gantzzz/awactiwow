#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace aw {

// NanoRegistry Class D, type 3. The phone tells the watch which pairing mode
// is now legal. This codec does not send the frame and does not unpair.
inline constexpr std::string_view kRegistryClassDService = "com.apple.private.alloy.bluetoothregistry";
inline constexpr std::uint16_t kRegistryPairingModeType = 3;
inline constexpr int kRegistryPhoneProtocolMax = 26;
inline constexpr int kRegistryPhoneProtocolMin = 25;
inline constexpr int kRegistryWatchProtocol = 26;

enum class RegistryPairingMode : int {
    invalid = 0,
    check = 1,
    update = 2,
    configure = 3,
    normal = 4,
    alt_account = 5,
};

struct PairingModeRequest {
    RegistryPairingMode mode = RegistryPairingMode::invalid;
    std::optional<int> phone_protocol_max;
    std::optional<int> watch_protocol;
    std::optional<int> phone_protocol_min;
};

struct PairingModeResponse {
    bool success = false;
};

[[nodiscard]] PairingModeRequest pairing_mode_ios26_6(RegistryPairingMode mode);

// iOS 26.6 PairingMode request carrying the runtime Watch pairing version
// observed in the IDS control Hello (reference modernIos26_6).
[[nodiscard]] PairingModeRequest pairing_mode_runtime(RegistryPairingMode mode, int watch_pairing_version);
[[nodiscard]] std::vector<std::uint8_t> encode_pairing_mode_request(const PairingModeRequest& request);
[[nodiscard]] PairingModeRequest decode_pairing_mode_request(std::span<const std::uint8_t> payload);
[[nodiscard]] std::vector<std::uint8_t> encode_pairing_mode_response(PairingModeResponse response);
[[nodiscard]] PairingModeResponse decode_pairing_mode_response(std::span<const std::uint8_t> payload);

}  // namespace aw
