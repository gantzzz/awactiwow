#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace aw {

// Payload codec for com.apple.private.alloy.pbbridge. The type lives in the
// IDS envelope, not in these bytes. Encoding a frame does not open a link
// or send anything to a watch.
inline constexpr std::string_view kPbBridgeService = "com.apple.private.alloy.pbbridge";
inline constexpr int kPbBridgePriority = 300;
inline constexpr std::uint32_t kPbBridgeBuddyFinished = 10;

enum class PbBridgeKind : std::uint16_t {
    proxy_activation = 2,
    began_activating = 3,
    activation_succeeded = 4,
    can_begin_activation = 11,
    activation_failed = 12,
    retry_activation = 15,
    prepare_initial_sync_response = 18,
    update_sync_progress = 19,
    language_status = 20,
    prepare_initial_sync = 21,
    language_and_locale = 25,
    nano_registry_normal = 36,
    computed_time_zone = 111,
};

// Type 2 uses primary always. secondary is present only for the phone-to-watch
// activation transfer. Type 3 with integer 10 is BuddyFinished; the same type
// with an empty payload is BeganActivating. number is a progress fraction or
// unused. text is a failure description or a time zone.
struct PbBridgeMessage {
    PbBridgeKind kind = PbBridgeKind::began_activating;
    std::vector<std::uint8_t> primary;
    std::vector<std::uint8_t> secondary;
    bool has_secondary = false;
    std::string text;
    double number = 0;
    std::uint32_t integer = 0;
    // Type 25 only: repeated field 1; the locale rides in text, the secure
    // archive in primary (field 3).
    std::vector<std::string> languages;
};

[[nodiscard]] bool pbbridge_is_response(PbBridgeKind kind);
[[nodiscard]] bool pbbridge_expects_response(PbBridgeKind kind);
[[nodiscard]] std::vector<std::uint8_t> encode_pbbridge(const PbBridgeMessage& message);
[[nodiscard]] PbBridgeMessage decode_pbbridge(PbBridgeKind kind, std::span<const std::uint8_t> payload);

}  // namespace aw
