#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace aw {

// Secure NSKeyedArchiver payload carried by PBBridge message 25 (reference
// LocalePreferencesArchiveCodec). The Watch decodes it under
// PBBridgeLocalePreferencesKey and admits property-list values only.
inline constexpr std::string_view kLocalePreferencesTopKey = "PBBridgeLocalePreferencesKey";
inline constexpr std::string_view kLocaleAppleLanguages = "AppleLanguages";
inline constexpr std::string_view kLocaleAppleLocale = "AppleLocale";

struct LocalePreferences {
    std::vector<std::string> languages;
    std::string locale;
    std::optional<std::string> temperature_unit;
    std::optional<bool> force_12_hour;
    std::optional<bool> force_24_hour;
    std::optional<std::vector<std::uint8_t>> archived_inflection;
};

// Creates the minimal modern Setup dictionary accepted by
// +[NSLocale setArchivedPreferences:]. Languages must be non-empty, unique
// strings; the locale must be a non-empty string.
[[nodiscard]] std::vector<std::uint8_t> encode_locale_preferences(
    const std::vector<std::string>& languages, const std::string& locale);
[[nodiscard]] LocalePreferences decode_locale_preferences(std::span<const std::uint8_t> encoded);

}  // namespace aw
