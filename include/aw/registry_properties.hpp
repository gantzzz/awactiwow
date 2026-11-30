#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace aw {

// NanoRegistry Class C properties, types 2 and 4. A type-2 message is the
// full snapshot, a type-4 request has an empty body. The value union follows
// the reference codec: strings, numbers with flags, UUIDs, data blobs, sizes,
// arrays, sets and dictionaries. Nothing here opens a socket.
inline constexpr int kRegistryPropertiesChanged = 2;
inline constexpr int kRegistryPropertyRequest = 4;

struct RegistryNumberValue {
    std::optional<std::int32_t> int32_value;
    std::optional<float> float_value;
    std::optional<double> double_value;
    std::optional<bool> bool_value;
    std::optional<std::int64_t> int64_value;
    bool has_is_unsigned = false;
    bool is_unsigned = false;
    bool has_is_short_or_char = false;
    bool is_short_or_char = false;
};

struct RegistrySizeValue {
    float width = 0.0F;
    float height = 0.0F;
};

struct RegistryPropertyValue {
    std::optional<std::string> string_value;
    std::optional<RegistryNumberValue> number_value;
    std::optional<std::array<std::uint8_t, 16>> uuid_value;
    std::optional<std::vector<std::uint8_t>> data_value;
    std::optional<RegistrySizeValue> size_value;
    std::shared_ptr<const RegistryPropertyValue> dictionary_key;
    std::vector<RegistryPropertyValue> array_values;
    bool has_is_set = false;
    bool is_set = false;
    bool has_is_secure_property_value = false;
    bool is_secure_property_value = false;
    bool has_is_date = false;
    bool is_date = false;
    bool has_is_error = false;
    bool is_error = false;
    bool has_is_mini_uuid_set = false;
    bool is_mini_uuid_set = false;
};

struct RegistryProperty {
    std::string name;
    std::optional<RegistryPropertyValue> value;
};

struct RegistrySnapshot {
    bool complete = false;
    std::vector<RegistryProperty> properties;
    std::optional<double> born_on;
};

[[nodiscard]] std::vector<std::uint8_t> encode_registry_snapshot(const RegistrySnapshot& snapshot);
[[nodiscard]] RegistrySnapshot decode_registry_snapshot(std::span<const std::uint8_t> payload);
[[nodiscard]] std::vector<std::uint8_t> encode_registry_property_request();
[[nodiscard]] bool decode_registry_property_request(std::span<const std::uint8_t> payload);
[[nodiscard]] std::vector<std::uint8_t> encode_registry_property_response(std::span<const RegistryProperty> properties);
[[nodiscard]] std::vector<RegistryProperty> decode_registry_property_response(std::span<const std::uint8_t> payload);

}  // namespace aw
