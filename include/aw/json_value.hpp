#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace aw {

// Minimal JSON value for signed instruction manifests: objects, arrays,
// strings, integers, reals, booleans and null. Objects preserve insertion
// order; the canonical form sorts keys.
struct JsonValue {
    struct Member;

    enum class Type { null_value, boolean, integer, real, string, array, object };

    Type type = Type::null_value;
    bool boolean = false;
    std::int64_t integer = 0;
    double real = 0.0;
    std::string string;
    std::vector<JsonValue> array;
    std::vector<Member> object;

    [[nodiscard]] static JsonValue make_boolean(bool value);
    [[nodiscard]] static JsonValue make_integer(std::int64_t value);
    [[nodiscard]] static JsonValue make_string(std::string value);
    [[nodiscard]] static JsonValue make_array(std::vector<JsonValue> value);
    [[nodiscard]] static JsonValue make_object(std::vector<Member> value);

    [[nodiscard]] const JsonValue* find(const std::string& key) const;

    friend bool operator==(const JsonValue& lhs, const JsonValue& rhs);
};

struct JsonValue::Member {
    std::string key;
    JsonValue value;

    bool operator==(const Member& other) const { return key == other.key && value == other.value; }
};

// Parses one JSON document; trailing garbage and malformed input throw.
[[nodiscard]] JsonValue parse_json(std::string_view text);

// Canonical JSON: sorted object keys, no whitespace, minimal numbers.
[[nodiscard]] std::string canonical_json(const JsonValue& value);

}  // namespace aw
