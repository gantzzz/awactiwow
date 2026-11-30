#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace aw {

// Bounded binary-property-list codec for Apple keyed archives. Values are
// property-list values only: null, boolean, integer, real, string, data, UID,
// arrays, and string-keyed dictionaries in insertion order.
struct BplistValue {
    struct Entry;

    enum class Type { null_value, boolean, integer, real, string, data, uid, array, dictionary };

    Type type = Type::null_value;
    bool boolean = false;
    std::int64_t integer = 0;
    double real = 0.0;
    std::string string;
    std::vector<std::uint8_t> data;
    std::vector<BplistValue> array;
    std::vector<Entry> dictionary;

    [[nodiscard]] static BplistValue make_boolean(bool value);
    [[nodiscard]] static BplistValue make_integer(std::int64_t value);
    [[nodiscard]] static BplistValue make_real(double value);
    [[nodiscard]] static BplistValue make_string(std::string value);
    [[nodiscard]] static BplistValue make_array(std::vector<BplistValue> value);
    [[nodiscard]] static BplistValue make_dictionary(std::vector<Entry> value);

    friend bool operator==(const BplistValue& lhs, const BplistValue& rhs);
};

struct BplistValue::Entry {
    std::string key;
    BplistValue value;

    bool operator==(const Entry& other) const { return key == other.key && value == other.value; }
};

[[nodiscard]] BplistValue decode_bplist(std::span<const std::uint8_t> encoded);
[[nodiscard]] std::vector<std::uint8_t> encode_bplist(const BplistValue& root);

}  // namespace aw
