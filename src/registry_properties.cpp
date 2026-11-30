#include "aw/registry_properties.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kMaxPayload = 1048576;
constexpr std::size_t kMaxName = 1024;
constexpr std::size_t kMaxString = 65536;
constexpr std::size_t kMaxProperties = 512;
constexpr std::size_t kMaxValueNodes = 4096;
constexpr std::size_t kMaxRecursionDepth = 32;
constexpr std::size_t kUuidLength = 16;

bool is_valid_utf8(std::string_view sv) {
    std::size_t i = 0;
    const std::size_t n = sv.size();
    while (i < n) {
        const auto b0 = static_cast<std::uint8_t>(sv[i]);
        if (b0 <= 0x7f) {
            ++i;
            continue;
        }
        if (b0 >= 0xc2 && b0 <= 0xdf) {
            if (i + 1 >= n) {
                return false;
            }
            const auto b1 = static_cast<std::uint8_t>(sv[i + 1]);
            if (b1 < 0x80 || b1 > 0xbf) {
                return false;
            }
            i += 2;
            continue;
        }
        if (b0 >= 0xe0 && b0 <= 0xef) {
            if (i + 2 >= n) {
                return false;
            }
            const auto b1 = static_cast<std::uint8_t>(sv[i + 1]);
            const auto b2 = static_cast<std::uint8_t>(sv[i + 2]);
            if (b2 < 0x80 || b2 > 0xbf) {
                return false;
            }
            if ((b0 == 0xe0 && (b1 < 0xa0 || b1 > 0xbf)) ||
                (b0 == 0xed && (b1 < 0x80 || b1 > 0x9f)) ||
                (b0 != 0xe0 && b0 != 0xed && (b1 < 0x80 || b1 > 0xbf))) {
                return false;
            }
            i += 3;
            continue;
        }
        if (b0 >= 0xf0 && b0 <= 0xf4) {
            if (i + 3 >= n) {
                return false;
            }
            const auto b1 = static_cast<std::uint8_t>(sv[i + 1]);
            const auto b2 = static_cast<std::uint8_t>(sv[i + 2]);
            const auto b3 = static_cast<std::uint8_t>(sv[i + 3]);
            if (b2 < 0x80 || b2 > 0xbf || b3 < 0x80 || b3 > 0xbf) {
                return false;
            }
            if ((b0 == 0xf0 && (b1 < 0x90 || b1 > 0xbf)) ||
                (b0 == 0xf4 && (b1 < 0x80 || b1 > 0x8f)) ||
                (b0 != 0xf0 && b0 != 0xf4 && (b1 < 0x80 || b1 > 0xbf))) {
                return false;
            }
            i += 4;
            continue;
        }
        return false;
    }
    return true;
}

void append_varint(std::vector<std::uint8_t>& out, std::uint64_t value) {
    while (value >= 0x80U) {
        out.push_back(static_cast<std::uint8_t>((value & 0x7fU) | 0x80U));
        value >>= 7U;
    }
    out.push_back(static_cast<std::uint8_t>(value));
}

void append_tag(std::vector<std::uint8_t>& out, std::uint32_t field_number, std::uint8_t wire_type) {
    append_varint(out, (static_cast<std::uint64_t>(field_number) << 3U) | wire_type);
}

void append_float_le(std::vector<std::uint8_t>& out, float value) {
    std::uint32_t bits = 0;
    std::memcpy(&bits, &value, sizeof(bits));
    for (int i = 0; i < 4; ++i) {
        out.push_back(static_cast<std::uint8_t>((bits >> (8 * i)) & 0xffU));
    }
}

void append_double_le(std::vector<std::uint8_t>& out, double value) {
    std::uint64_t bits = 0;
    std::memcpy(&bits, &value, sizeof(bits));
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<std::uint8_t>((bits >> (8 * i)) & 0xffU));
    }
}

void append_bytes(std::vector<std::uint8_t>& out, std::uint32_t field_number,
                  std::span<const std::uint8_t> bytes) {
    append_tag(out, field_number, 2);
    append_varint(out, bytes.size());
    out.insert(out.end(), bytes.begin(), bytes.end());
}

void append_string(std::vector<std::uint8_t>& out, std::uint32_t field_number, std::string_view sv) {
    append_tag(out, field_number, 2);
    append_varint(out, sv.size());
    for (const char ch : sv) {
        out.push_back(static_cast<std::uint8_t>(ch));
    }
}

void append_bool(std::vector<std::uint8_t>& out, std::uint32_t field_number, bool val) {
    append_tag(out, field_number, 0);
    append_varint(out, val ? 1U : 0U);
}

class PbReader {
public:
    explicit PbReader(std::span<const std::uint8_t> data) : data_(data) {}

    [[nodiscard]] bool eof() const noexcept { return pos_ == data_.size(); }

    [[nodiscard]] std::uint64_t read_varint() {
        std::uint64_t result = 0;
        for (unsigned i = 0; i < 10; ++i) {
            if (pos_ >= data_.size()) {
                throw std::invalid_argument("truncated protobuf varint");
            }
            const std::uint8_t byte = data_[pos_++];
            if (i == 9 && (byte & 0xfeU) != 0) {
                throw std::invalid_argument("overflow in protobuf varint");
            }
            result |= static_cast<std::uint64_t>(byte & 0x7fU) << (7U * i);
            if ((byte & 0x80U) == 0) {
                return result;
            }
        }
        throw std::invalid_argument("overlong protobuf varint");
    }

    [[nodiscard]] bool read_bool_varint() {
        const std::uint64_t val = read_varint();
        if (val > 1) {
            throw std::invalid_argument("protobuf boolean varint out of range");
        }
        return val == 1;
    }

    struct Tag {
        std::uint32_t field = 0;
        std::uint8_t wire = 0;
    };

    [[nodiscard]] Tag read_tag() {
        const std::uint64_t raw = read_varint();
        if (raw > std::numeric_limits<std::uint32_t>::max()) {
            throw std::invalid_argument("protobuf tag exceeds uint32");
        }
        const auto tag32 = static_cast<std::uint32_t>(raw);
        const std::uint32_t field = tag32 >> 3U;
        const auto wire = static_cast<std::uint8_t>(tag32 & 0x07U);
        if (field == 0 || (wire != 0 && wire != 1 && wire != 2 && wire != 5)) {
            throw std::invalid_argument("invalid protobuf tag or wire type");
        }
        return Tag{field, wire};
    }

    [[nodiscard]] float read_fixed32_float() {
        if (data_.size() - pos_ < 4) {
            throw std::invalid_argument("truncated protobuf fixed32");
        }
        std::uint32_t bits = 0;
        for (int i = 0; i < 4; ++i) {
            bits |= static_cast<std::uint32_t>(data_[pos_++]) << (8 * i);
        }
        float value = 0.0F;
        std::memcpy(&value, &bits, sizeof(value));
        return value;
    }

    [[nodiscard]] double read_fixed64_double() {
        if (data_.size() - pos_ < 8) {
            throw std::invalid_argument("truncated protobuf fixed64");
        }
        std::uint64_t bits = 0;
        for (int i = 0; i < 8; ++i) {
            bits |= static_cast<std::uint64_t>(data_[pos_++]) << (8 * i);
        }
        double value = 0.0;
        std::memcpy(&value, &bits, sizeof(value));
        return value;
    }

    [[nodiscard]] std::span<const std::uint8_t> read_length_delimited() {
        const std::uint64_t len = read_varint();
        if (len > data_.size() - pos_) {
            throw std::invalid_argument("truncated protobuf length-delimited field");
        }
        const auto slice = data_.subspan(pos_, static_cast<std::size_t>(len));
        pos_ += static_cast<std::size_t>(len);
        return slice;
    }

    void skip_field(std::uint8_t wire) {
        switch (wire) {
        case 0:
            (void)read_varint();
            break;
        case 1:
            if (data_.size() - pos_ < 8) {
                throw std::invalid_argument("truncated protobuf fixed64");
            }
            pos_ += 8;
            break;
        case 2:
            (void)read_length_delimited();
            break;
        case 5:
            if (data_.size() - pos_ < 4) {
                throw std::invalid_argument("truncated protobuf fixed32");
            }
            pos_ += 4;
            break;
        default:
            throw std::invalid_argument("unsupported protobuf wire type");
        }
    }

private:
    std::span<const std::uint8_t> data_;
    std::size_t pos_ = 0;
};

void ensure_wire(std::uint8_t actual, std::uint8_t expected) {
    if (actual != expected) {
        throw std::invalid_argument("unexpected protobuf wire type in RegistryProperties");
    }
}

std::string span_to_string(std::span<const std::uint8_t> bytes) {
    return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

void encode_number(std::vector<std::uint8_t>& out, const RegistryNumberValue& num) {
    if (num.has_is_unsigned && !num.int32_value.has_value() && !num.int64_value.has_value()) {
        throw std::invalid_argument("RegistryNumberValue is_unsigned requires int32_value or int64_value");
    }
    if (num.has_is_short_or_char && !num.int32_value.has_value()) {
        throw std::invalid_argument("RegistryNumberValue is_short_or_char requires int32_value");
    }
    if (num.int32_value.has_value()) {
        append_tag(out, 1, 0);
        append_varint(out, static_cast<std::uint64_t>(static_cast<std::int64_t>(*num.int32_value)));
    }
    if (num.float_value.has_value()) {
        append_tag(out, 2, 5);
        append_float_le(out, *num.float_value);
    }
    if (num.double_value.has_value()) {
        append_tag(out, 3, 1);
        append_double_le(out, *num.double_value);
    }
    if (num.bool_value.has_value()) {
        append_bool(out, 4, *num.bool_value);
    }
    if (num.int64_value.has_value()) {
        append_tag(out, 5, 0);
        append_varint(out, static_cast<std::uint64_t>(*num.int64_value));
    }
    if (num.has_is_unsigned) {
        append_bool(out, 6, num.is_unsigned);
    }
    if (num.has_is_short_or_char) {
        append_bool(out, 7, num.is_short_or_char);
    }
}

RegistryNumberValue read_number(std::span<const std::uint8_t> bytes) {
    RegistryNumberValue num;
    PbReader reader(bytes);
    while (!reader.eof()) {
        const auto tag = reader.read_tag();
        switch (tag.field) {
        case 1: {
            if (num.int32_value.has_value()) {
                throw std::invalid_argument("duplicate int32_value in RegistryNumberValue");
            }
            ensure_wire(tag.wire, 0);
            const auto signed_val = static_cast<std::int64_t>(reader.read_varint());
            if (signed_val < std::numeric_limits<std::int32_t>::min() ||
                signed_val > std::numeric_limits<std::int32_t>::max()) {
                throw std::invalid_argument("int32_value out of range");
            }
            num.int32_value = static_cast<std::int32_t>(signed_val);
            break;
        }
        case 2:
            if (num.float_value.has_value()) {
                throw std::invalid_argument("duplicate float_value in RegistryNumberValue");
            }
            ensure_wire(tag.wire, 5);
            num.float_value = reader.read_fixed32_float();
            break;
        case 3:
            if (num.double_value.has_value()) {
                throw std::invalid_argument("duplicate double_value in RegistryNumberValue");
            }
            ensure_wire(tag.wire, 1);
            num.double_value = reader.read_fixed64_double();
            break;
        case 4:
            if (num.bool_value.has_value()) {
                throw std::invalid_argument("duplicate bool_value in RegistryNumberValue");
            }
            ensure_wire(tag.wire, 0);
            num.bool_value = reader.read_bool_varint();
            break;
        case 5:
            if (num.int64_value.has_value()) {
                throw std::invalid_argument("duplicate int64_value in RegistryNumberValue");
            }
            ensure_wire(tag.wire, 0);
            num.int64_value = static_cast<std::int64_t>(reader.read_varint());
            break;
        case 6:
            if (num.has_is_unsigned) {
                throw std::invalid_argument("duplicate is_unsigned in RegistryNumberValue");
            }
            ensure_wire(tag.wire, 0);
            num.is_unsigned = reader.read_bool_varint();
            num.has_is_unsigned = true;
            break;
        case 7:
            if (num.has_is_short_or_char) {
                throw std::invalid_argument("duplicate is_short_or_char in RegistryNumberValue");
            }
            ensure_wire(tag.wire, 0);
            num.is_short_or_char = reader.read_bool_varint();
            num.has_is_short_or_char = true;
            break;
        default:
            reader.skip_field(tag.wire);
            break;
        }
    }
    return num;
}

void encode_size(std::vector<std::uint8_t>& out, const RegistrySizeValue& size) {
    append_tag(out, 1, 5);
    append_float_le(out, size.width);
    append_tag(out, 2, 5);
    append_float_le(out, size.height);
}

RegistrySizeValue read_size(std::span<const std::uint8_t> bytes) {
    RegistrySizeValue size;
    bool has_width = false;
    bool has_height = false;
    PbReader reader(bytes);
    while (!reader.eof()) {
        const auto tag = reader.read_tag();
        if (tag.field == 1) {
            if (has_width) {
                throw std::invalid_argument("duplicate width in RegistrySizeValue");
            }
            ensure_wire(tag.wire, 5);
            size.width = reader.read_fixed32_float();
            has_width = true;
        } else if (tag.field == 2) {
            if (has_height) {
                throw std::invalid_argument("duplicate height in RegistrySizeValue");
            }
            ensure_wire(tag.wire, 5);
            size.height = reader.read_fixed32_float();
            has_height = true;
        } else {
            reader.skip_field(tag.wire);
        }
    }
    if (!has_width || !has_height) {
        throw std::invalid_argument("missing required width or height in RegistrySizeValue");
    }
    return size;
}

void encode_value(std::vector<std::uint8_t>& out, const RegistryPropertyValue& value,
                  std::size_t depth, std::size_t& node_count) {
    if (depth > kMaxRecursionDepth) {
        throw std::invalid_argument("RegistryPropertyValue exceeds maximum recursion depth");
    }
    if (++node_count > kMaxValueNodes) {
        throw std::invalid_argument("RegistryPropertyValue exceeds maximum node count");
    }

    if (value.string_value.has_value()) {
        if (value.string_value->size() > kMaxString || !is_valid_utf8(*value.string_value)) {
            throw std::invalid_argument("invalid string_value in RegistryPropertyValue");
        }
        append_string(out, 1, *value.string_value);
    }
    if (value.number_value.has_value()) {
        std::vector<std::uint8_t> buf;
        encode_number(buf, *value.number_value);
        append_bytes(out, 2, buf);
    }
    if (value.uuid_value.has_value()) {
        append_bytes(out, 3, *value.uuid_value);
    }
    if (value.data_value.has_value()) {
        if (value.data_value->size() > kMaxPayload) {
            throw std::invalid_argument("data_value exceeds 1 MiB limit");
        }
        append_bytes(out, 4, *value.data_value);
    }
    if (value.size_value.has_value()) {
        std::vector<std::uint8_t> buf;
        encode_size(buf, *value.size_value);
        append_bytes(out, 5, buf);
    }
    if (value.dictionary_key != nullptr) {
        std::vector<std::uint8_t> buf;
        encode_value(buf, *value.dictionary_key, depth + 1, node_count);
        append_bytes(out, 6, buf);
    }
    if (value.array_values.size() > kMaxValueNodes) {
        throw std::invalid_argument("array_values exceeds maximum count");
    }
    for (const auto& item : value.array_values) {
        std::vector<std::uint8_t> buf;
        encode_value(buf, item, depth + 1, node_count);
        append_bytes(out, 7, buf);
    }
    if (value.has_is_set) {
        append_bool(out, 8, value.is_set);
    }
    if (value.has_is_secure_property_value) {
        append_bool(out, 9, value.is_secure_property_value);
    }
    if (value.has_is_date) {
        append_bool(out, 10, value.is_date);
    }
    if (value.has_is_error) {
        append_bool(out, 11, value.is_error);
    }
    if (value.has_is_mini_uuid_set) {
        append_bool(out, 12, value.is_mini_uuid_set);
    }
}

RegistryPropertyValue read_value(std::span<const std::uint8_t> bytes, std::size_t depth,
                                 std::size_t& node_count) {
    if (depth > kMaxRecursionDepth) {
        throw std::invalid_argument("RegistryPropertyValue exceeds maximum recursion depth");
    }
    if (++node_count > kMaxValueNodes) {
        throw std::invalid_argument("RegistryPropertyValue exceeds maximum node count");
    }

    RegistryPropertyValue val;
    PbReader reader(bytes);
    while (!reader.eof()) {
        const auto tag = reader.read_tag();
        switch (tag.field) {
        case 1: {
            if (val.string_value.has_value()) {
                throw std::invalid_argument("duplicate string_value in RegistryPropertyValue");
            }
            ensure_wire(tag.wire, 2);
            const auto slice = reader.read_length_delimited();
            if (slice.size() > kMaxString) {
                throw std::invalid_argument("string_value exceeds 64 KiB limit");
            }
            std::string s = span_to_string(slice);
            if (!is_valid_utf8(s)) {
                throw std::invalid_argument("invalid UTF-8 in RegistryPropertyValue string_value");
            }
            val.string_value = std::move(s);
            break;
        }
        case 2: {
            if (val.number_value.has_value()) {
                throw std::invalid_argument("duplicate number_value in RegistryPropertyValue");
            }
            ensure_wire(tag.wire, 2);
            val.number_value = read_number(reader.read_length_delimited());
            break;
        }
        case 3: {
            if (val.uuid_value.has_value()) {
                throw std::invalid_argument("duplicate uuid_value in RegistryPropertyValue");
            }
            ensure_wire(tag.wire, 2);
            const auto slice = reader.read_length_delimited();
            if (slice.size() != kUuidLength) {
                throw std::invalid_argument("uuid_value must be 16 bytes");
            }
            std::array<std::uint8_t, 16> uuid{};
            std::memcpy(uuid.data(), slice.data(), kUuidLength);
            val.uuid_value = uuid;
            break;
        }
        case 4: {
            if (val.data_value.has_value()) {
                throw std::invalid_argument("duplicate data_value in RegistryPropertyValue");
            }
            ensure_wire(tag.wire, 2);
            const auto slice = reader.read_length_delimited();
            if (slice.size() > kMaxPayload) {
                throw std::invalid_argument("data_value exceeds 1 MiB limit");
            }
            val.data_value = std::vector<std::uint8_t>(slice.begin(), slice.end());
            break;
        }
        case 5: {
            if (val.size_value.has_value()) {
                throw std::invalid_argument("duplicate size_value in RegistryPropertyValue");
            }
            ensure_wire(tag.wire, 2);
            val.size_value = read_size(reader.read_length_delimited());
            break;
        }
        case 6: {
            if (val.dictionary_key != nullptr) {
                throw std::invalid_argument("duplicate dictionary_key in RegistryPropertyValue");
            }
            ensure_wire(tag.wire, 2);
            auto key = std::make_shared<RegistryPropertyValue>(
                read_value(reader.read_length_delimited(), depth + 1, node_count));
            val.dictionary_key = std::move(key);
            break;
        }
        case 7: {
            ensure_wire(tag.wire, 2);
            if (val.array_values.size() >= kMaxValueNodes) {
                throw std::invalid_argument("array_values exceeds maximum count");
            }
            val.array_values.push_back(
                read_value(reader.read_length_delimited(), depth + 1, node_count));
            break;
        }
        case 8:
            if (val.has_is_set) {
                throw std::invalid_argument("duplicate is_set in RegistryPropertyValue");
            }
            ensure_wire(tag.wire, 0);
            val.is_set = reader.read_bool_varint();
            val.has_is_set = true;
            break;
        case 9:
            if (val.has_is_secure_property_value) {
                throw std::invalid_argument("duplicate is_secure_property_value");
            }
            ensure_wire(tag.wire, 0);
            val.is_secure_property_value = reader.read_bool_varint();
            val.has_is_secure_property_value = true;
            break;
        case 10:
            if (val.has_is_date) {
                throw std::invalid_argument("duplicate is_date in RegistryPropertyValue");
            }
            ensure_wire(tag.wire, 0);
            val.is_date = reader.read_bool_varint();
            val.has_is_date = true;
            break;
        case 11:
            if (val.has_is_error) {
                throw std::invalid_argument("duplicate is_error in RegistryPropertyValue");
            }
            ensure_wire(tag.wire, 0);
            val.is_error = reader.read_bool_varint();
            val.has_is_error = true;
            break;
        case 12:
            if (val.has_is_mini_uuid_set) {
                throw std::invalid_argument("duplicate is_mini_uuid_set in RegistryPropertyValue");
            }
            ensure_wire(tag.wire, 0);
            val.is_mini_uuid_set = reader.read_bool_varint();
            val.has_is_mini_uuid_set = true;
            break;
        default:
            reader.skip_field(tag.wire);
            break;
        }
    }
    return val;
}

void encode_property(std::vector<std::uint8_t>& out, const RegistryProperty& prop,
                     std::size_t& node_count) {
    if (prop.name.empty() || prop.name.size() > kMaxName || !is_valid_utf8(prop.name)) {
        throw std::invalid_argument("invalid RegistryProperty name");
    }
    append_string(out, 1, prop.name);
    if (prop.value.has_value()) {
        std::vector<std::uint8_t> buf;
        encode_value(buf, *prop.value, 0, node_count);
        append_bytes(out, 2, buf);
    }
}

RegistryProperty read_property(std::span<const std::uint8_t> bytes, std::size_t& node_count) {
    RegistryProperty prop;
    bool has_name = false;
    PbReader reader(bytes);
    while (!reader.eof()) {
        const auto tag = reader.read_tag();
        if (tag.field == 1) {
            if (has_name) {
                throw std::invalid_argument("duplicate name in RegistryProperty");
            }
            ensure_wire(tag.wire, 2);
            const auto slice = reader.read_length_delimited();
            if (slice.empty() || slice.size() > kMaxName) {
                throw std::invalid_argument("invalid RegistryProperty name length");
            }
            std::string name = span_to_string(slice);
            if (!is_valid_utf8(name)) {
                throw std::invalid_argument("invalid UTF-8 in RegistryProperty name");
            }
            prop.name = std::move(name);
            has_name = true;
        } else if (tag.field == 2) {
            if (prop.value.has_value()) {
                throw std::invalid_argument("duplicate value in RegistryProperty");
            }
            ensure_wire(tag.wire, 2);
            prop.value = read_value(reader.read_length_delimited(), 1, node_count);
        } else {
            reader.skip_field(tag.wire);
        }
    }
    if (!has_name) {
        throw std::invalid_argument("missing required name in RegistryProperty");
    }
    return prop;
}

}  // namespace

std::vector<std::uint8_t> encode_registry_snapshot(const RegistrySnapshot& snapshot) {
    if (snapshot.properties.size() > kMaxProperties) {
        throw std::invalid_argument("RegistrySnapshot exceeds 512 properties");
    }
    std::vector<std::uint8_t> out;
    append_bool(out, 1, snapshot.complete);
    std::size_t node_count = 0;
    for (const auto& prop : snapshot.properties) {
        std::vector<std::uint8_t> buf;
        encode_property(buf, prop, node_count);
        append_bytes(out, 2, buf);
    }
    if (snapshot.born_on.has_value()) {
        append_tag(out, 3, 1);
        append_double_le(out, *snapshot.born_on);
    }
    if (out.size() > kMaxPayload) {
        throw std::invalid_argument("encoded RegistrySnapshot exceeds 1 MiB limit");
    }
    return out;
}

RegistrySnapshot decode_registry_snapshot(std::span<const std::uint8_t> payload) {
    if (payload.size() > kMaxPayload) {
        throw std::invalid_argument("RegistrySnapshot payload exceeds 1 MiB limit");
    }

    RegistrySnapshot snapshot;
    bool has_complete = false;
    std::size_t node_count = 0;
    PbReader reader(payload);
    while (!reader.eof()) {
        const auto tag = reader.read_tag();
        if (tag.field == 1) {
            if (has_complete) {
                throw std::invalid_argument("duplicate complete in RegistrySnapshot");
            }
            ensure_wire(tag.wire, 0);
            snapshot.complete = reader.read_bool_varint();
            has_complete = true;
        } else if (tag.field == 2) {
            ensure_wire(tag.wire, 2);
            if (snapshot.properties.size() >= kMaxProperties) {
                throw std::invalid_argument("RegistrySnapshot exceeds 512 properties");
            }
            snapshot.properties.push_back(read_property(reader.read_length_delimited(), node_count));
        } else if (tag.field == 3) {
            if (snapshot.born_on.has_value()) {
                throw std::invalid_argument("duplicate born_on in RegistrySnapshot");
            }
            ensure_wire(tag.wire, 1);
            snapshot.born_on = reader.read_fixed64_double();
        } else {
            reader.skip_field(tag.wire);
        }
    }
    return snapshot;
}

std::vector<std::uint8_t> encode_registry_property_request() {
    return {};
}

bool decode_registry_property_request(std::span<const std::uint8_t> payload) {
    if (payload.size() > kMaxPayload) {
        throw std::invalid_argument("RegistryPropertyRequest payload exceeds 1 MiB limit");
    }
    PbReader reader(payload);
    while (!reader.eof()) {
        const auto tag = reader.read_tag();
        reader.skip_field(tag.wire);
    }
    return true;
}

std::vector<std::uint8_t> encode_registry_property_response(std::span<const RegistryProperty> properties) {
    if (properties.size() > kMaxProperties) {
        throw std::invalid_argument("RegistryPropertyResponse exceeds 512 properties");
    }
    std::vector<std::uint8_t> out;
    std::size_t node_count = 0;
    for (const auto& prop : properties) {
        std::vector<std::uint8_t> buf;
        encode_property(buf, prop, node_count);
        append_bytes(out, 1, buf);
    }
    if (out.size() > kMaxPayload) {
        throw std::invalid_argument("encoded RegistryPropertyResponse exceeds 1 MiB limit");
    }
    return out;
}

std::vector<RegistryProperty> decode_registry_property_response(std::span<const std::uint8_t> payload) {
    if (payload.size() > kMaxPayload) {
        throw std::invalid_argument("RegistryPropertyResponse payload exceeds 1 MiB limit");
    }
    std::vector<RegistryProperty> properties;
    std::size_t node_count = 0;
    PbReader reader(payload);
    while (!reader.eof()) {
        const auto tag = reader.read_tag();
        if (tag.field == 1) {
            ensure_wire(tag.wire, 2);
            if (properties.size() >= kMaxProperties) {
                throw std::invalid_argument("RegistryPropertyResponse exceeds 512 properties");
            }
            properties.push_back(read_property(reader.read_length_delimited(), node_count));
        } else {
            reader.skip_field(tag.wire);
        }
    }
    return properties;
}

}  // namespace aw
