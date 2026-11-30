#include "aw/registry_properties.hpp"

#include <cstdint>
#include <initializer_list>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {
int failures = 0;

void check(bool value, std::string_view message) {
    if (!value) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

std::vector<std::uint8_t> bytes(std::initializer_list<std::uint8_t> values) { return values; }

bool rejected(auto&& call) {
    try {
        const auto unused = call();
        (void)unused;
        return false;
    } catch (const std::invalid_argument&) {
        return true;
    }
}

aw::RegistryPropertyValue text_value(std::string text) {
    aw::RegistryPropertyValue value;
    value.string_value = std::move(text);
    return value;
}

aw::RegistryPropertyValue int32_value(std::int32_t number, bool unsigned_flag, std::optional<bool> short_or_char) {
    aw::RegistryPropertyValue value;
    aw::RegistryNumberValue number_value;
    number_value.int32_value = number;
    if (unsigned_flag) {
        number_value.has_is_unsigned = true;
        number_value.is_unsigned = true;
    }
    if (short_or_char) {
        number_value.has_is_short_or_char = true;
        number_value.is_short_or_char = *short_or_char;
    }
    value.number_value = number_value;
    return value;
}

aw::RegistrySnapshot one_property_snapshot(std::string name, aw::RegistryPropertyValue value) {
    aw::RegistrySnapshot snapshot;
    snapshot.properties.push_back(aw::RegistryProperty{std::move(name), std::move(value)});
    return snapshot;
}

aw::RegistryPropertyValue make_nested(int levels) {
    aw::RegistryPropertyValue value = text_value("leaf");
    for (int level = 1; level < levels; ++level) {
        aw::RegistryPropertyValue wrapper;
        wrapper.array_values.push_back(std::move(value));
        value = std::move(wrapper);
    }
    return value;
}
}  // namespace

int main() {
    aw::RegistrySnapshot snapshot;
    snapshot.complete = true;
    snapshot.properties.push_back({"productType", text_value("iPhone18,1")});
    snapshot.born_on = 1.5;
    const auto encoded = aw::encode_registry_snapshot(snapshot);
    const auto expected = bytes({0x08, 0x01, 0x12, 0x1b, 0x0a, 0x0b, 0x70, 0x72, 0x6f, 0x64, 0x75, 0x63, 0x74, 0x54, 0x79,
                                 0x70, 0x65, 0x12, 0x0c, 0x0a, 0x0a, 0x69, 0x50, 0x68, 0x6f, 0x6e, 0x65, 0x31, 0x38, 0x2c,
                                 0x31, 0x19, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x3f});
    check(encoded == expected, "string snapshot matches the wire vector");
    const auto decoded = aw::decode_registry_snapshot(encoded);
    check(decoded.complete && decoded.properties.size() == 1, "snapshot flag and count");
    check(decoded.properties[0].name == "productType", "snapshot property name");
    check(decoded.properties[0].value && decoded.properties[0].value->string_value == "iPhone18,1", "snapshot string value");
    check(decoded.born_on && *decoded.born_on == 1.5, "born-on double");

    const auto negative = aw::encode_registry_snapshot(one_property_snapshot("N", int32_value(-1, false, true)));
    check(negative == bytes({0x08, 0x00, 0x12, 0x14, 0x0a, 0x01, 0x4e, 0x12, 0x0f, 0x12, 0x0d, 0x08, 0xff, 0xff,
                             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x38, 0x01}),
          "negative int32 uses the ten-byte varint");
    {
        const auto back = aw::decode_registry_snapshot(negative);
        const auto& number = back.properties[0].value->number_value;
        check(number && number->int32_value == -1, "negative int32 decodes");
        check(number && !number->has_is_unsigned && !number->is_unsigned, "unsigned flag is absent");
        check(number && number->has_is_short_or_char && number->is_short_or_char, "short-or-char flag is true");
    }

    const auto character = aw::encode_registry_snapshot(one_property_snapshot("C", int32_value(65, false, false)));
    check(character == bytes({0x08, 0x00, 0x12, 0x0b, 0x0a, 0x01, 0x43, 0x12, 0x06, 0x12, 0x04, 0x08, 0x41, 0x38, 0x00}),
          "explicit false short-or-char stays on the wire");
    {
        const auto back = aw::decode_registry_snapshot(character);
        const auto& number = back.properties[0].value->number_value;
        check(number && number->int32_value == 65, "char code decodes");
        check(number && number->has_is_short_or_char && !number->is_short_or_char, "short-or-char flag is false");
    }

    {
        const auto payload = bytes({0x08, 0x01, 0x12, 0x0b, 0x0a, 0x01, 0x58, 0x12, 0x06, 0x0a, 0x01, 0x61, 0x22, 0x01, 0x62});
        const auto back = aw::decode_registry_snapshot(payload);
        const auto& value = *back.properties[0].value;
        check(value.string_value == "a", "string field decodes");
        check(value.data_value && *value.data_value == bytes({0x62}), "data field coexists with the string");
    }

    check(aw::encode_registry_property_request().empty(), "property request is empty");
    check(aw::decode_registry_property_request(bytes({0x08, 0x01, 0x12, 0x01, 0x00})), "unknown request fields are skipped");

    const aw::RegistryProperty missing{"IMEI", std::nullopt};
    check(aw::encode_registry_property_response(std::span<const aw::RegistryProperty>(&missing, 1)) ==
              bytes({0x0a, 0x06, 0x0a, 0x04, 0x49, 0x4d, 0x45, 0x49}),
          "null value response");
    const auto response = aw::decode_registry_property_response(bytes({0x0a, 0x06, 0x0a, 0x04, 0x49, 0x4d, 0x45, 0x49}));
    check(response.size() == 1 && response[0].name == "IMEI" && !response[0].value, "null value decodes");

    {
        aw::RegistrySnapshot shapes;
        shapes.complete = true;
        shapes.born_on = 900000000.5;

        aw::RegistryPropertyValue uuid;
        uuid.uuid_value = std::array<std::uint8_t, 16>{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                                                      0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};
        shapes.properties.push_back({"UUID", std::move(uuid)});

        aw::RegistryPropertyValue data;
        data.data_value = bytes({0xde, 0xad, 0xbe, 0xef});
        shapes.properties.push_back({"Data", std::move(data)});

        aw::RegistryPropertyValue size;
        size.size_value = aw::RegistrySizeValue{410.0F, 502.0F};
        shapes.properties.push_back({"Size", std::move(size)});

        aw::RegistryPropertyValue array;
        array.array_values.push_back(text_value("x"));
        aw::RegistryPropertyValue array_bool;
        aw::RegistryNumberValue boolean_number;
        boolean_number.bool_value = true;
        array_bool.number_value = boolean_number;
        array.array_values.push_back(std::move(array_bool));
        shapes.properties.push_back({"Array", std::move(array)});

        aw::RegistryPropertyValue set;
        aw::RegistryPropertyValue set_element;
        aw::RegistryNumberValue float_number;
        float_number.float_value = 2.5F;
        set_element.number_value = float_number;
        set.array_values.push_back(std::move(set_element));
        set.has_is_set = true;
        set.is_set = true;
        shapes.properties.push_back({"Set", std::move(set)});

        aw::RegistryPropertyValue dictionary;
        aw::RegistryNumberValue int64_number;
        int64_number.int64_value = -1;
        int64_number.has_is_unsigned = true;
        int64_number.is_unsigned = true;
        dictionary.number_value = int64_number;
        dictionary.dictionary_key = std::make_shared<const aw::RegistryPropertyValue>(text_value("key"));
        shapes.properties.push_back({"Dictionary", std::move(dictionary)});

        aw::RegistryPropertyValue real;
        aw::RegistryNumberValue double_number;
        double_number.double_value = 123.25;
        real.number_value = double_number;
        shapes.properties.push_back({"Double", std::move(real)});

        const auto encoded_shapes = aw::encode_registry_snapshot(shapes);
        const auto back = aw::decode_registry_snapshot(encoded_shapes);
        check(back.complete && back.born_on && *back.born_on == 900000000.5 && back.properties.size() == 7,
              "round-trip keeps the snapshot header");
        const auto& values = back.properties;
        check(values[0].value && values[0].value->uuid_value &&
                  *values[0].value->uuid_value == std::array<std::uint8_t, 16>{0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
                                                                               0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
                                                                               0x1c, 0x1d, 0x1e, 0x1f},
              "round-trip keeps the uuid");
        check(values[1].value && values[1].value->data_value && *values[1].value->data_value == bytes({0xde, 0xad, 0xbe, 0xef}),
              "round-trip keeps the data blob");
        check(values[2].value && values[2].value->size_value && values[2].value->size_value->width == 410.0F &&
                  values[2].value->size_value->height == 502.0F,
              "round-trip keeps the size");
        check(values[3].value && values[3].value->array_values.size() == 2 &&
                  values[3].value->array_values[0].string_value == "x" &&
                  values[3].value->array_values[1].number_value && values[3].value->array_values[1].number_value->bool_value &&
                  *values[3].value->array_values[1].number_value->bool_value,
              "round-trip keeps the array");
        check(values[4].value && values[4].value->has_is_set && values[4].value->is_set &&
                  values[4].value->array_values.size() == 1 &&
                  values[4].value->array_values[0].number_value && values[4].value->array_values[0].number_value->float_value &&
                  *values[4].value->array_values[0].number_value->float_value == 2.5F,
              "round-trip keeps the set");
        check(values[5].value && values[5].value->number_value && values[5].value->number_value->int64_value == -1 &&
                  values[5].value->number_value->has_is_unsigned && values[5].value->number_value->is_unsigned &&
                  values[5].value->dictionary_key && values[5].value->dictionary_key->string_value == "key",
              "round-trip keeps the dictionary");
        check(values[6].value && values[6].value->number_value && values[6].value->number_value->double_value &&
                  *values[6].value->number_value->double_value == 123.25,
              "round-trip keeps the double");
    }

    check(rejected([] { return aw::decode_registry_snapshot(bytes({0x08})); }), "truncated snapshot is rejected");
    check(rejected([] { return aw::decode_registry_snapshot(bytes({0x08, 0x02})); }), "non-canonical snapshot flag is rejected");
    check(rejected([] { return aw::decode_registry_snapshot(bytes({0x08, 0x01, 0x12, 0x04, 0x0a, 0x02, 0xc3, 0x28})); }),
          "invalid property name encoding is rejected");
    check(rejected([] {
              return aw::decode_registry_snapshot(bytes({0x08, 0x01, 0x12, 0x16, 0x0a, 0x01, 0x55, 0x12, 0x11, 0x1a, 0x0f,
                                                         0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
                                                         0x0b, 0x0c, 0x0d, 0x0e}));
          }),
          "fifteen-byte uuid is rejected");
    check(rejected([] { return aw::decode_registry_snapshot(bytes({0x08, 0x01, 0x12, 0x06, 0x0a, 0x01, 0x58, 0x0a, 0x01, 0x59})); }),
          "duplicate property name is rejected");
    check(rejected([] { return aw::decode_registry_property_response(bytes({0x0a, 0x05, 0x0a, 0x04, 0x49, 0x4d})); }),
          "truncated property response is rejected");
    check(rejected([] { return aw::decode_registry_snapshot(bytes({0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x07})); }),
          "overflowing varint is rejected");
    check(rejected([] {
        const aw::RegistryProperty empty{"", std::nullopt};
        return aw::encode_registry_property_response(std::span<const aw::RegistryProperty>(&empty, 1));
    }),
          "empty property name is rejected");
    check(rejected([] {
        aw::RegistryPropertyValue bad;
        aw::RegistryNumberValue number;
        number.has_is_unsigned = true;
        number.is_unsigned = true;
        bad.number_value = number;
        return aw::encode_registry_snapshot(one_property_snapshot("U", std::move(bad)));
    }),
          "unsigned flag requires an integer");
    check(rejected([] {
        aw::RegistryPropertyValue bad;
        aw::RegistryNumberValue number;
        number.int64_value = 5;
        number.has_is_short_or_char = true;
        bad.number_value = number;
        return aw::encode_registry_snapshot(one_property_snapshot("S", std::move(bad)));
    }),
          "short-or-char flag requires int32");
    check(rejected([] {
        aw::RegistrySnapshot crowded;
        for (int index = 0; index < 513; ++index) crowded.properties.push_back({"P", std::nullopt});
        return aw::encode_registry_snapshot(crowded);
    }),
          "more than 512 properties are rejected");

    {
        const auto empty_encoded = aw::encode_registry_snapshot(one_property_snapshot("E", text_value("")));
        const auto back = aw::decode_registry_snapshot(empty_encoded);
        check(back.properties[0].value && back.properties[0].value->string_value &&
                  back.properties[0].value->string_value->empty(),
              "empty string value is legal");
    }

    {
        const auto back = aw::decode_registry_snapshot(bytes({0x08, 0x01, 0x78, 0x01}));
        check(back.complete && back.properties.empty(), "unknown snapshot fields are skipped");
    }

    {
        aw::RegistrySnapshot deep;
        deep.properties.push_back({"D", make_nested(33)});
        const auto encoded_deep = aw::encode_registry_snapshot(deep);
        check(!encoded_deep.empty(), "thirty-three levels encode within the validation budget");
        check(rejected([&encoded_deep] { return aw::decode_registry_snapshot(encoded_deep); }),
              "decode starts one level deeper than encode");
    }
    check(rejected([] {
        aw::RegistrySnapshot deeper;
        deeper.properties.push_back({"D", make_nested(34)});
        return aw::encode_registry_snapshot(deeper);
    }),
          "thirty-four levels exceed the nesting budget");

    if (failures != 0) {
        std::cerr << failures << " failure(s)\n";
        return 1;
    }
    std::cout << "registry properties ok\n";
    return 0;
}
