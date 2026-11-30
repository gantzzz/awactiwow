#include "aw/bplist.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

void check(bool condition, const char* message) {
    if (!condition) {
        std::fputs(message, stderr);
        std::exit(1);
    }
}

std::vector<std::uint8_t> unhex(const std::string& value) {
    std::vector<std::uint8_t> bytes(value.size() / 2);
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        bytes[index] = static_cast<std::uint8_t>(std::stoul(value.substr(index * 2, 2), nullptr, 16));
    }
    return bytes;
}

template <typename Fn>
bool throws_argument(Fn&& fn) {
    try {
        (void)fn();
    } catch (const std::invalid_argument&) {
        return true;
    }
    return false;
}

aw::BplistValue integer(std::int64_t value) { return aw::BplistValue::make_integer(value); }

aw::BplistValue make_data(std::vector<std::uint8_t> bytes) {
    aw::BplistValue v{};
    v.type = aw::BplistValue::Type::data;
    v.data = std::move(bytes);
    return v;
}

aw::BplistValue make_uid(std::int64_t id) {
    aw::BplistValue v{};
    v.type = aw::BplistValue::Type::uid;
    v.integer = id;
    return v;
}

}  // namespace

void test_integer_widths_vector() {
    // Generated independently via Python plistlib.dumps(..., fmt=plistlib.FMT_BINARY)
    // covering 1/2/4-byte unsigned widths and 8-byte signed integers.
    const auto vector = unhex(
        "62706c6973743030af10130102030405060708090a0b0c0d0e0f10111213"
        "10001001102a107f108010ff11010011040111800011ffff"
        "12000100001201000000128000000012ffffffff"
        "13ffffffffffffffff13ffffffffffffffd613ffffffffffff8000"
        "138000000000000000137fffffffffffffff"
        "081e20222426282a2d3033363b40454a535c656e"
        "0000000000000101000000000000001400000000000000000000000000000077");
    const std::vector<std::int64_t> values = {
        0, 1, 42, 127, 128, 255, 256, 1025, 32768, 65535, 65536,
        16777216, 2147483648LL, 4294967295LL, -1, -42, -32768,
        std::numeric_limits<std::int64_t>::min(), std::numeric_limits<std::int64_t>::max()};
    aw::BplistValue list = aw::BplistValue::make_array({});
    list.array.reserve(values.size());
    for (const std::int64_t value : values) list.array.push_back(integer(value));

    const auto decoded = aw::decode_bplist(vector);
    check(decoded == list, "plistlib integer widths decode to the expected list");
    const auto encoded = aw::encode_bplist(list);
    check(encoded == vector, "encoding the integer list matches the plistlib vector byte for byte");
    check(aw::decode_bplist(encoded) == list, "the encoded integer list round-trips");
}

void test_null_values_vector() {
    // Synthetic bplist00 fixture with null (0x00) markers inside nested containers.
    const auto vector = unhex(
        "62706c6973743030d20102030455656d707479577265636f72647300"
        "a30305061013d107085661637469766509"
        "080d131b1c2022252c"
        "000000000000010100000000000000090000000000000000000000000000002d");
    aw::BplistValue expected = aw::BplistValue::make_dictionary({
        {"empty", aw::BplistValue{}},
        {"records", aw::BplistValue::make_array({
            aw::BplistValue{},
            integer(19),
            aw::BplistValue::make_dictionary({{"active", aw::BplistValue::make_boolean(true)}}),
        })},
    });
    const auto decoded = aw::decode_bplist(vector);
    check(decoded == expected, "the synthetic null-value vector decodes to the expected dictionary");
    check(aw::decode_bplist(aw::encode_bplist(expected)) == expected, "null values survive an encode round-trip");

    const auto null_encoded = aw::encode_bplist(aw::BplistValue{});
    check(null_encoded.size() >= 9 && null_encoded[8] == 0x00, "a null root is encoded as one null object");
    check(aw::decode_bplist(null_encoded).type == aw::BplistValue::Type::null_value, "the null root round-trips");
}

void test_deterministic_dictionary() {
    aw::BplistValue source = aw::BplistValue::make_dictionary({
        {"version", integer(2)},
        {"enabled", aw::BplistValue::make_boolean(false)},
        {"label", aw::BplistValue::make_string("Synthetic Watch")},
    });
    const auto encoded = aw::encode_bplist(source);
    check(encoded.size() >= 8 && encoded[0] == 'b' && encoded[1] == 'p' && encoded[2] == 'l' && encoded[3] == 'i' &&
              encoded[4] == 's' && encoded[5] == 't' && encoded[6] == '0' && encoded[7] == '0',
          "the magic header is bplist00");
    check(aw::decode_bplist(encoded) == source, "a scalar dictionary round-trips deterministically");
}

void test_synthetic_plistlib_vectors() {
    // Generated independently via Python plistlib.dumps(..., fmt=plistlib.FMT_BINARY).
    const auto state_bytes = unhex(
        "62706c6973743030d401020304050607085f100f70657263656e74436f6d706c"
        "65746557726573756d65645d736368656d6156657273696f6e59737461676543"
        "6f6465105509100210070811232b394345464800000000000001010000000000"
        "0000090000000000000000000000000000004a");
    const aw::BplistValue state_expected = aw::BplistValue::make_dictionary({
        {"percentComplete", integer(85)},
        {"resumed", aw::BplistValue::make_boolean(true)},
        {"schemaVersion", integer(2)},
        {"stageCode", integer(7)},
    });
    check(aw::decode_bplist(state_bytes) == state_expected, "synthetic state dictionary decodes");
    check(aw::decode_bplist(aw::encode_bplist(state_expected)) == state_expected,
          "synthetic state dictionary round-trips");

    // Mixed types from Python plistlib: UTF-16 string, raw data, UID, nested array, boolean, real.
    const auto rich_bytes = unhex(
        "62706c6973743030d50102030405060a0b0c0d556974656d73577061796c6f61"
        "6455726174696f53726566557469746c65a3070809100a0855616c70686146de"
        "adbeef004223400c000000000000802a6c005700610074006300682014005300"
        "79006e00630020271308131921272b313537383e454e50000000000000010100"
        "0000000000000e00000000000000000000000000000069");
    const aw::BplistValue rich_expected = aw::BplistValue::make_dictionary({
        {"items", aw::BplistValue::make_array({
            integer(10),
            aw::BplistValue::make_boolean(false),
            aw::BplistValue::make_string("alpha"),
        })},
        {"payload", make_data({0xde, 0xad, 0xbe, 0xef, 0x00, 0x42})},
        {"ratio", aw::BplistValue::make_real(3.5)},
        {"ref", make_uid(42)},
        {"title", aw::BplistValue::make_string("Watch\xe2\x80\x94Sync \xe2\x9c\x93")},
    });
    check(aw::decode_bplist(rich_bytes) == rich_expected, "mixed UTF-16/data/UID/real/array plist decodes");
    check(aw::decode_bplist(aw::encode_bplist(rich_expected)) == rich_expected,
          "mixed UTF-16/data/UID/real/array plist round-trips");
}

void test_failures() {
    check(throws_argument([] { (void)aw::decode_bplist(std::vector<std::uint8_t>(40)); }),
          "a headerless plist fails closed");
    check(throws_argument([] { (void)aw::decode_bplist(std::vector<std::uint8_t>(39)); }),
          "a short plist fails closed");

    // Valid header + tampered trailer root index out of range fails closed.
    auto bad_root = unhex(
        "62706c6973743030100108"
        "000000000000010100000000000000010000000000000005000000000000000a");
    check(throws_argument([&] { (void)aw::decode_bplist(bad_root); }),
          "out-of-range root object index fails closed");

    aw::BplistValue empty = aw::BplistValue::make_dictionary({});
    check(aw::decode_bplist(aw::encode_bplist(empty)).dictionary.empty(),
          "an empty dictionary round-trips to an empty dictionary");

    check(throws_argument([] {
        aw::BplistValue real = aw::BplistValue{};
        real.type = aw::BplistValue::Type::real;
        real.real = std::numeric_limits<double>::infinity();
        (void)aw::encode_bplist(real);
    }), "a non-finite real fails closed");

    // Depth beyond the bounded graph is rejected.
    aw::BplistValue deep = integer(1);
    for (int index = 0; index < 80; ++index) deep = aw::BplistValue::make_array({deep});
    check(throws_argument([&] { (void)aw::encode_bplist(deep); }), "a too-deep graph fails closed");
}

int main() {
    test_integer_widths_vector();
    test_null_values_vector();
    test_deterministic_dictionary();
    test_synthetic_plistlib_vectors();
    test_failures();
    std::puts("bplist ok");
    return 0;
}
