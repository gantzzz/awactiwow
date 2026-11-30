// Offline fuzz harness for the wire parsers. Not part of CTest: run it
// manually with a libFuzzer-capable compiler:
//   c++ -std=c++20 -fsanitize=fuzzer,address -I include \
//       tools/fuzz_parsers.cpp src/bplist.cpp src/json_value.cpp \
//       src/activation_canonical.cpp src/activation_archive.cpp -o fuzz_parsers
//   ./fuzz_parsers -max_total_time=60
#include "aw/activation_archive.hpp"
#include "aw/activation_canonical.hpp"
#include "aw/bplist.hpp"
#include "aw/json_value.hpp"

#include <cstdint>
#include <span>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::span<const std::uint8_t> bytes(data, size);
    // The parsers must fail closed on arbitrary input, never crash.
    try {
        (void)aw::decode_bplist(bytes);
    } catch (const std::exception&) {
    }
    try {
        const auto value = aw::decode_bplist(bytes);
        (void)aw::encode_bplist(value);  // decode/encode round-trips must not crash either
    } catch (const std::exception&) {
    }
    try {
        (void)aw::parse_json(std::string_view(reinterpret_cast<const char*>(data), size));
    } catch (const std::exception&) {
    }
    try {
        (void)aw::parse_xml_plist(bytes);
    } catch (const std::exception&) {
    }
    try {
        (void)aw::decode_activation_response_headers(bytes);
    } catch (const std::exception&) {
    }
    try {
        (void)aw::canonicalize_activation_response(bytes, "bplist");
    } catch (const std::exception&) {
    }
    return 0;
}
