#include "aw/json_value.hpp"

#include <cstdio>
#include <stdexcept>
#include <string>

namespace {

void check(bool condition, const char* message) {
    if (!condition) {
        std::fputs(message, stderr);
        std::exit(1);
    }
}

template <typename Fn>
bool throws_argument(Fn&& fn) {
    try {
        fn();
    } catch (const std::invalid_argument&) {
        return true;
    }
    return false;
}

}  // namespace

int main() {
    const auto value = aw::parse_json(R"({"b":1,"a":[true,null,"x\ny",4],"c":{"z":-2}})");
    check(value.type == aw::JsonValue::Type::object && value.object.size() == 3, "the object parses");
    check(value.find("c") != nullptr && value.find("c")->type == aw::JsonValue::Type::object,
          "nested objects parse");
    check(value.find("c")->object.at(0).value.type == aw::JsonValue::Type::integer, "integers parse");
    const auto& array = *value.find("a");
    check(array.array.size() == 4 && array.array.at(0).boolean && array.array.at(1).type == aw::JsonValue::Type::null_value &&
              array.array.at(2).string == "x\ny",
          "arrays, nulls and escapes parse");

    // Canonical form sorts keys and drops whitespace.
    const auto canonical = aw::canonical_json(value);
    check(canonical == R"({"a":[true,null,"x\ny",4],"b":1,"c":{"z":-2}})", "the canonical form sorts keys");

    // Canonical output reparses and re-canonicalizes to itself.
    check(aw::canonical_json(aw::parse_json(canonical)) == canonical, "the canonical form is a fixed point");

    // Surrogate pairs and unicode escapes.
    const auto escaped = aw::parse_json(R"("\uD83D\uDE00")");
    check(escaped.type == aw::JsonValue::Type::string && escaped.string == "\xF0\x9F\x98\x80",
          "surrogate pairs decode to UTF-8");

    // Malformed input fails closed.
    check(throws_argument([] { (void)aw::parse_json("{\"a\":}"); }), "a missing value fails");
    check(throws_argument([] { (void)aw::parse_json("{\"a\":1} garbage"); }), "trailing content fails");
    check(throws_argument([] { (void)aw::parse_json("[1,"); }), "an unterminated array fails");
    // A non-integral real has no canonical form.
    check(throws_argument([] { (void)aw::canonical_json(aw::parse_json("[1.5]")); }),
          "non-integral reals refuse canonical form");

    std::puts("json value ok");
    return 0;
}
