#include "aw/json_value.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <locale>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kMaxJsonDepth = 64;

[[nodiscard]] bool is_json_whitespace(char ch) {
    return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r';
}

[[nodiscard]] bool is_ascii_digit(char ch) {
    return ch >= '0' && ch <= '9';
}

void append_utf8(std::string& out, std::uint32_t cp) {
    if (cp <= 0x7FU) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFU) {
        out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0xFFFFU) {
        out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else {
        out.push_back(static_cast<char>(0xF0U | (cp >> 18U)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
}

[[nodiscard]] std::uint16_t parse_hex4(std::string_view text, std::size_t pos) {
    if (pos + 4 > text.size()) {
        throw std::invalid_argument("json: truncated \\uXXXX escape");
    }
    std::uint16_t value = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        const char ch = text[pos + i];
        std::uint16_t nibble = 0;
        if (ch >= '0' && ch <= '9') {
            nibble = static_cast<std::uint16_t>(ch - '0');
        } else if (ch >= 'a' && ch <= 'f') {
            nibble = static_cast<std::uint16_t>(10 + (ch - 'a'));
        } else if (ch >= 'A' && ch <= 'F') {
            nibble = static_cast<std::uint16_t>(10 + (ch - 'A'));
        } else {
            throw std::invalid_argument("json: invalid hex digit in \\uXXXX escape");
        }
        value = static_cast<std::uint16_t>((value << 4U) | nibble);
    }
    return value;
}

class JsonParser {
public:
    explicit JsonParser(std::string_view text) : text_(text) {}

    [[nodiscard]] JsonValue parse() {
        skip_ws();
        JsonValue root = parse_value(0);
        skip_ws();
        if (pos_ != text_.size()) {
            throw std::invalid_argument("json: trailing content after root value");
        }
        return root;
    }

private:
    std::string_view text_;
    std::size_t pos_ = 0;

    void skip_ws() {
        while (pos_ < text_.size() && is_json_whitespace(text_[pos_])) {
            ++pos_;
        }
    }

    [[nodiscard]] char peek() const {
        if (pos_ >= text_.size()) {
            throw std::invalid_argument("json: unexpected end of input");
        }
        return text_[pos_];
    }

    [[nodiscard]] JsonValue parse_value(std::size_t depth) {
        if (depth > kMaxJsonDepth) {
            throw std::invalid_argument("json: maximum nesting depth exceeded");
        }
        skip_ws();
        const char ch = peek();
        if (ch == '{') {
            return parse_object(depth);
        }
        if (ch == '[') {
            return parse_array(depth);
        }
        if (ch == '"') {
            return JsonValue::make_string(parse_string());
        }
        if (ch == 't') {
            consume_literal("true");
            return JsonValue::make_boolean(true);
        }
        if (ch == 'f') {
            consume_literal("false");
            return JsonValue::make_boolean(false);
        }
        if (ch == 'n') {
            consume_literal("null");
            return JsonValue{};
        }
        if (ch == '-' || is_ascii_digit(ch)) {
            return parse_number();
        }
        throw std::invalid_argument("json: unexpected token");
    }

    void consume_literal(std::string_view lit) {
        if (text_.substr(pos_, lit.size()) != lit) {
            throw std::invalid_argument("json: invalid literal");
        }
        pos_ += lit.size();
    }

    [[nodiscard]] std::string parse_string() {
        if (peek() != '"') {
            throw std::invalid_argument("json: expected '\"'");
        }
        ++pos_;
        std::string out;
        while (pos_ < text_.size()) {
            const char ch = text_[pos_++];
            if (ch == '"') {
                return out;
            }
            if (static_cast<unsigned char>(ch) < 0x20U) {
                throw std::invalid_argument("json: unescaped control character in string");
            }
            if (ch != '\\') {
                out.push_back(ch);
                continue;
            }
            if (pos_ >= text_.size()) {
                throw std::invalid_argument("json: truncated escape sequence");
            }
            const char esc = text_[pos_++];
            switch (esc) {
                case '"':
                    out.push_back('"');
                    break;
                case '\\':
                    out.push_back('\\');
                    break;
                case '/':
                    out.push_back('/');
                    break;
                case 'b':
                    out.push_back('\b');
                    break;
                case 'f':
                    out.push_back('\f');
                    break;
                case 'n':
                    out.push_back('\n');
                    break;
                case 'r':
                    out.push_back('\r');
                    break;
                case 't':
                    out.push_back('\t');
                    break;
                case 'u': {
                    const std::uint16_t code = parse_hex4(text_, pos_);
                    pos_ += 4;
                    if (code >= 0xD800U && code <= 0xDBFFU && pos_ + 6 <= text_.size() &&
                        text_[pos_] == '\\' && text_[pos_ + 1] == 'u') {
                        const std::uint16_t low = parse_hex4(text_, pos_ + 2);
                        if (low >= 0xDC00U && low <= 0xDFFFU) {
                            pos_ += 6;
                            const std::uint32_t combined =
                                0x10000U + ((static_cast<std::uint32_t>(code) - 0xD800U) << 10U) +
                                (static_cast<std::uint32_t>(low) - 0xDC00U);
                            append_utf8(out, combined);
                            break;
                        }
                    }
                    append_utf8(out, code);
                    break;
                }
                default:
                    throw std::invalid_argument("json: unsupported escape sequence");
            }
        }
        throw std::invalid_argument("json: unterminated string");
    }

    [[nodiscard]] JsonValue parse_number() {
        const std::size_t start = pos_;
        if (pos_ < text_.size() && text_[pos_] == '-') {
            ++pos_;
        }
        if (pos_ >= text_.size() || !is_ascii_digit(text_[pos_])) {
            throw std::invalid_argument("json: invalid number");
        }
        while (pos_ < text_.size() && is_ascii_digit(text_[pos_])) {
            ++pos_;
        }

        bool is_real = false;
        if (pos_ < text_.size() && text_[pos_] == '.') {
            is_real = true;
            ++pos_;
            while (pos_ < text_.size() && is_ascii_digit(text_[pos_])) {
                ++pos_;
            }
        }
        if (pos_ < text_.size() && (text_[pos_] == 'e' || text_[pos_] == 'E')) {
            is_real = true;
            ++pos_;
            if (pos_ < text_.size() && (text_[pos_] == '+' || text_[pos_] == '-')) {
                ++pos_;
            }
            while (pos_ < text_.size() && is_ascii_digit(text_[pos_])) {
                ++pos_;
            }
        }

        const char* begin_ptr = text_.data() + start;
        const char* end_ptr = text_.data() + pos_;

        if (!is_real) {
            std::int64_t val = 0;
            const auto [ptr, ec] = std::from_chars(begin_ptr, end_ptr, val);
            if (ec != std::errc{} || ptr != end_ptr) {
                throw std::invalid_argument("json: integer overflow or invalid integer");
            }
            return JsonValue::make_integer(val);
        }

        double val = 0.0;
        std::istringstream iss(std::string(begin_ptr, end_ptr));
        iss.imbue(std::locale::classic());
        iss >> val;
        if (iss.fail() || !iss.eof() || !std::isfinite(val)) {
            throw std::invalid_argument("json: invalid or out-of-range real number");
        }
        JsonValue out;
        out.type = JsonValue::Type::real;
        out.real = val;
        return out;
    }

    [[nodiscard]] JsonValue parse_array(std::size_t depth) {
        ++pos_;  // '['
        skip_ws();
        std::vector<JsonValue> elements;
        if (pos_ < text_.size() && text_[pos_] == ']') {
            ++pos_;
            return JsonValue::make_array(std::move(elements));
        }
        while (true) {
            elements.push_back(parse_value(depth + 1));
            skip_ws();
            const char ch = peek();
            if (ch == ']') {
                ++pos_;
                return JsonValue::make_array(std::move(elements));
            }
            if (ch != ',') {
                throw std::invalid_argument("json: expected ',' or ']' in array");
            }
            ++pos_;
        }
    }

    [[nodiscard]] JsonValue parse_object(std::size_t depth) {
        ++pos_;  // '{'
        skip_ws();
        std::vector<JsonValue::Member> members;
        if (pos_ < text_.size() && text_[pos_] == '}') {
            ++pos_;
            return JsonValue::make_object(std::move(members));
        }
        while (true) {
            skip_ws();
            if (peek() != '"') {
                throw std::invalid_argument("json: expected string key in object");
            }
            std::string key = parse_string();
            skip_ws();
            if (peek() != ':') {
                throw std::invalid_argument("json: expected ':' after object key");
            }
            ++pos_;
            JsonValue val = parse_value(depth + 1);
            members.push_back(JsonValue::Member{std::move(key), std::move(val)});
            skip_ws();
            const char ch = peek();
            if (ch == '}') {
                ++pos_;
                return JsonValue::make_object(std::move(members));
            }
            if (ch != ',') {
                throw std::invalid_argument("json: expected ',' or '}' in object");
            }
            ++pos_;
        }
    }
};

void append_escaped_string(std::string& out, std::string_view s) {
    static constexpr std::array<char, 16> kHexDigits = {
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};

    out.push_back('"');
    for (unsigned char ch : s) {
        switch (ch) {
            case '"':
                out.append("\\\"");
                break;
            case '\\':
                out.append("\\\\");
                break;
            case '\b':
                out.append("\\b");
                break;
            case '\f':
                out.append("\\f");
                break;
            case '\n':
                out.append("\\n");
                break;
            case '\r':
                out.append("\\r");
                break;
            case '\t':
                out.append("\\t");
                break;
            default:
                if (ch < 0x20U) {
                    out.append("\\u00");
                    out.push_back(kHexDigits[(ch >> 4U) & 0x0FU]);
                    out.push_back(kHexDigits[ch & 0x0FU]);
                } else {
                    out.push_back(static_cast<char>(ch));
                }
                break;
        }
    }
    out.push_back('"');
}

void write_canonical(std::string& out, const JsonValue& value) {
    switch (value.type) {
        case JsonValue::Type::null_value:
            out.append("null");
            break;
        case JsonValue::Type::boolean:
            out.append(value.boolean ? "true" : "false");
            break;
        case JsonValue::Type::integer: {
            std::array<char, 32> buf{};
            const auto [ptr, ec] = std::to_chars(buf.data(), buf.data() + buf.size(), value.integer);
            if (ec != std::errc{}) {
                throw std::invalid_argument("json: failed to format integer");
            }
            out.append(buf.data(), static_cast<std::size_t>(ptr - buf.data()));
            break;
        }
        case JsonValue::Type::real: {
            if (!std::isfinite(value.real) || value.real != std::floor(value.real)) {
                throw std::invalid_argument("json: canonical JSON requires finite integral real values");
            }
            constexpr double kMinLongLong = static_cast<double>(std::numeric_limits<long long>::min());
            constexpr double kUpperBound = 9223372036854775808.0;  // 2^63
            if (value.real < kMinLongLong || value.real >= kUpperBound) {
                throw std::invalid_argument("json: real value out of integer range for canonical JSON");
            }
            std::array<char, 32> buf{};
            const auto as_ll = static_cast<long long>(value.real);
            const auto [ptr, ec] = std::to_chars(buf.data(), buf.data() + buf.size(), as_ll);
            if (ec != std::errc{}) {
                throw std::invalid_argument("json: failed to format real value");
            }
            out.append(buf.data(), static_cast<std::size_t>(ptr - buf.data()));
            break;
        }
        case JsonValue::Type::string:
            append_escaped_string(out, value.string);
            break;
        case JsonValue::Type::array:
            out.push_back('[');
            for (std::size_t i = 0; i < value.array.size(); ++i) {
                if (i > 0) {
                    out.push_back(',');
                }
                write_canonical(out, value.array[i]);
            }
            out.push_back(']');
            break;
        case JsonValue::Type::object: {
            std::vector<const JsonValue::Member*> sorted;
            sorted.reserve(value.object.size());
            for (const auto& member : value.object) {
                sorted.push_back(&member);
            }
            std::sort(sorted.begin(), sorted.end(),
                      [](const JsonValue::Member* a, const JsonValue::Member* b) {
                          return a->key < b->key;
                      });
            out.push_back('{');
            for (std::size_t i = 0; i < sorted.size(); ++i) {
                if (i > 0) {
                    out.push_back(',');
                }
                append_escaped_string(out, sorted[i]->key);
                out.push_back(':');
                write_canonical(out, sorted[i]->value);
            }
            out.push_back('}');
            break;
        }
    }
}

}  // namespace

JsonValue JsonValue::make_boolean(bool value) {
    JsonValue v;
    v.type = Type::boolean;
    v.boolean = value;
    return v;
}

JsonValue JsonValue::make_integer(std::int64_t value) {
    JsonValue v;
    v.type = Type::integer;
    v.integer = value;
    return v;
}

JsonValue JsonValue::make_string(std::string value) {
    JsonValue v;
    v.type = Type::string;
    v.string = std::move(value);
    return v;
}

JsonValue JsonValue::make_array(std::vector<JsonValue> value) {
    JsonValue v;
    v.type = Type::array;
    v.array = std::move(value);
    return v;
}

JsonValue JsonValue::make_object(std::vector<Member> value) {
    JsonValue v;
    v.type = Type::object;
    v.object = std::move(value);
    return v;
}

const JsonValue* JsonValue::find(const std::string& key) const {
    if (type != Type::object) {
        return nullptr;
    }
    for (const auto& member : object) {
        if (member.key == key) {
            return &member.value;
        }
    }
    return nullptr;
}

bool operator==(const JsonValue& lhs, const JsonValue& rhs) {
    if (lhs.type != rhs.type) {
        return false;
    }
    switch (lhs.type) {
        case JsonValue::Type::null_value:
            return true;
        case JsonValue::Type::boolean:
            return lhs.boolean == rhs.boolean;
        case JsonValue::Type::integer:
            return lhs.integer == rhs.integer;
        case JsonValue::Type::real:
            return lhs.real == rhs.real;
        case JsonValue::Type::string:
            return lhs.string == rhs.string;
        case JsonValue::Type::array:
            return lhs.array == rhs.array;
        case JsonValue::Type::object:
            return lhs.object == rhs.object;
    }
    return false;
}

JsonValue parse_json(std::string_view text) {
    JsonParser parser(text);
    return parser.parse();
}

std::string canonical_json(const JsonValue& value) {
    std::string out;
    write_canonical(out, value);
    return out;
}

}  // namespace aw
