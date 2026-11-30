#include "aw/activation_canonical.hpp"

#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "aw/bplist.hpp"

namespace aw {
namespace {

constexpr std::size_t kMaxXmlPlistBytes = 1024 * 1024;
constexpr int kMaxXmlDepth = 128;

constexpr std::string_view kApplePlistHeader =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
    "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
    "<plist version=\"1.0\">\n";
constexpr std::string_view kApplePlistFooter = "</plist>\n";

constexpr std::string_view kBase64Alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int base64_decode_char(unsigned char ch) {
    if (ch >= 'A' && ch <= 'Z') {
        return ch - 'A';
    }
    if (ch >= 'a' && ch <= 'z') {
        return 26 + (ch - 'a');
    }
    if (ch >= '0' && ch <= '9') {
        return 52 + (ch - '0');
    }
    if (ch == '+') {
        return 62;
    }
    if (ch == '/') {
        return 63;
    }
    return -1;
}

std::vector<std::uint8_t> decode_plist_base64(std::string_view raw) {
    std::string cleaned;
    cleaned.reserve(raw.size());
    for (unsigned char ch : raw) {
        if (ch <= 0x20) {
            continue;
        }
        cleaned.push_back(static_cast<char>(ch));
    }

    if (cleaned.empty()) {
        return {};
    }
    if (cleaned.size() % 4 != 0) {
        throw std::invalid_argument("invalid base64 length in XML plist <data>");
    }

    std::vector<std::uint8_t> out;
    out.reserve((cleaned.size() / 4) * 3);

    for (std::size_t i = 0; i < cleaned.size(); i += 4) {
        const bool last_block = (i + 4 == cleaned.size());
        const unsigned char c0 = static_cast<unsigned char>(cleaned[i]);
        const unsigned char c1 = static_cast<unsigned char>(cleaned[i + 1]);
        const unsigned char c2 = static_cast<unsigned char>(cleaned[i + 2]);
        const unsigned char c3 = static_cast<unsigned char>(cleaned[i + 3]);

        const int v0 = base64_decode_char(c0);
        const int v1 = base64_decode_char(c1);
        if (v0 < 0 || v1 < 0) {
            throw std::invalid_argument("invalid base64 character in XML plist <data>");
        }

        if (c2 == '=') {
            if (!last_block || c3 != '=') {
                throw std::invalid_argument("invalid base64 padding in XML plist <data>");
            }
            out.push_back(static_cast<std::uint8_t>((v0 << 2) | (v1 >> 4)));
            break;
        }

        const int v2 = base64_decode_char(c2);
        if (v2 < 0) {
            throw std::invalid_argument("invalid base64 character in XML plist <data>");
        }

        if (c3 == '=') {
            if (!last_block) {
                throw std::invalid_argument("invalid base64 padding in XML plist <data>");
            }
            out.push_back(static_cast<std::uint8_t>((v0 << 2) | (v1 >> 4)));
            out.push_back(static_cast<std::uint8_t>(((v1 & 0x0F) << 4) | (v2 >> 2)));
            break;
        }

        const int v3 = base64_decode_char(c3);
        if (v3 < 0) {
            throw std::invalid_argument("invalid base64 character in XML plist <data>");
        }
        out.push_back(static_cast<std::uint8_t>((v0 << 2) | (v1 >> 4)));
        out.push_back(static_cast<std::uint8_t>(((v1 & 0x0F) << 4) | (v2 >> 2)));
        out.push_back(static_cast<std::uint8_t>(((v2 & 0x03) << 6) | v3));
    }

    return out;
}

std::string encode_base64(std::span<const std::uint8_t> data) {
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    for (std::size_t i = 0; i < data.size(); i += 3) {
        const std::uint32_t b0 = data[i];
        const bool has1 = (i + 1 < data.size());
        const bool has2 = (i + 2 < data.size());
        const std::uint32_t b1 = has1 ? data[i + 1] : 0;
        const std::uint32_t b2 = has2 ? data[i + 2] : 0;
        const std::uint32_t triple = (b0 << 16) | (b1 << 8) | b2;

        out.push_back(kBase64Alphabet[(triple >> 18) & 0x3F]);
        out.push_back(kBase64Alphabet[(triple >> 12) & 0x3F]);
        out.push_back(has1 ? kBase64Alphabet[(triple >> 6) & 0x3F] : '=');
        out.push_back(has2 ? kBase64Alphabet[triple & 0x3F] : '=');
    }
    return out;
}

std::string unescape_xml_text(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    std::size_t i = 0;
    while (i < input.size()) {
        if (input[i] != '&') {
            out.push_back(input[i]);
            ++i;
            continue;
        }
        std::size_t scan = i + 1;
        while (scan < input.size() && input[scan] != ';' && input[scan] != '&' &&
               input[scan] != '<' && static_cast<unsigned char>(input[scan]) > 0x20) {
            ++scan;
        }
        if (scan >= input.size() || input[scan] != ';') {
            out.push_back('&');
            ++i;
            continue;
        }

        const std::string_view entity = input.substr(i + 1, scan - (i + 1));
        if (entity == "amp") {
            out.push_back('&');
        } else if (entity == "lt") {
            out.push_back('<');
        } else if (entity == "gt") {
            out.push_back('>');
        } else if (entity == "quot") {
            out.push_back('"');
        } else if (entity == "apos") {
            out.push_back('\'');
        } else if (entity.size() >= 3 && entity[0] == '#' &&
                   (entity[1] == 'x' || entity[1] == 'X')) {
            unsigned int code = 0;
            for (std::size_t k = 2; k < entity.size(); ++k) {
                const char ch = entity[k];
                unsigned int digit = 0;
                if (ch >= '0' && ch <= '9') {
                    digit = static_cast<unsigned int>(ch - '0');
                } else if (ch >= 'a' && ch <= 'f') {
                    digit = static_cast<unsigned int>(10 + (ch - 'a'));
                } else if (ch >= 'A' && ch <= 'F') {
                    digit = static_cast<unsigned int>(10 + (ch - 'A'));
                } else {
                    throw std::invalid_argument("invalid hex character reference in XML plist");
                }
                code = (code << 4) | digit;
                if (code > 0xFFU) {
                    throw std::invalid_argument("character reference out of byte range");
                }
            }
            out.push_back(static_cast<char>(static_cast<unsigned char>(code)));
        } else if (entity.size() >= 2 && entity[0] == '#') {
            unsigned int code = 0;
            for (std::size_t k = 1; k < entity.size(); ++k) {
                const char ch = entity[k];
                if (ch < '0' || ch > '9') {
                    throw std::invalid_argument("invalid decimal character reference in XML plist");
                }
                code = code * 10U + static_cast<unsigned int>(ch - '0');
                if (code > 0xFFU) {
                    throw std::invalid_argument("character reference out of byte range");
                }
            }
            out.push_back(static_cast<char>(static_cast<unsigned char>(code)));
        } else {
            throw std::invalid_argument("unknown XML entity in plist: &" + std::string(entity) + ";");
        }
        i = scan + 1;
    }
    return out;
}

class XmlPlistParser {
public:
    explicit XmlPlistParser(std::string_view src) : src_(src) {}

    BplistValue parse() {
        skip_prolog();
        if (!starts_with("<plist")) {
            throw std::invalid_argument("expected <plist> root element");
        }
        pos_ += 6;
        if (eof() || (!is_space(peek()) && peek() != '>')) {
            throw std::invalid_argument("malformed <plist> opening tag");
        }
        bool self_closing = false;
        skip_tag_attributes(self_closing);
        if (self_closing) {
            throw std::invalid_argument("empty self-closing <plist/> element");
        }

        skip_ws_and_comments();
        BplistValue root = parse_value(0);
        skip_ws_and_comments();

        if (!consume_closing_tag("plist")) {
            throw std::invalid_argument("expected </plist> closing tag");
        }
        skip_ws_and_comments();
        if (!eof()) {
            throw std::invalid_argument("unexpected trailing content after </plist>");
        }
        return root;
    }

private:
    std::string_view src_;
    std::size_t pos_ = 0;

    bool eof() const { return pos_ >= src_.size(); }
    char peek() const { return src_[pos_]; }

    static bool is_space(char ch) {
        return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
    }

    bool starts_with(std::string_view prefix) const {
        return src_.substr(pos_).starts_with(prefix);
    }

    void skip_ws() {
        while (!eof() && is_space(peek())) {
            ++pos_;
        }
    }

    void skip_comment() {
        pos_ += 4;  // "<!--"
        const std::size_t end = src_.find("-->", pos_);
        if (end == std::string_view::npos) {
            throw std::invalid_argument("unterminated XML comment");
        }
        pos_ = end + 3;
    }

    void skip_pi() {
        pos_ += 2;  // "<?"
        const std::size_t end = src_.find("?>", pos_);
        if (end == std::string_view::npos) {
            throw std::invalid_argument("unterminated XML processing instruction");
        }
        pos_ = end + 2;
    }

    void skip_doctype() {
        pos_ += 9;  // "<!DOCTYPE"
        int bracket_depth = 0;
        char quote = '\0';
        while (!eof()) {
            const char ch = src_[pos_++];
            if (quote != '\0') {
                if (ch == quote) {
                    quote = '\0';
                }
                continue;
            }
            if (ch == '"' || ch == '\'') {
                quote = ch;
            } else if (ch == '[') {
                ++bracket_depth;
            } else if (ch == ']') {
                if (bracket_depth > 0) {
                    --bracket_depth;
                }
            } else if (ch == '>' && bracket_depth == 0) {
                return;
            }
        }
        throw std::invalid_argument("unterminated DOCTYPE declaration");
    }

    void skip_ws_and_comments() {
        while (!eof()) {
            skip_ws();
            if (starts_with("<!--")) {
                skip_comment();
            } else {
                break;
            }
        }
    }

    void skip_prolog() {
        while (!eof()) {
            skip_ws();
            if (starts_with("<?")) {
                skip_pi();
            } else if (starts_with("<!--")) {
                skip_comment();
            } else if (starts_with("<!DOCTYPE")) {
                skip_doctype();
            } else {
                break;
            }
        }
    }

    void skip_tag_attributes(bool& self_closing) {
        self_closing = false;
        char quote = '\0';
        while (!eof()) {
            const char ch = src_[pos_++];
            if (quote != '\0') {
                if (ch == quote) {
                    quote = '\0';
                }
                continue;
            }
            if (ch == '"' || ch == '\'') {
                quote = ch;
            } else if (ch == '/' && !eof() && peek() == '>') {
                ++pos_;
                self_closing = true;
                return;
            } else if (ch == '>') {
                return;
            }
        }
        throw std::invalid_argument("unterminated XML start tag");
    }

    std::string_view read_tag_name() {
        const std::size_t start = pos_;
        while (!eof()) {
            const char ch = peek();
            if (is_space(ch) || ch == '>' || ch == '/') {
                break;
            }
            ++pos_;
        }
        if (pos_ == start) {
            throw std::invalid_argument("empty XML tag name");
        }
        return src_.substr(start, pos_ - start);
    }

    bool consume_closing_tag(std::string_view expected_name) {
        if (!starts_with("</")) {
            return false;
        }
        const std::size_t saved = pos_;
        pos_ += 2;
        if (!src_.substr(pos_).starts_with(expected_name)) {
            pos_ = saved;
            return false;
        }
        pos_ += expected_name.size();
        skip_ws();
        if (eof() || peek() != '>') {
            pos_ = saved;
            return false;
        }
        ++pos_;
        return true;
    }

    std::string_view read_text_until_close(std::string_view tag_name) {
        const std::size_t start = pos_;
        while (!eof()) {
            const std::size_t lt = src_.find('<', pos_);
            if (lt == std::string_view::npos) {
                throw std::invalid_argument("unterminated <" + std::string(tag_name) + "> element");
            }
            pos_ = lt;
            if (consume_closing_tag(tag_name)) {
                return src_.substr(start, lt - start);
            }
            throw std::invalid_argument("unexpected '<' inside <" + std::string(tag_name) + ">");
        }
        throw std::invalid_argument("unterminated <" + std::string(tag_name) + "> element");
    }

    BplistValue parse_value(int depth) {
        if (depth > kMaxXmlDepth) {
            throw std::invalid_argument("XML plist nesting depth exceeded");
        }
        skip_ws_and_comments();
        if (eof() || peek() != '<' || starts_with("</")) {
            throw std::invalid_argument("expected XML plist value element");
        }
        ++pos_;
        const std::string_view tag = read_tag_name();
        bool self_closing = false;
        skip_tag_attributes(self_closing);

        if (tag == "dict") {
            if (self_closing) {
                return BplistValue::make_dictionary({});
            }
            std::map<std::string, BplistValue> sorted_entries;
            while (true) {
                skip_ws_and_comments();
                if (consume_closing_tag("dict")) {
                    break;
                }
                if (!starts_with("<key")) {
                    throw std::invalid_argument("expected <key> inside <dict>");
                }
                pos_ += 4;
                if (eof() || (!is_space(peek()) && peek() != '>' && peek() != '/')) {
                    throw std::invalid_argument("malformed <key> tag inside <dict>");
                }
                bool key_self_closing = false;
                skip_tag_attributes(key_self_closing);
                std::string key =
                    key_self_closing ? std::string{} : unescape_xml_text(read_text_until_close("key"));
                skip_ws_and_comments();
                BplistValue val = parse_value(depth + 1);
                sorted_entries.insert_or_assign(std::move(key), std::move(val));
            }
            std::vector<BplistValue::Entry> entries;
            entries.reserve(sorted_entries.size());
            for (auto& [k, v] : sorted_entries) {
                entries.push_back(BplistValue::Entry{k, std::move(v)});
            }
            return BplistValue::make_dictionary(std::move(entries));
        }

        if (tag == "array") {
            if (self_closing) {
                return BplistValue::make_array({});
            }
            std::vector<BplistValue> items;
            while (true) {
                skip_ws_and_comments();
                if (consume_closing_tag("array")) {
                    break;
                }
                items.push_back(parse_value(depth + 1));
            }
            return BplistValue::make_array(std::move(items));
        }

        if (tag == "string") {
            if (self_closing) {
                return BplistValue::make_string({});
            }
            return BplistValue::make_string(unescape_xml_text(read_text_until_close("string")));
        }

        if (tag == "data") {
            if (self_closing) {
                BplistValue val;
                val.type = BplistValue::Type::data;
                return val;
            }
            BplistValue val;
            val.type = BplistValue::Type::data;
            val.data = decode_plist_base64(read_text_until_close("data"));
            return val;
        }

        if (tag == "true" || tag == "false") {
            const bool bool_val = (tag == "true");
            if (!self_closing) {
                skip_ws();
                if (!consume_closing_tag(tag)) {
                    throw std::invalid_argument("expected closing tag for boolean element");
                }
            }
            return BplistValue::make_boolean(bool_val);
        }

        if (tag == "integer") {
            if (self_closing) {
                throw std::invalid_argument("empty <integer/> element");
            }
            const std::string text = unescape_xml_text(read_text_until_close("integer"));
            if (text.empty()) {
                throw std::invalid_argument("empty <integer> element");
            }
            std::size_t parsed_len = 0;
            long long parsed = 0;
            try {
                parsed = std::stoll(text, &parsed_len, 10);
            } catch (const std::exception&) {
                throw std::invalid_argument("invalid <integer> value");
            }
            if (parsed_len != text.size()) {
                throw std::invalid_argument("trailing characters in <integer> value");
            }
            return BplistValue::make_integer(static_cast<std::int64_t>(parsed));
        }

        if (tag == "real") {
            if (self_closing) {
                throw std::invalid_argument("empty <real/> element");
            }
            const std::string text = unescape_xml_text(read_text_until_close("real"));
            if (text.empty()) {
                throw std::invalid_argument("empty <real> element");
            }
            std::size_t parsed_len = 0;
            double parsed = 0.0;
            try {
                parsed = std::stod(text, &parsed_len);
            } catch (const std::exception&) {
                throw std::invalid_argument("invalid <real> value");
            }
            if (parsed_len != text.size()) {
                throw std::invalid_argument("trailing characters in <real> value");
            }
            return BplistValue::make_real(parsed);
        }

        throw std::invalid_argument("unsupported XML plist tag: <" + std::string(tag) + ">");
    }
};

void append_xml_escaped(std::string& out, std::string_view text) {
    for (char ch : text) {
        if (ch == '&') {
            out.append("&amp;");
        } else if (ch == '<') {
            out.append("&lt;");
        } else if (ch == '>') {
            out.append("&gt;");
        } else {
            out.push_back(ch);
        }
    }
}

void append_tabs(std::string& out, int depth) {
    out.append(static_cast<std::size_t>(depth), '\t');
}

void serialize_xml_value(std::string& out, const BplistValue& val, int depth) {
    switch (val.type) {
        case BplistValue::Type::dictionary: {
            append_tabs(out, depth);
            out.append("<dict>\n");
            for (const auto& entry : val.dictionary) {
                append_tabs(out, depth + 1);
                out.append("<key>");
                append_xml_escaped(out, entry.key);
                out.append("</key>\n");
                serialize_xml_value(out, entry.value, depth + 1);
            }
            append_tabs(out, depth);
            out.append("</dict>\n");
            break;
        }
        case BplistValue::Type::array: {
            append_tabs(out, depth);
            out.append("<array>\n");
            for (const auto& item : val.array) {
                serialize_xml_value(out, item, depth + 1);
            }
            append_tabs(out, depth);
            out.append("</array>\n");
            break;
        }
        case BplistValue::Type::string: {
            append_tabs(out, depth);
            out.append("<string>");
            append_xml_escaped(out, val.string);
            out.append("</string>\n");
            break;
        }
        case BplistValue::Type::boolean: {
            append_tabs(out, depth);
            out.append(val.boolean ? "<true/>\n" : "<false/>\n");
            break;
        }
        case BplistValue::Type::integer: {
            append_tabs(out, depth);
            out.append("<integer>");
            out.append(std::to_string(val.integer));
            out.append("</integer>\n");
            break;
        }
        case BplistValue::Type::real: {
            append_tabs(out, depth);
            out.append("<real>");
            out.append(std::to_string(val.real));
            out.append("</real>\n");
            break;
        }
        case BplistValue::Type::data: {
            append_tabs(out, depth);
            out.append("<data>\n");
            const std::string b64 = encode_base64(val.data);
            for (std::size_t pos = 0; pos < b64.size(); pos += 68) {
                const std::size_t chunk_len = std::min<std::size_t>(68, b64.size() - pos);
                append_tabs(out, depth);
                out.append(b64.data() + pos, chunk_len);
                out.push_back('\n');
            }
            append_tabs(out, depth);
            out.append("</data>\n");
            break;
        }
        case BplistValue::Type::null_value:
        case BplistValue::Type::uid:
            throw std::invalid_argument("cannot serialize null or UID value in Apple XML plist");
    }
}

const BplistValue* find_entry(const BplistValue& dict, std::string_view key) {
    if (dict.type != BplistValue::Type::dictionary) {
        return nullptr;
    }
    for (const auto& entry : dict.dictionary) {
        if (entry.key == key) {
            return &entry.value;
        }
    }
    return nullptr;
}

}  // namespace

BplistValue parse_xml_plist(std::span<const std::uint8_t> body) {
    if (body.empty() || body.size() > kMaxXmlPlistBytes) {
        throw std::invalid_argument("XML plist input is empty or exceeds 1 MiB limit");
    }
    std::string_view text(reinterpret_cast<const char*>(body.data()), body.size());
    XmlPlistParser parser(text);
    return parser.parse();
}

std::vector<std::uint8_t> write_apple_xml_plist(const BplistValue& root) {
    std::string out;
    out.reserve(512);
    out.append(kApplePlistHeader);
    serialize_xml_value(out, root, 0);
    out.append(kApplePlistFooter);
    return std::vector<std::uint8_t>(out.begin(), out.end());
}

ActivationDeliveryResult canonicalize_activation_response(std::span<const std::uint8_t> body,
                                                          const std::string& variant) {
    ActivationDeliveryResult result;
    result.body.assign(body.begin(), body.end());
    result.variant = variant;
    result.input_length = body.size();
    result.changed = false;

    if (body.empty()) {
        result.note = "empty body";
        return result;
    }
    if (variant == "raw") {
        result.note = "variant=raw";
        return result;
    }
    if (body.size() > kMaxXmlPlistBytes) {
        result.note = "not an ActivationRecord container";
        return result;
    }

    std::size_t first_non_ws = 0;
    while (first_non_ws < body.size() && body[first_non_ws] <= 0x20) {
        ++first_non_ws;
    }
    if (first_non_ws >= body.size() || body[first_non_ws] != '<') {
        result.note = "not an ActivationRecord container";
        return result;
    }

    try {
        BplistValue parsed = parse_xml_plist(body);
        if (parsed.type != BplistValue::Type::dictionary) {
            result.note = "not an ActivationRecord container";
            return result;
        }
        const BplistValue* record = find_entry(parsed, "ActivationRecord");
        if (record == nullptr) {
            result.note = "not an ActivationRecord container";
            return result;
        }

        if (variant == "xml") {
            result.body = write_apple_xml_plist(parsed);
        } else if (variant == "record-xml") {
            result.body = write_apple_xml_plist(*record);
        } else if (variant == "record-bplist") {
            result.body = encode_bplist(*record);
        } else if (variant == "record-noudc-bplist") {
            if (record->type != BplistValue::Type::dictionary) {
                result.note = "container has no record value";
                return result;
            }
            BplistValue filtered = BplistValue::make_dictionary({});
            filtered.dictionary.reserve(record->dictionary.size());
            for (const auto& entry : record->dictionary) {
                if (entry.key != "UniqueDeviceCertificate") {
                    filtered.dictionary.push_back(entry);
                }
            }
            result.body = encode_bplist(filtered);
        } else {
            result.body = encode_bplist(parsed);
        }

        result.changed = true;
        result.note.clear();
    } catch (const std::exception& e) {
        result.body.assign(body.begin(), body.end());
        result.changed = false;
        result.note = e.what();
    }

    return result;
}

}  // namespace aw
