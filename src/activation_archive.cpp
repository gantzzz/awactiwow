#include "aw/activation_archive.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

#include "aw/bplist.hpp"

namespace aw {
namespace {

constexpr std::size_t kMaxHeaders = 256;
constexpr std::size_t kMaxHeaderBytes = 65536;
constexpr std::size_t kMaxTotalHeaderBytes = 262144;
constexpr std::int64_t kArchiveVersion = 100000;
constexpr std::string_view kArchiveTopKey = "PBBridgeActivationRequestKey";
constexpr std::string_view kNullSentinel = "$null";
constexpr std::string_view kReservedHhaaKey = "__hhaa__";

char ascii_tolower(unsigned char ch) {
    if (ch >= 'A' && ch <= 'Z') {
        return static_cast<char>(ch - 'A' + 'a');
    }
    return static_cast<char>(ch);
}

std::string fold_ascii_lower(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (unsigned char ch : sv) {
        out.push_back(ascii_tolower(ch));
    }
    return out;
}

bool ascii_iequals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (ascii_tolower(static_cast<unsigned char>(a[i])) !=
            ascii_tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

bool is_http_token_char(unsigned char ch) {
    if ((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')) {
        return true;
    }
    switch (ch) {
        case '!':
        case '#':
        case '$':
        case '%':
        case '&':
        case '\'':
        case '*':
        case '+':
        case '-':
        case '.':
        case '^':
        case '_':
        case '`':
        case '|':
        case '~':
            return true;
        default:
            return false;
    }
}

void validate_header_name(std::string_view name) {
    if (name.empty() || name.size() > kMaxHeaderBytes) {
        throw std::invalid_argument("invalid activation header name length");
    }
    for (unsigned char ch : name) {
        if (!is_http_token_char(ch)) {
            throw std::invalid_argument("invalid character in activation header name");
        }
    }
}

void validate_header_value(std::string_view value) {
    if (value.empty() || value.size() > kMaxHeaderBytes) {
        throw std::invalid_argument("invalid activation header value length");
    }
    for (unsigned char ch : value) {
        if (ch == '\r' || ch == '\n' || ch == '\0' || (ch < 0x20 && ch != '\t')) {
            throw std::invalid_argument("invalid character in activation header value");
        }
    }
}

void validate_hhaa_value(std::string_view value) {
    if (value.empty() || value.size() > kMaxHeaderBytes) {
        throw std::invalid_argument("invalid __hhaa__ header length");
    }
    if (value.find('\0') != std::string_view::npos) {
        throw std::invalid_argument("NUL byte in __hhaa__ header");
    }
}

const BplistValue* find_dict_entry(const BplistValue& dict, std::string_view key) {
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

const BplistValue& require_dict_entry(const BplistValue& dict, std::string_view key) {
    const BplistValue* entry = find_dict_entry(dict, key);
    if (entry == nullptr) {
        throw std::invalid_argument("missing archive dictionary key: " + std::string(key));
    }
    return *entry;
}

const BplistValue& resolve_uid(const BplistValue& value,
                               const std::vector<BplistValue>& objects,
                               int depth = 0) {
    if (value.type != BplistValue::Type::uid) {
        return value;
    }
    if (depth >= 8) {
        throw std::invalid_argument("excessive UID indirection in keyed archive");
    }
    if (value.integer < 0 || static_cast<std::size_t>(value.integer) >= objects.size()) {
        throw std::invalid_argument("out-of-bounds UID in keyed archive");
    }
    return resolve_uid(objects[static_cast<std::size_t>(value.integer)], objects, depth + 1);
}

const BplistValue& resolve_dict_entry(const BplistValue& dict,
                                      std::string_view key,
                                      const std::vector<BplistValue>& objects) {
    return resolve_uid(require_dict_entry(dict, key), objects);
}

void validate_class_descriptor(const BplistValue& obj,
                               const std::vector<BplistValue>& objects,
                               std::initializer_list<std::string_view> allowed_classnames,
                               std::string_view expected_base) {
    if (obj.type != BplistValue::Type::dictionary) {
        throw std::invalid_argument("archive object is not a dictionary");
    }
    const BplistValue& cls_desc = resolve_dict_entry(obj, "$class", objects);
    if (cls_desc.type != BplistValue::Type::dictionary || cls_desc.dictionary.size() != 2) {
        throw std::invalid_argument("invalid $class descriptor in archive");
    }
    const BplistValue& classname = require_dict_entry(cls_desc, "$classname");
    const BplistValue& classes = require_dict_entry(cls_desc, "$classes");
    if (classname.type != BplistValue::Type::string || classes.type != BplistValue::Type::array) {
        throw std::invalid_argument("malformed $class descriptor fields");
    }
    bool allowed = false;
    for (std::string_view candidate : allowed_classnames) {
        if (classname.string == candidate) {
            allowed = true;
            break;
        }
    }
    if (!allowed) {
        throw std::invalid_argument("unexpected archive $classname: " + classname.string);
    }
    bool has_base = false;
    bool has_nsobject = false;
    for (const auto& item : classes.array) {
        if (item.type != BplistValue::Type::string) {
            throw std::invalid_argument("non-string entry in $classes");
        }
        if (item.string == expected_base) {
            has_base = true;
        }
        if (item.string == "NSObject") {
            has_nsobject = true;
        }
    }
    if (!has_base || !has_nsobject) {
        throw std::invalid_argument("archive $classes missing expected hierarchy");
    }
}

struct ArchiveEnvelope {
    BplistValue root_storage;
    const std::vector<BplistValue>* objects = nullptr;
    const BplistValue* top_object = nullptr;
};

ArchiveEnvelope decode_envelope(std::span<const std::uint8_t> encoded) {
    ArchiveEnvelope env;
    try {
        env.root_storage = decode_bplist(encoded);
    } catch (const std::invalid_argument&) {
        throw;
    } catch (const std::exception& e) {
        throw std::invalid_argument(e.what());
    }

    if (env.root_storage.type != BplistValue::Type::dictionary ||
        env.root_storage.dictionary.size() != 4) {
        throw std::invalid_argument("invalid NSKeyedArchiver root dictionary");
    }

    const BplistValue& archiver = require_dict_entry(env.root_storage, "$archiver");
    const BplistValue& version = require_dict_entry(env.root_storage, "$version");
    const BplistValue& top = require_dict_entry(env.root_storage, "$top");
    const BplistValue& objects_val = require_dict_entry(env.root_storage, "$objects");

    if (archiver.type != BplistValue::Type::string || archiver.string != "NSKeyedArchiver") {
        throw std::invalid_argument("invalid $archiver value");
    }
    if (version.type != BplistValue::Type::integer || version.integer != kArchiveVersion) {
        throw std::invalid_argument("unsupported $version value");
    }
    if (objects_val.type != BplistValue::Type::array || objects_val.array.size() < 2) {
        throw std::invalid_argument("invalid $objects array");
    }
    if (objects_val.array[0].type != BplistValue::Type::string ||
        objects_val.array[0].string != kNullSentinel) {
        throw std::invalid_argument("$objects[0] is not $null");
    }
    if (top.type != BplistValue::Type::dictionary || top.dictionary.size() != 1 ||
        top.dictionary[0].key != kArchiveTopKey) {
        throw std::invalid_argument("invalid $top dictionary");
    }
    if (top.dictionary[0].value.type != BplistValue::Type::uid) {
        throw std::invalid_argument("$top entry must be a UID");
    }

    env.objects = &objects_val.array;
    env.top_object = &resolve_uid(top.dictionary[0].value, *env.objects);
    return env;
}

void validate_https_url(std::string_view url) {
    if (url.empty() || url[0] == '?' || url.find('#') != std::string_view::npos) {
        throw std::invalid_argument("invalid activation URL characters");
    }
    const std::size_t scheme_sep = url.find("://");
    if (scheme_sep == std::string_view::npos) {
        throw std::invalid_argument("activation URL missing scheme separator");
    }
    if (!ascii_iequals(url.substr(0, scheme_sep), "https")) {
        throw std::invalid_argument("activation URL scheme must be https");
    }
    const std::string_view rest = url.substr(scheme_sep + 3);
    if (!rest.empty() && rest[0] == '?') {
        throw std::invalid_argument("activation URL has empty authority before query");
    }
    const std::size_t slash_pos = rest.find('/');
    const std::size_t q_pos = rest.find('?');
    const std::size_t auth_end = std::min(slash_pos, q_pos);
    const std::string_view authority =
        (auth_end == std::string_view::npos) ? rest : rest.substr(0, auth_end);
    const std::size_t at_pos = authority.rfind('@');
    const std::string_view host =
        (at_pos == std::string_view::npos) ? authority : authority.substr(at_pos + 1);
    if (host.empty() || host.find('@') != std::string_view::npos) {
        throw std::invalid_argument("activation URL has empty or invalid host");
    }
}

std::vector<std::pair<std::string, std::string>> decode_header_dict(
    const BplistValue& dict, const std::vector<BplistValue>& objects) {
    validate_class_descriptor(dict, objects, {"NSDictionary", "NSMutableDictionary"}, "NSDictionary");

    const BplistValue& keys_val = resolve_dict_entry(dict, "NS.keys", objects);
    const BplistValue& objs_val = resolve_dict_entry(dict, "NS.objects", objects);
    if (keys_val.type != BplistValue::Type::array || objs_val.type != BplistValue::Type::array) {
        throw std::invalid_argument("header dictionary NS.keys/NS.objects must be arrays");
    }
    if (keys_val.array.size() != objs_val.array.size() || keys_val.array.size() > kMaxHeaders) {
        throw std::invalid_argument("header dictionary size mismatch or exceeds limit");
    }

    std::vector<std::pair<std::string, std::string>> headers;
    headers.reserve(keys_val.array.size());
    std::unordered_set<std::string> seen_names;
    std::size_t total_bytes = 0;

    for (std::size_t i = 0; i < keys_val.array.size(); ++i) {
        const BplistValue& key_val = resolve_uid(keys_val.array[i], objects);
        const BplistValue& val_val = resolve_uid(objs_val.array[i], objects);
        if (key_val.type != BplistValue::Type::string ||
            val_val.type != BplistValue::Type::string) {
            throw std::invalid_argument("header name and value must be strings");
        }

        validate_header_name(key_val.string);
        std::string folded = fold_ascii_lower(key_val.string);
        if (!seen_names.insert(folded).second) {
            throw std::invalid_argument("duplicate header name in archive");
        }

        if (total_bytes + key_val.string.size() + val_val.string.size() > kMaxTotalHeaderBytes) {
            throw std::invalid_argument("activation header total byte size exceeds limit");
        }
        total_bytes += key_val.string.size() + val_val.string.size();

        if (key_val.string == kReservedHhaaKey) {
            validate_hhaa_value(val_val.string);
            continue;
        }

        validate_header_value(val_val.string);
        headers.emplace_back(key_val.string, val_val.string);
    }

    return headers;
}

std::size_t parse_strict_size(std::string_view s) {
    if (s.empty()) {
        throw std::invalid_argument("empty Content-Length header");
    }
    for (unsigned char ch : s) {
        if (ch < '0' || ch > '9') {
            throw std::invalid_argument("non-digit in Content-Length header");
        }
    }
    std::size_t parsed = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), parsed);
    if (ec != std::errc{} || ptr != s.data() + s.size()) {
        throw std::invalid_argument("Content-Length overflow or parse failure");
    }
    return parsed;
}

}  // namespace

int ActivationHttpRequest::timeout_millis() const {
    if (!std::isfinite(timeout_seconds) || timeout_seconds <= 0.0) {
        return 0;
    }
    const double ms = timeout_seconds * 1000.0 + 0.5;
    if (ms >= static_cast<double>(std::numeric_limits<int>::max())) {
        return std::numeric_limits<int>::max();
    }
    return static_cast<int>(ms);
}

ActivationHttpRequest decode_activation_request(std::span<const std::uint8_t> encoded) {
    ArchiveEnvelope env = decode_envelope(encoded);
    const auto& objects = *env.objects;
    const BplistValue& req_obj = *env.top_object;

    validate_class_descriptor(req_obj, objects, {"NSMutableURLRequest", "NSURLRequest"},
                              "NSURLRequest");

    const BplistValue& meta0 = resolve_dict_entry(req_obj, "$0", objects);
    const BplistValue& meta1 = resolve_dict_entry(req_obj, "$1", objects);
    const BplistValue& meta2 = resolve_dict_entry(req_obj, "$2", objects);
    if (meta0.type != BplistValue::Type::integer || meta0.integer < 1 || meta0.integer > 10 ||
        meta1.type != BplistValue::Type::integer || meta1.integer < 7 || meta1.integer > 20 ||
        meta2.type != BplistValue::Type::integer || meta2.integer < 21) {
        throw std::invalid_argument("invalid request archive metadata counters");
    }

    const BplistValue& url_obj = resolve_dict_entry(req_obj, "__nsurlrequest_proto_prop_obj_1", objects);
    validate_class_descriptor(url_obj, objects, {"NSURL"}, "NSURL");
    const BplistValue& url_base = resolve_dict_entry(url_obj, "NS.base", objects);
    if (url_base.type != BplistValue::Type::string || url_base.string != kNullSentinel) {
        throw std::invalid_argument("NSURL NS.base must resolve to $null");
    }
    const BplistValue& url_rel = resolve_dict_entry(url_obj, "NS.relative", objects);
    if (url_rel.type != BplistValue::Type::string) {
        throw std::invalid_argument("NSURL NS.relative must be a string");
    }
    validate_https_url(url_rel.string);

    const BplistValue& timeout_val =
        resolve_dict_entry(req_obj, "__nsurlrequest_proto_prop_obj_2", objects);
    double timeout_seconds = 0.0;
    if (timeout_val.type == BplistValue::Type::integer) {
        timeout_seconds = static_cast<double>(timeout_val.integer);
    } else if (timeout_val.type == BplistValue::Type::real) {
        timeout_seconds = timeout_val.real;
    } else {
        throw std::invalid_argument("request timeout must be integer or real");
    }
    if (!std::isfinite(timeout_seconds) || timeout_seconds <= 0.0 || timeout_seconds > 300.0) {
        throw std::invalid_argument("request timeout out of range");
    }

    const BplistValue& cache_val =
        resolve_dict_entry(req_obj, "__nsurlrequest_proto_prop_obj_3", objects);
    if (cache_val.type != BplistValue::Type::integer || cache_val.integer < 0 ||
        cache_val.integer > 5) {
        throw std::invalid_argument("request cache policy out of range");
    }

    const BplistValue& method_val =
        resolve_dict_entry(req_obj, "__nsurlrequest_proto_prop_obj_18", objects);
    if (method_val.type != BplistValue::Type::string || method_val.string != "POST") {
        throw std::invalid_argument("request HTTP method must be POST");
    }

    const BplistValue& headers_val =
        resolve_dict_entry(req_obj, "__nsurlrequest_proto_prop_obj_19", objects);
    auto headers = decode_header_dict(headers_val, objects);

    const BplistValue& body_val =
        resolve_dict_entry(req_obj, "__nsurlrequest_proto_prop_obj_20", objects);
    if (body_val.type != BplistValue::Type::data || body_val.data.empty()) {
        throw std::invalid_argument("request HTTP body must be non-empty data");
    }

    for (const auto& [name, value] : headers) {
        if (ascii_iequals(name, "Content-Length")) {
            if (parse_strict_size(value) != body_val.data.size()) {
                throw std::invalid_argument("Content-Length does not match request body size");
            }
        }
    }

    ActivationHttpRequest result;
    result.url = url_rel.string;
    result.method = method_val.string;
    result.headers = std::move(headers);
    result.body = body_val.data;
    result.timeout_seconds = timeout_seconds;
    result.cache_policy = static_cast<int>(cache_val.integer);
    return result;
}

std::vector<std::pair<std::string, std::string>> decode_activation_response_headers(
    std::span<const std::uint8_t> encoded) {
    ArchiveEnvelope env = decode_envelope(encoded);
    return decode_header_dict(*env.top_object, *env.objects);
}

std::vector<std::uint8_t> encode_activation_response_headers(
    const std::vector<std::pair<std::string, std::string>>& source) {
    if (source.size() > kMaxHeaders) {
        throw std::invalid_argument("response header count exceeds limit");
    }

    struct HeaderItem {
        std::string folded;
        std::string name;
        std::string value;
    };

    std::vector<HeaderItem> sorted;
    sorted.reserve(source.size());
    std::unordered_set<std::string> seen_names;
    std::size_t total_bytes = 0;

    for (const auto& [name, value] : source) {
        validate_header_name(name);
        validate_header_value(value);
        std::string folded = fold_ascii_lower(name);
        if (folded == kReservedHhaaKey) {
            throw std::invalid_argument("__hhaa__ header is forbidden in response encoding");
        }
        if (!seen_names.insert(folded).second) {
            throw std::invalid_argument("duplicate response header name");
        }
        if (total_bytes + name.size() + value.size() > kMaxTotalHeaderBytes) {
            throw std::invalid_argument("response header total byte size exceeds limit");
        }
        total_bytes += name.size() + value.size();
        sorted.push_back(HeaderItem{std::move(folded), name, value});
    }

    std::sort(sorted.begin(), sorted.end(), [](const HeaderItem& lhs, const HeaderItem& rhs) {
        if (lhs.folded != rhs.folded) {
            return lhs.folded < rhs.folded;
        }
        return lhs.name < rhs.name;
    });

    const std::size_t count = sorted.size();
    std::vector<BplistValue> objects;
    objects.reserve(3 + 2 * count);
    objects.push_back(BplistValue::make_string(std::string(kNullSentinel)));

    std::vector<BplistValue> ns_keys;
    std::vector<BplistValue> ns_objects;
    ns_keys.reserve(count);
    ns_objects.reserve(count);

    auto make_uid = [](std::size_t index) {
        BplistValue v;
        v.type = BplistValue::Type::uid;
        v.integer = static_cast<std::int64_t>(index);
        return v;
    };

    for (std::size_t i = 0; i < count; ++i) {
        ns_keys.push_back(make_uid(2 + i));
        ns_objects.push_back(make_uid(2 + count + i));
    }

    BplistValue dict_obj = BplistValue::make_dictionary({
        {"$class", make_uid(2 + 2 * count)},
        {"NS.keys", BplistValue::make_array(std::move(ns_keys))},
        {"NS.objects", BplistValue::make_array(std::move(ns_objects))},
    });
    objects.push_back(std::move(dict_obj));

    for (const auto& item : sorted) {
        objects.push_back(BplistValue::make_string(item.name));
    }
    for (const auto& item : sorted) {
        objects.push_back(BplistValue::make_string(item.value));
    }

    BplistValue class_desc = BplistValue::make_dictionary({
        {"$classes",
         BplistValue::make_array(
             {BplistValue::make_string("NSDictionary"), BplistValue::make_string("NSObject")})},
        {"$classname", BplistValue::make_string("NSDictionary")},
    });
    objects.push_back(std::move(class_desc));

    BplistValue root = BplistValue::make_dictionary({
        {"$archiver", BplistValue::make_string("NSKeyedArchiver")},
        {"$objects", BplistValue::make_array(std::move(objects))},
        {"$top", BplistValue::make_dictionary({{std::string(kArchiveTopKey), make_uid(1)}})},
        {"$version", BplistValue::make_integer(kArchiveVersion)},
    });

    return encode_bplist(root);
}

}  // namespace aw
