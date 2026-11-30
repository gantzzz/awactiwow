#include "aw/app_store_accounts.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <map>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "aw/bplist.hpp"

namespace aw {
namespace {

constexpr std::size_t kMaxArchiveSize = 262144;
constexpr std::size_t kMaxBuilderObjects = 4096;
constexpr std::size_t kMaxInventoryItems = 256;
constexpr std::size_t kMaxConfigBytes = 4096;
constexpr std::size_t kMaxUsernameConfigBytes = 320;
constexpr std::size_t kMaxInputStringBytes = 1024;
constexpr std::int64_t kArchiveVersion = 100000;

constexpr std::string_view kIdmsIdentifier = "com.apple.account.idms";
constexpr std::string_view kItunesStoreIdentifier = "com.apple.account.iTunesStore";
constexpr std::string_view kAppStoreMediaIdentifier = "com.apple.AppStore";

void scrub_string(std::string& s) noexcept {
    if (!s.empty()) {
        OPENSSL_cleanse(s.data(), s.size());
        s.clear();
    }
}

void scrub_bytes(std::vector<std::uint8_t>& v) noexcept {
    if (!v.empty()) {
        OPENSSL_cleanse(v.data(), v.size());
        v.clear();
    }
}

void scrub_bplist_value(BplistValue& val) noexcept {
    scrub_string(val.string);
    scrub_bytes(val.data);
    for (auto& item : val.array) {
        scrub_bplist_value(item);
    }
    val.array.clear();
    for (auto& entry : val.dictionary) {
        scrub_string(entry.key);
        scrub_bplist_value(entry.value);
    }
    val.dictionary.clear();
    val.integer = 0;
    val.real = 0.0;
    val.boolean = false;
    val.type = BplistValue::Type::null_value;
}

struct ScopedStringScrubber {
    std::string& s;
    ~ScopedStringScrubber() { scrub_string(s); }
};

struct ScopedBplistScrubber {
    BplistValue& v;
    ~ScopedBplistScrubber() { scrub_bplist_value(v); }
};

char ascii_tolower(unsigned char ch) {
    if (ch >= 'A' && ch <= 'Z') {
        return static_cast<char>(ch - 'A' + 'a');
    }
    return static_cast<char>(ch);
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

std::string_view trim_spaces_tabs(std::string_view sv) {
    constexpr std::string_view kWs = " \t";
    const std::size_t first = sv.find_first_not_of(kWs);
    if (first == std::string_view::npos) {
        return {};
    }
    const std::size_t last = sv.find_last_not_of(kWs);
    return sv.substr(first, last - first + 1);
}

bool is_valid_uuid_string(std::string_view uuid) {
    if (uuid.size() != 36 || uuid.size() > kMaxInputStringBytes ||
        uuid.find('\0') != std::string_view::npos) {
        return false;
    }
    for (std::size_t i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (uuid[i] != '-') {
                return false;
            }
        } else if (!std::isxdigit(static_cast<unsigned char>(uuid[i]))) {
            return false;
        }
    }
    return true;
}

void validate_uuid_arg(std::string_view uuid) {
    if (!is_valid_uuid_string(uuid)) {
        throw std::invalid_argument("invalid message UUID");
    }
}

void validate_username_arg(std::string_view username) {
    if (username.empty() || username.size() > kMaxInputStringBytes ||
        username.find('\0') != std::string_view::npos) {
        throw std::invalid_argument("invalid App Store account username");
    }
}

std::string format_uuid_upper(const std::array<std::uint8_t, 16>& bytes) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(36);
    for (std::size_t i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            out.push_back('-');
        }
        out.push_back(kHex[(bytes[i] >> 4) & 0x0F]);
        out.push_back(kHex[bytes[i] & 0x0F]);
    }
    return out;
}

std::string generate_uuid_v4() {
    std::array<std::uint8_t, 16> bytes{};
    if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1) {
        throw std::runtime_error("RAND_bytes failed generating UUIDv4");
    }
    bytes[6] = static_cast<std::uint8_t>((bytes[6] & 0x0FU) | 0x40U);
    bytes[8] = static_cast<std::uint8_t>((bytes[8] & 0x3FU) | 0x80U);
    std::string out = format_uuid_upper(bytes);
    OPENSSL_cleanse(bytes.data(), bytes.size());
    return out;
}

std::string stable_account_uuid(AppStoreAccountKind kind, std::string_view username) {
    std::string seed = (kind == AppStoreAccountKind::idms) ? std::string("ac-idms-")
                                                           : std::string("ac-itunes-");
    ScopedStringScrubber seed_scrub{seed};
    seed.append(username);

    std::array<std::uint8_t, 16> digest{};
    unsigned int digest_len = 0;
    if (EVP_Digest(seed.data(), seed.size(), digest.data(), &digest_len, EVP_md5(), nullptr) != 1 ||
        digest_len != digest.size()) {
        OPENSSL_cleanse(digest.data(), digest.size());
        throw std::runtime_error("EVP_Digest(EVP_md5) failed");
    }
    digest[6] = static_cast<std::uint8_t>((digest[6] & 0x0FU) | 0x30U);
    digest[8] = static_cast<std::uint8_t>((digest[8] & 0x3FU) | 0x80U);
    std::string out = format_uuid_upper(digest);
    OPENSSL_cleanse(digest.data(), digest.size());
    return out;
}

BplistValue make_uid(std::size_t index) {
    BplistValue v;
    v.type = BplistValue::Type::uid;
    v.integer = static_cast<std::int64_t>(index);
    return v;
}

class KeyedArchiveBuilder {
public:
    KeyedArchiveBuilder() { objects_.push_back(BplistValue::make_string("$null")); }

    ~KeyedArchiveBuilder() { cleanse(); }

    void cleanse() noexcept {
        for (auto& obj : objects_) {
            scrub_bplist_value(obj);
        }
        objects_.clear();
    }

    BplistValue null_uid() const { return make_uid(0); }

    BplistValue add_object(BplistValue value) {
        if (objects_.size() >= kMaxBuilderObjects) {
            throw std::runtime_error("keyed archive object count exceeds limit");
        }
        const std::size_t idx = objects_.size();
        objects_.push_back(std::move(value));
        return make_uid(idx);
    }

    BplistValue add_string(std::string s) { return add_object(BplistValue::make_string(std::move(s))); }
    BplistValue add_bool(bool b) { return add_object(BplistValue::make_boolean(b)); }
    BplistValue add_int(std::int64_t i) { return add_object(BplistValue::make_integer(i)); }

    BplistValue add_class(std::vector<std::string> classes) {
        if (const auto it = class_cache_.find(classes); it != class_cache_.end()) {
            return make_uid(it->second);
        }
        const std::vector<std::string> key = classes;
        std::vector<BplistValue> arr;
        arr.reserve(classes.size());
        std::string primary = classes.front();
        for (auto& c : classes) {
            arr.push_back(BplistValue::make_string(std::move(c)));
        }
        BplistValue ref = add_object(BplistValue::make_dictionary({
            {"$classes", BplistValue::make_array(std::move(arr))},
            {"$classname", BplistValue::make_string(std::move(primary))},
        }));
        class_cache_.emplace(key, static_cast<std::size_t>(ref.integer));
        return ref;
    }

    BplistValue add_ns_dict(std::vector<std::pair<std::string, BplistValue>> entries,
                            std::vector<std::string> classes) {
        std::vector<BplistValue> keys;
        std::vector<BplistValue> vals;
        keys.reserve(entries.size());
        vals.reserve(entries.size());
        for (auto& [k, v_uid] : entries) {
            keys.push_back(add_string(std::move(k)));
            vals.push_back(std::move(v_uid));
        }
        BplistValue cls_uid = add_class(std::move(classes));
        return add_object(BplistValue::make_dictionary({
            {"$class", std::move(cls_uid)},
            {"NS.keys", BplistValue::make_array(std::move(keys))},
            {"NS.objects", BplistValue::make_array(std::move(vals))},
        }));
    }

    BplistValue add_ns_collection(std::vector<BplistValue> item_uids,
                                  std::vector<std::string> classes) {
        BplistValue cls_uid = add_class(std::move(classes));
        return add_object(BplistValue::make_dictionary({
            {"$class", std::move(cls_uid)},
            {"NS.objects", BplistValue::make_array(std::move(item_uids))},
        }));
    }

    std::vector<std::uint8_t> finalize(BplistValue root_uid) {
        BplistValue root_plist = BplistValue::make_dictionary({
            {"$archiver", BplistValue::make_string("NSKeyedArchiver")},
            {"$objects", BplistValue::make_array(std::move(objects_))},
            {"$top", BplistValue::make_dictionary({{"root", std::move(root_uid)}})},
            {"$version", BplistValue::make_integer(kArchiveVersion)},
        });
        ScopedBplistScrubber root_scrub{root_plist};

        std::vector<std::uint8_t> encoded = encode_bplist(root_plist);
        if (encoded.size() > kMaxArchiveSize) {
            scrub_bytes(encoded);
            throw std::runtime_error("encoded keyed archive exceeds 256 KiB limit");
        }
        return encoded;
    }

private:
    std::vector<BplistValue> objects_;
    std::map<std::vector<std::string>, std::size_t> class_cache_;
};

const BplistValue* find_raw_entry(const BplistValue& dict, std::string_view key) {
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

const BplistValue& resolve_uid(const BplistValue& value,
                               const std::vector<BplistValue>& objects,
                               int depth = 0) {
    if (value.type != BplistValue::Type::uid) {
        return value;
    }
    if (depth >= 8) {
        throw std::invalid_argument("excessive UID indirection in account archive");
    }
    if (value.integer < 0 || static_cast<std::size_t>(value.integer) >= objects.size()) {
        throw std::invalid_argument("out-of-bounds UID in account archive");
    }
    return resolve_uid(objects[static_cast<std::size_t>(value.integer)], objects, depth + 1);
}

bool is_null_sentinel(const BplistValue& value, const std::vector<BplistValue>& objects) {
    if (value.type == BplistValue::Type::null_value) {
        return true;
    }
    if (value.type == BplistValue::Type::uid && value.integer == 0) {
        return true;
    }
    const BplistValue& resolved = resolve_uid(value, objects);
    return resolved.type == BplistValue::Type::null_value ||
           (resolved.type == BplistValue::Type::string && resolved.string == "$null");
}

bool has_class_name(const BplistValue& obj,
                    const std::vector<BplistValue>& objects,
                    std::string_view expected_class) {
    if (obj.type != BplistValue::Type::dictionary) {
        return false;
    }
    const BplistValue* cls_raw = find_raw_entry(obj, "$class");
    if (cls_raw == nullptr) {
        return false;
    }
    const BplistValue& cls_desc = resolve_uid(*cls_raw, objects);
    if (cls_desc.type != BplistValue::Type::dictionary) {
        return false;
    }
    const BplistValue* classname = find_raw_entry(cls_desc, "$classname");
    if (classname != nullptr && classname->type == BplistValue::Type::string &&
        classname->string == expected_class) {
        return true;
    }
    const BplistValue* classes = find_raw_entry(cls_desc, "$classes");
    if (classes != nullptr && classes->type == BplistValue::Type::array) {
        for (const auto& item : classes->array) {
            if (item.type == BplistValue::Type::string && item.string == expected_class) {
                return true;
            }
        }
    }
    return false;
}

const BplistValue* lookup_dict_field(const BplistValue& dict,
                                     std::string_view key,
                                     const std::vector<BplistValue>& objects) {
    if (dict.type != BplistValue::Type::dictionary) {
        return nullptr;
    }
    const BplistValue* keys_raw = find_raw_entry(dict, "NS.keys");
    const BplistValue* vals_raw = find_raw_entry(dict, "NS.objects");
    if (keys_raw != nullptr && vals_raw != nullptr) {
        const BplistValue& keys = resolve_uid(*keys_raw, objects);
        const BplistValue& vals = resolve_uid(*vals_raw, objects);
        if (keys.type != BplistValue::Type::array || vals.type != BplistValue::Type::array ||
            keys.array.size() != vals.array.size()) {
            throw std::invalid_argument("malformed NSDictionary in account archive");
        }
        for (std::size_t i = 0; i < keys.array.size(); ++i) {
            const BplistValue& k = resolve_uid(keys.array[i], objects);
            if (k.type == BplistValue::Type::string && k.string == key) {
                return &vals.array[i];
            }
        }
        return nullptr;
    }
    return find_raw_entry(dict, key);
}

std::optional<bool> extract_bool(const BplistValue& val, const std::vector<BplistValue>& objects) {
    const BplistValue& resolved = resolve_uid(val, objects);
    if (resolved.type == BplistValue::Type::boolean) {
        return resolved.boolean;
    }
    if (resolved.type == BplistValue::Type::dictionary) {
        const BplistValue* inner = find_raw_entry(resolved, "NS.boolval");
        if (inner != nullptr) {
            const BplistValue& inner_res = resolve_uid(*inner, objects);
            if (inner_res.type == BplistValue::Type::boolean) {
                return inner_res.boolean;
            }
        }
    }
    return std::nullopt;
}

std::optional<std::int64_t> extract_int(const BplistValue& val,
                                        const std::vector<BplistValue>& objects) {
    const BplistValue& resolved = resolve_uid(val, objects);
    if (resolved.type == BplistValue::Type::integer) {
        return resolved.integer;
    }
    if (resolved.type == BplistValue::Type::dictionary) {
        const BplistValue* inner = find_raw_entry(resolved, "NS.intval");
        if (inner != nullptr) {
            const BplistValue& inner_res = resolve_uid(*inner, objects);
            if (inner_res.type == BplistValue::Type::integer) {
                return inner_res.integer;
            }
        }
    }
    return std::nullopt;
}

std::optional<std::string_view> extract_string(const BplistValue& val,
                                               const std::vector<BplistValue>& objects) {
    const BplistValue& resolved = resolve_uid(val, objects);
    if (resolved.type == BplistValue::Type::string) {
        return std::string_view(resolved.string);
    }
    return std::nullopt;
}

const std::vector<BplistValue>* extract_ns_array(const BplistValue& val,
                                                 const std::vector<BplistValue>& objects) {
    const BplistValue& resolved = resolve_uid(val, objects);
    if (resolved.type == BplistValue::Type::array) {
        return &resolved.array;
    }
    if (resolved.type == BplistValue::Type::dictionary &&
        has_class_name(resolved, objects, "NSArray")) {
        const BplistValue* objs_raw = find_raw_entry(resolved, "NS.objects");
        if (objs_raw != nullptr) {
            const BplistValue& objs = resolve_uid(*objs_raw, objects);
            if (objs.type == BplistValue::Type::array) {
                return &objs.array;
            }
        }
    }
    return nullptr;
}

bool array_contains_exact_string(const std::vector<BplistValue>& arr,
                                 std::string_view target,
                                 const std::vector<BplistValue>& objects) {
    for (const auto& item : arr) {
        const auto str = extract_string(item, objects);
        if (str.has_value() && *str == target) {
            return true;
        }
    }
    return false;
}

char bool_digit(bool value) {
    return value ? '1' : '0';
}

}  // namespace

std::optional<std::string> parse_app_store_username_config(std::string_view content) {
    if (content.empty() || content.size() > kMaxConfigBytes ||
        content.find('\0') != std::string_view::npos) {
        return std::nullopt;
    }

    std::string found_username;
    ScopedStringScrubber found_scrub{found_username};
    bool has_username = false;

    std::size_t pos = 0;
    while (pos <= content.size()) {
        const std::size_t nl = content.find('\n', pos);
        std::string_view line =
            (nl == std::string_view::npos) ? content.substr(pos) : content.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        line = trim_spaces_tabs(line);

        if (!line.empty() && line.front() != '#') {
            const std::size_t eq = line.find('=');
            if (eq != std::string_view::npos) {
                const std::string_view key = trim_spaces_tabs(line.substr(0, eq));
                if (key == "appleID" || key == "apple-id") {
                    const std::string_view value = trim_spaces_tabs(line.substr(eq + 1));
                    if (value.empty() || value.size() > kMaxUsernameConfigBytes ||
                        value.find_first_of(" \t\r\n") != std::string_view::npos) {
                        return std::nullopt;
                    }

                    bool format_ok = false;
                    if (value.find('@') != std::string_view::npos) {
                        format_ok = true;
                    } else if (value.size() >= 7 && value.front() == '+') {
                        format_ok = true;
                        for (std::size_t i = 1; i < value.size(); ++i) {
                            if (value[i] < '0' || value[i] > '9') {
                                format_ok = false;
                                break;
                            }
                        }
                    }
                    if (!format_ok) {
                        return std::nullopt;
                    }

                    if (has_username && found_username != value) {
                        return std::nullopt;
                    }
                    if (!has_username) {
                        found_username.assign(value);
                        has_username = true;
                    }
                }
            }
        }

        if (nl == std::string_view::npos) {
            break;
        }
        pos = nl + 1;
    }

    if (!has_username) {
        return std::nullopt;
    }
    return std::string(found_username);
}

std::vector<std::uint8_t> encode_app_store_account_fetch(const std::string& message_uuid) {
    validate_uuid_arg(message_uuid);

    KeyedArchiveBuilder builder;
    BplistValue opt_uid =
        builder.add_ns_dict({{"ACAskForReply", builder.add_bool(true)}}, {"NSDictionary", "NSObject"});

    BplistValue pld_uid = builder.add_ns_dict(
        {
            {"cmd", builder.add_string("fetch-accounts")},
            {"opt", std::move(opt_uid)},
        },
        {"NSMutableDictionary", "NSDictionary", "NSObject"});

    BplistValue root_uid = builder.add_ns_dict(
        {
            {"pld", std::move(pld_uid)},
            {"irp", builder.add_bool(false)},
            {"idn", builder.add_string(message_uuid)},
            {"nrp", builder.add_bool(true)},
        },
        {"NSMutableDictionary", "NSDictionary", "NSObject"});

    return builder.finalize(std::move(root_uid));
}

std::vector<std::uint8_t> encode_app_store_account_add(AppStoreAccountKind kind,
                                                       const std::string& username,
                                                       const std::string& message_uuid) {
    validate_uuid_arg(message_uuid);
    validate_username_arg(username);

    const bool is_idms = (kind == AppStoreAccountKind::idms);
    const std::string account_desc = is_idms ? "AuthKit" : "iTunes Store";
    const std::string type_id =
        is_idms ? std::string(kIdmsIdentifier) : std::string(kItunesStoreIdentifier);

    std::string stable_id = stable_account_uuid(kind, username);
    ScopedStringScrubber stable_id_scrub{stable_id};

    KeyedArchiveBuilder builder;

    BplistValue acct_props_uid;
    if (is_idms) {
        BplistValue aliases_uid =
            builder.add_ns_collection({builder.add_string(username)}, {"NSArray", "NSObject"});
        acct_props_uid = builder.add_ns_dict(
            {
                {"auth-mode", builder.add_int(1)},
                {"aliases", std::move(aliases_uid)},
            },
            {"NSMutableDictionary", "NSDictionary", "NSObject"});
    } else {
        BplistValue media_uid = builder.add_ns_collection(
            {
                builder.add_string("com.apple.AppleMediaServices.accountmediatype.itunes"),
                builder.add_string("com.apple.AppleMediaServices.accountmediatype.production"),
                builder.add_string(std::string(kAppStoreMediaIdentifier)),
            },
            {"NSArray", "NSObject"});
        acct_props_uid = builder.add_ns_dict(
            {
                {"activeMediaTypes", std::move(media_uid)},
            },
            {"NSMutableDictionary", "NSDictionary", "NSObject"});
    }

    BplistValue account_type_cls = builder.add_class({"ACAccountType", "NSObject"});
    BplistValue account_type_uid = builder.add_object(BplistValue::make_dictionary({
        {"$class", std::move(account_type_cls)},
        {"accountTypeDescription", builder.add_string(account_desc)},
        {"credentialProtectionPolicy", builder.add_string("ck")},
        {"credentialType", builder.null_uid()},
        {"identifier", builder.add_string(type_id)},
        {"objectID", builder.null_uid()},
        {"obsolete", builder.add_bool(false)},
        {"owningBundleID", builder.null_uid()},
        {"supportedDataclasses", builder.null_uid()},
        {"supportedEnumDataclasses", builder.null_uid()},
        {"supportsAuthentication", builder.add_bool(true)},
        {"supportsMultipleAccounts", builder.add_bool(false)},
        {"syncableDataclasses", builder.null_uid()},
        {"syncableEnumDataclasses", builder.null_uid()},
        {"visibility", builder.add_int(1)},
    }));

    BplistValue dirty_props_uid = builder.add_ns_collection(
        {
            builder.add_string("active"),
            builder.add_string("visible"),
            builder.add_string("supportsAuthentication"),
            builder.add_string("lastCredentialRenewalRejectionDate"),
            builder.add_string("accountType"),
            builder.add_string("username"),
            builder.add_string("authenticated"),
            builder.add_string("identifier"),
            builder.add_string("accountProperties"),
        },
        {"NSMutableSet", "NSSet", "NSObject"});

    BplistValue dirty_acct_props_uid =
        is_idms ? builder.add_ns_collection(
                      {builder.add_string("auth-mode"), builder.add_string("aliases")},
                      {"NSMutableSet", "NSSet", "NSObject"})
                : builder.add_ns_collection({builder.add_string("activeMediaTypes")},
                                            {"NSMutableSet", "NSSet", "NSObject"});

    BplistValue account_cls = builder.add_class({"ACAccount", "NSObject"});
    BplistValue account_uid = builder.add_object(BplistValue::make_dictionary({
        {"$class", std::move(account_cls)},
        {"accountDescription", builder.add_string(account_desc)},
        {"accountProperties", std::move(acct_props_uid)},
        {"accountType", std::move(account_type_uid)},
        {"active", builder.add_bool(true)},
        {"authenticated", builder.add_bool(true)},
        {"authenticationType", builder.null_uid()},
        {"credentialType", builder.null_uid()},
        {"dataclassProperties", builder.null_uid()},
        {"date", builder.null_uid()},
        {"dirtyAccountProperties", std::move(dirty_acct_props_uid)},
        {"dirtyDataclassProperties", builder.null_uid()},
        {"dirtyProperties", std::move(dirty_props_uid)},
        {"enabledDataclassesEnumValues", builder.null_uid()},
        {"identifier", builder.add_string(stable_id)},
        {"lastCredentialRenewalRejectionDate", builder.null_uid()},
        {"modificationID", builder.null_uid()},
        {"objectID", builder.null_uid()},
        {"owningBundleID", builder.null_uid()},
        {"parent", builder.null_uid()},
        {"provisionedDataclassesEnumValues", builder.null_uid()},
        {"supportsAuthentication", builder.add_bool(true)},
        {"trackedEnabledDataclasses", builder.null_uid()},
        {"trackedProvisionedDataclasses", builder.null_uid()},
        {"username", builder.add_string(username)},
        {"visible", builder.add_bool(true)},
        {"warmingUp", builder.add_bool(false)},
        {"wasEnabledDataclassesReset", BplistValue::make_boolean(false)},
        {"wasProvisionedDataclassesReset", BplistValue::make_boolean(false)},
    }));

    BplistValue opt_uid =
        builder.add_ns_dict({{"ACAskForReply", builder.add_bool(true)}}, {"NSDictionary", "NSObject"});

    BplistValue pld_uid = builder.add_ns_dict(
        {
            {"cmd", builder.add_string("new")},
            {"acc", std::move(account_uid)},
            {"opt", std::move(opt_uid)},
        },
        {"NSMutableDictionary", "NSDictionary", "NSObject"});

    BplistValue root_uid = builder.add_ns_dict(
        {
            {"pld", std::move(pld_uid)},
            {"irp", builder.add_bool(false)},
            {"idn", builder.add_string(message_uuid)},
            {"nrp", builder.add_bool(true)},
        },
        {"NSMutableDictionary", "NSDictionary", "NSObject"});

    return builder.finalize(std::move(root_uid));
}

AppStoreAccountReply decode_app_store_account_reply(std::span<const std::uint8_t> payload,
                                                    const std::string& expected_message_uuid,
                                                    const std::string& expected_username) {
    if (payload.empty() || payload.size() > kMaxArchiveSize) {
        throw std::invalid_argument("account reply payload empty or exceeds 256 KiB limit");
    }
    validate_uuid_arg(expected_message_uuid);
    validate_username_arg(expected_username);

    BplistValue archive = decode_bplist(payload);
    ScopedBplistScrubber archive_scrub{archive};

    if (archive.type != BplistValue::Type::dictionary) {
        throw std::invalid_argument("account reply archive root is not a dictionary");
    }

    const BplistValue* version = find_raw_entry(archive, "$version");
    if (version == nullptr || version->type != BplistValue::Type::integer ||
        version->integer != kArchiveVersion) {
        throw std::invalid_argument("invalid $version in account reply archive");
    }

    const BplistValue* objects_val = find_raw_entry(archive, "$objects");
    if (objects_val == nullptr || objects_val->type != BplistValue::Type::array ||
        objects_val->array.size() < 2 || objects_val->array[0].type != BplistValue::Type::string ||
        objects_val->array[0].string != "$null") {
        throw std::invalid_argument("invalid $objects in account reply archive");
    }
    const auto& objects = objects_val->array;

    const BplistValue* top = find_raw_entry(archive, "$top");
    if (top == nullptr || top->type != BplistValue::Type::dictionary) {
        throw std::invalid_argument("invalid $top in account reply archive");
    }
    const BplistValue* top_root = find_raw_entry(*top, "root");
    if (top_root == nullptr) {
        throw std::invalid_argument("missing $top.root in account reply archive");
    }
    const BplistValue& root = resolve_uid(*top_root, objects);
    if (!has_class_name(root, objects, "NSDictionary")) {
        throw std::invalid_argument("$top.root does not resolve to NSDictionary");
    }

    const BplistValue* irp_raw = lookup_dict_field(root, "irp", objects);
    const BplistValue* pld_raw = lookup_dict_field(root, "pld", objects);
    if (irp_raw == nullptr || pld_raw == nullptr) {
        throw std::invalid_argument("account reply root missing irp or pld");
    }

    const auto irp = extract_bool(*irp_raw, objects);
    if (!irp.has_value()) {
        throw std::invalid_argument("account reply irp is not boolean");
    }

    const BplistValue& pld = resolve_uid(*pld_raw, objects);
    if (pld.type != BplistValue::Type::dictionary) {
        throw std::invalid_argument("account reply pld is not a dictionary");
    }

    AppStoreAccountReply reply;
    if (!*irp) {
        reply.is_reply = false;
        return reply;
    }
    reply.is_reply = true;

    const BplistValue* sid_raw = lookup_dict_field(pld, "sid", objects);
    if (sid_raw == nullptr) {
        throw std::invalid_argument("account reply pld missing sid");
    }
    const auto sid = extract_string(*sid_raw, objects);
    if (!sid.has_value()) {
        throw std::invalid_argument("account reply sid is not a string");
    }
    reply.correlated = (*sid == expected_message_uuid);
    if (!reply.correlated) {
        return reply;
    }

    const BplistValue* suc_raw = lookup_dict_field(pld, "suc", objects);
    if (suc_raw == nullptr) {
        throw std::invalid_argument("account reply pld missing suc");
    }
    const auto suc = extract_bool(*suc_raw, objects);
    if (!suc.has_value()) {
        throw std::invalid_argument("account reply suc is not boolean");
    }
    reply.success = *suc;

    if (!reply.success) {
        const BplistValue* err_raw = lookup_dict_field(pld, "err", objects);
        if (err_raw != nullptr && !is_null_sentinel(*err_raw, objects)) {
            const BplistValue& err_obj = resolve_uid(*err_raw, objects);
            if (err_obj.type == BplistValue::Type::dictionary) {
                if (const BplistValue* dom_raw = lookup_dict_field(err_obj, "NSDomain", objects)) {
                    if (const auto dom = extract_string(*dom_raw, objects)) {
                        reply.error_domain = std::string(*dom);
                        reply.has_error = true;
                    }
                }
                if (const BplistValue* code_raw = lookup_dict_field(err_obj, "NSCode", objects)) {
                    if (const auto code = extract_int(*code_raw, objects)) {
                        reply.error_code = *code;
                        reply.has_error = true;
                    }
                }
                reply.already_exists =
                    (reply.has_error && reply.error_domain == "com.apple.accounts" &&
                     reply.error_code.has_value() && *reply.error_code == 5);
            }
        }
        return reply;
    }

    const BplistValue* res_raw = lookup_dict_field(pld, "res", objects);
    if (res_raw == nullptr || is_null_sentinel(*res_raw, objects)) {
        reply.has_inventory = false;
        return reply;
    }

    const auto* items = extract_ns_array(*res_raw, objects);
    if (items == nullptr || items->size() > kMaxInventoryItems) {
        throw std::invalid_argument("account reply res is not a valid NSArray within limit");
    }
    reply.has_inventory = true;

    for (const auto& entry_raw : *items) {
        const BplistValue& acct = resolve_uid(entry_raw, objects);
        if (!has_class_name(acct, objects, "ACAccount")) {
            throw std::invalid_argument("inventory item is not an ACAccount");
        }

        const BplistValue* acct_type_raw = lookup_dict_field(acct, "accountType", objects);
        if (acct_type_raw == nullptr) {
            throw std::invalid_argument("ACAccount missing accountType");
        }
        const BplistValue& acct_type = resolve_uid(*acct_type_raw, objects);
        if (!has_class_name(acct_type, objects, "ACAccountType")) {
            throw std::invalid_argument("accountType is not an ACAccountType");
        }
        const BplistValue* type_id_raw = lookup_dict_field(acct_type, "identifier", objects);
        if (type_id_raw == nullptr) {
            throw std::invalid_argument("ACAccountType missing identifier");
        }
        const auto type_id = extract_string(*type_id_raw, objects);
        if (!type_id.has_value()) {
            throw std::invalid_argument("ACAccountType identifier is not a string");
        }

        if (*type_id != kIdmsIdentifier && *type_id != kItunesStoreIdentifier) {
            continue;
        }

        const BplistValue* user_raw = lookup_dict_field(acct, "username", objects);
        const BplistValue* active_raw = lookup_dict_field(acct, "active", objects);
        const BplistValue* auth_raw = lookup_dict_field(acct, "authenticated", objects);
        if (user_raw == nullptr || active_raw == nullptr || auth_raw == nullptr) {
            throw std::invalid_argument("ACAccount missing username/active/authenticated");
        }
        const auto acct_user = extract_string(*user_raw, objects);
        const auto acct_active = extract_bool(*active_raw, objects);
        const auto acct_auth = extract_bool(*auth_raw, objects);
        if (!acct_user.has_value() || !acct_active.has_value() || !acct_auth.has_value()) {
            throw std::invalid_argument("ACAccount has invalid username/active/authenticated types");
        }

        const bool matches = ascii_iequals(*acct_user, expected_username);

        if (*type_id == kIdmsIdentifier) {
            reply.inventory.idms_present = true;
            if (!matches) {
                reply.inventory.idms_username_differs = true;
                continue;
            }
            reply.inventory.idms_username_matches = true;
            reply.inventory.idms_active = reply.inventory.idms_active || *acct_active;
            reply.inventory.idms_authenticated =
                reply.inventory.idms_authenticated || *acct_auth;

            if (const BplistValue* props_raw =
                    lookup_dict_field(acct, "accountProperties", objects);
                props_raw != nullptr && !is_null_sentinel(*props_raw, objects)) {
                const BplistValue& props = resolve_uid(*props_raw, objects);
                if (has_class_name(props, objects, "NSDictionary")) {
                    const BplistValue* auth_mode_raw =
                        lookup_dict_field(props, "auth-mode", objects);
                    const BplistValue* aliases_raw = lookup_dict_field(props, "aliases", objects);
                    if (auth_mode_raw != nullptr && aliases_raw != nullptr) {
                        const auto auth_mode = extract_int(*auth_mode_raw, objects);
                        const auto* aliases = extract_ns_array(*aliases_raw, objects);
                        if (auth_mode.has_value() && *auth_mode == 1 && aliases != nullptr &&
                            array_contains_exact_string(*aliases, expected_username, objects)) {
                            reply.inventory.idms_properties_valid = true;
                        }
                    }
                }
            }
        } else {
            reply.inventory.itunes_store_present = true;
            if (!matches) {
                reply.inventory.itunes_store_username_differs = true;
                continue;
            }
            reply.inventory.itunes_store_username_matches = true;
            reply.inventory.itunes_store_active =
                reply.inventory.itunes_store_active || *acct_active;
            reply.inventory.itunes_store_authenticated =
                reply.inventory.itunes_store_authenticated || *acct_auth;

            if (const BplistValue* props_raw =
                    lookup_dict_field(acct, "accountProperties", objects);
                props_raw != nullptr && !is_null_sentinel(*props_raw, objects)) {
                const BplistValue& props = resolve_uid(*props_raw, objects);
                if (has_class_name(props, objects, "NSDictionary")) {
                    const BplistValue* media_raw =
                        lookup_dict_field(props, "activeMediaTypes", objects);
                    if (media_raw != nullptr) {
                        const auto* media = extract_ns_array(*media_raw, objects);
                        if (media != nullptr &&
                            array_contains_exact_string(*media, kAppStoreMediaIdentifier, objects)) {
                            reply.inventory.itunes_store_app_store_media = true;
                        }
                    }
                }
            }
        }
    }

    return reply;
}

AppStoreAccountSync::AppStoreAccountSync(std::string username, AppStoreAccountMode mode)
    : username_(std::move(username)), mode_(mode) {
    validate_username_arg(username_);
}

AppStoreAccountSync::~AppStoreAccountSync() {
    scrub_string(username_);
    scrub_string(expected_message_uuid_);
}

bool AppStoreAccountSync::complete() const noexcept {
    return state_ == State::complete;
}

bool AppStoreAccountSync::failed() const noexcept {
    return state_ == State::failed;
}

std::string_view AppStoreAccountSync::username() const noexcept {
    return username_;
}

void AppStoreAccountSync::restart_session() {
    scrub_string(expected_message_uuid_);
    state_ = State::idle;
    idms_add_attempted_ = false;
    itunes_add_attempted_ = false;
}

AppStoreAccountRequest AppStoreAccountSync::make_inventory_request() {
    std::string uuid = generate_uuid_v4();
    std::vector<std::uint8_t> payload = encode_app_store_account_fetch(uuid);
    expected_message_uuid_ = uuid;
    return AppStoreAccountRequest{
        AppStoreAccountRequestKind::inventory,
        std::move(uuid),
        std::move(payload),
    };
}

AppStoreAccountRequest AppStoreAccountSync::make_add_request(AppStoreAccountKind kind) {
    std::string uuid = generate_uuid_v4();
    std::vector<std::uint8_t> payload = encode_app_store_account_add(kind, username_, uuid);
    expected_message_uuid_ = uuid;
    const AppStoreAccountRequestKind req_kind =
        (kind == AppStoreAccountKind::idms) ? AppStoreAccountRequestKind::add_idms
                                            : AppStoreAccountRequestKind::add_itunes_store;
    return AppStoreAccountRequest{
        req_kind,
        std::move(uuid),
        std::move(payload),
    };
}

AppStoreAccountRequest AppStoreAccountSync::make_verification_request(bool final_verification) {
    AppStoreAccountRequest req = make_inventory_request();
    state_ = final_verification ? State::waiting_final_inventory
                                : State::waiting_intermediate_inventory;
    return req;
}

AppStoreAccountTransition AppStoreAccountSync::fail(std::string summary) {
    scrub_string(expected_message_uuid_);
    state_ = State::failed;
    return AppStoreAccountTransition{
        AppStoreAccountTransitionKind::failed,
        std::nullopt,
        std::move(summary),
    };
}

std::optional<AppStoreAccountRequest> AppStoreAccountSync::start_session() {
    if (state_ != State::idle) {
        return std::nullopt;
    }
    AppStoreAccountRequest req = make_inventory_request();
    state_ = State::waiting_inventory;
    return req;
}

AppStoreAccountTransition AppStoreAccountSync::accept_reply(std::span<const std::uint8_t> payload) {
    const bool is_waiting =
        (state_ == State::waiting_inventory || state_ == State::waiting_add_idms ||
         state_ == State::waiting_add_itunes_store ||
         state_ == State::waiting_intermediate_inventory ||
         state_ == State::waiting_final_inventory);
    if (!is_waiting) {
        return AppStoreAccountTransition{
            AppStoreAccountTransitionKind::ignored,
            std::nullopt,
            "state-not-waiting",
        };
    }

    AppStoreAccountReply reply;
    try {
        reply = decode_app_store_account_reply(payload, expected_message_uuid_, username_);
    } catch (const std::exception&) {
        return fail("reply-malformed-or-unsupported");
    }

    if (!reply.is_reply) {
        return AppStoreAccountTransition{
            AppStoreAccountTransitionKind::ignored,
            std::nullopt,
            "not-a-reply",
        };
    }
    if (!reply.correlated) {
        return AppStoreAccountTransition{
            AppStoreAccountTransitionKind::ignored,
            std::nullopt,
            "reply-unrelated",
        };
    }

    if (state_ == State::waiting_add_idms || state_ == State::waiting_add_itunes_store) {
        if (!reply.success && !reply.already_exists) {
            std::string summary = "watch-account-operation-failed";
            if (!reply.has_error) {
                summary.append(" error-shape=undecodable");
            } else {
                if (!reply.error_domain.empty()) {
                    summary.append(" domain=");
                    summary.append(reply.error_domain);
                }
                if (reply.error_code.has_value()) {
                    summary.append(" code=");
                    summary.append(std::to_string(*reply.error_code));
                }
            }
            return fail(std::move(summary));
        }

        const bool was_itunes = (state_ == State::waiting_add_itunes_store);
        if (was_itunes) {
            itunes_add_attempted_ = true;
        } else {
            idms_add_attempted_ = true;
        }
        AppStoreAccountRequest req = make_verification_request(was_itunes);
        std::string summary = reply.already_exists
                                  ? "account-add-already-exists; read-back-required"
                                  : "account-add-acknowledged; read-back-required";
        return AppStoreAccountTransition{
            AppStoreAccountTransitionKind::send_request,
            std::move(req),
            std::move(summary),
        };
    }

    if (!reply.success || !reply.has_inventory) {
        return fail("watch-inventory-unavailable");
    }

    const auto& inv = reply.inventory;
    if (mode_ == AppStoreAccountMode::inspect) {
        state_ = State::complete;
        std::string summary;
        summary.reserve(128);
        summary.append("idms present=");
        summary.push_back(bool_digit(inv.idms_present));
        summary.append(" ours=");
        summary.push_back(bool_digit(inv.idms_username_matches));
        summary.append(" foreign=");
        summary.push_back(bool_digit(inv.idms_username_differs));
        summary.append(" ours-active=");
        summary.push_back(bool_digit(inv.idms_active && inv.idms_authenticated));
        summary.append(" props=");
        summary.push_back(bool_digit(inv.idms_properties_valid));
        summary.append("; itunes present=");
        summary.push_back(bool_digit(inv.itunes_store_present));
        summary.append(" ours=");
        summary.push_back(bool_digit(inv.itunes_store_username_matches));
        summary.append(" foreign=");
        summary.push_back(bool_digit(inv.itunes_store_username_differs));
        summary.append(" ours-active=");
        summary.push_back(bool_digit(inv.itunes_store_active && inv.itunes_store_authenticated));
        summary.append(" media=");
        summary.push_back(bool_digit(inv.itunes_store_app_store_media));
        return AppStoreAccountTransition{
            AppStoreAccountTransitionKind::complete,
            std::nullopt,
            std::move(summary),
        };
    }

    const bool idms_ready = inv.idms_username_matches && inv.idms_active &&
                            inv.idms_authenticated && inv.idms_properties_valid;
    const bool itunes_ready = inv.itunes_store_username_matches && inv.itunes_store_active &&
                              inv.itunes_store_authenticated && inv.itunes_store_app_store_media;

    if (inv.idms_username_matches && !idms_ready) {
        return fail("matching-idms-account-is-not-active-and-valid");
    }
    if (inv.itunes_store_username_matches && !itunes_ready) {
        return fail("matching-itunes-account-is-not-active-and-valid");
    }
    if (state_ == State::waiting_final_inventory && (!idms_ready || !itunes_ready)) {
        return fail("account-read-back-does-not-match");
    }
    if (idms_ready && itunes_ready) {
        state_ = State::complete;
        return AppStoreAccountTransition{
            AppStoreAccountTransitionKind::complete,
            std::nullopt,
            "matching-idms-and-app-store-accounts-confirmed",
        };
    }
    if (idms_ready) {
        if (itunes_add_attempted_) {
            return fail("itunes-account-read-back-missing-after-add");
        }
        AppStoreAccountRequest req = make_add_request(AppStoreAccountKind::itunes_store);
        state_ = State::waiting_add_itunes_store;
        return AppStoreAccountTransition{
            AppStoreAccountTransitionKind::send_request,
            std::move(req),
            "matching-idms-present; add-only-missing-itunes-account",
        };
    }

    if (idms_add_attempted_) {
        return fail("idms-account-read-back-missing-after-add");
    }
    AppStoreAccountRequest req = make_add_request(AppStoreAccountKind::idms);
    state_ = State::waiting_add_idms;
    return AppStoreAccountTransition{
        AppStoreAccountTransitionKind::send_request,
        std::move(req),
        "idms-account-missing; add-idms-before-app-store-account",
    };
}

}  // namespace aw
