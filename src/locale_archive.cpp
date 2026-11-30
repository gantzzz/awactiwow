#include "aw/locale_archive.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

#include "aw/bplist.hpp"

namespace aw {
namespace {

constexpr std::int64_t kNsKeyedArchiverVersion = 100'000;
constexpr std::size_t kMaxArchiveBytes = 1'048'576;
constexpr std::size_t kMaxStringBytes = 65'536;
constexpr std::size_t kMaxLanguagesCount = 64;

[[nodiscard]] BplistValue make_uid(std::size_t index) {
    BplistValue v;
    v.type = BplistValue::Type::uid;
    v.integer = static_cast<std::int64_t>(index);
    return v;
}

void validate_nonempty_string(std::string_view text, std::string_view field_name) {
    if (text.empty()) {
        throw std::invalid_argument(std::string(field_name) + ": must not be empty");
    }
    if (text.size() > kMaxStringBytes) {
        throw std::invalid_argument(std::string(field_name) + ": exceeds 64 KiB limit");
    }
    if (text.find('\0') != std::string_view::npos) {
        throw std::invalid_argument(std::string(field_name) + ": contains NUL byte");
    }
}

[[nodiscard]] const BplistValue* find_dict_entry(const BplistValue& dict, std::string_view key) {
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

[[nodiscard]] const BplistValue& require_dict_entry(const BplistValue& dict, std::string_view key) {
    const BplistValue* val = find_dict_entry(dict, key);
    if (val == nullptr) {
        throw std::invalid_argument(std::string("locale_archive: missing key ") + std::string(key));
    }
    return *val;
}

[[nodiscard]] const BplistValue& resolve_uid(const std::vector<BplistValue>& objects, const BplistValue& ref) {
    if (ref.type != BplistValue::Type::uid) {
        throw std::invalid_argument("locale_archive: expected UID reference");
    }
    if (ref.integer < 0 || static_cast<std::size_t>(ref.integer) >= objects.size()) {
        throw std::invalid_argument("locale_archive: UID reference out of bounds");
    }
    return objects[static_cast<std::size_t>(ref.integer)];
}

void validate_class_descriptor(const BplistValue& class_obj,
                               std::span<const std::string_view> allowed_classnames,
                               std::string_view required_base_class) {
    if (class_obj.type != BplistValue::Type::dictionary || class_obj.dictionary.size() != 2U) {
        throw std::invalid_argument("locale_archive: invalid $class descriptor");
    }
    const BplistValue& classname_val = require_dict_entry(class_obj, "$classname");
    if (classname_val.type != BplistValue::Type::string) {
        throw std::invalid_argument("locale_archive: $classname must be a string");
    }
    const bool allowed = std::any_of(allowed_classnames.begin(), allowed_classnames.end(),
                                     [&](std::string_view name) { return classname_val.string == name; });
    if (!allowed) {
        throw std::invalid_argument("locale_archive: unexpected $classname");
    }

    const BplistValue& classes_val = require_dict_entry(class_obj, "$classes");
    if (classes_val.type != BplistValue::Type::array) {
        throw std::invalid_argument("locale_archive: $classes must be an array");
    }
    bool has_required = false;
    bool has_nsobject = false;
    for (const auto& item : classes_val.array) {
        if (item.type != BplistValue::Type::string) {
            throw std::invalid_argument("locale_archive: $classes entry must be a string");
        }
        if (item.string == required_base_class) {
            has_required = true;
        }
        if (item.string == "NSObject") {
            has_nsobject = true;
        }
    }
    if (!has_required || !has_nsobject) {
        throw std::invalid_argument("locale_archive: $classes missing expected hierarchy");
    }
}

[[nodiscard]] const std::string& require_valid_string(const BplistValue& val, std::string_view field_name) {
    if (val.type != BplistValue::Type::string) {
        throw std::invalid_argument(std::string(field_name) + ": expected string");
    }
    validate_nonempty_string(val.string, field_name);
    return val.string;
}

[[nodiscard]] std::vector<std::string> decode_languages_array(const std::vector<BplistValue>& objects,
                                                              const BplistValue& lang_obj) {
    if (lang_obj.type != BplistValue::Type::dictionary || lang_obj.dictionary.size() != 2U) {
        throw std::invalid_argument("locale_archive: AppleLanguages must be a 2-entry dictionary");
    }
    const BplistValue& class_ref = require_dict_entry(lang_obj, "$class");
    static constexpr std::array<std::string_view, 2> kArrayClassNames = {"NSArray", "NSMutableArray"};
    validate_class_descriptor(resolve_uid(objects, class_ref), kArrayClassNames, "NSArray");

    const BplistValue& ns_objects = require_dict_entry(lang_obj, "NS.objects");
    if (ns_objects.type != BplistValue::Type::array) {
        throw std::invalid_argument("locale_archive: AppleLanguages NS.objects must be an array");
    }
    if (ns_objects.array.empty() || ns_objects.array.size() > kMaxLanguagesCount) {
        throw std::invalid_argument("locale_archive: AppleLanguages count out of range");
    }

    std::vector<std::string> languages;
    languages.reserve(ns_objects.array.size());
    std::unordered_set<std::string> seen;
    seen.reserve(ns_objects.array.size());

    for (const auto& elem_ref : ns_objects.array) {
        const BplistValue& elem = resolve_uid(objects, elem_ref);
        const std::string& lang = require_valid_string(elem, "AppleLanguages element");
        if (!seen.insert(lang).second) {
            throw std::invalid_argument("locale_archive: duplicate AppleLanguages entry");
        }
        languages.push_back(lang);
    }
    return languages;
}

}  // namespace

std::vector<std::uint8_t> encode_locale_preferences(const std::vector<std::string>& languages,
                                                    const std::string& locale) {
    validate_nonempty_string(locale, "AppleLocale");
    if (languages.empty() || languages.size() > kMaxLanguagesCount) {
        throw std::invalid_argument("locale_archive: languages count must be in 1..64");
    }
    {
        std::unordered_set<std::string_view> seen;
        seen.reserve(languages.size());
        for (const auto& lang : languages) {
            validate_nonempty_string(lang, "AppleLanguages element");
            if (!seen.insert(lang).second) {
                throw std::invalid_argument("locale_archive: duplicate language");
            }
        }
    }

    const std::size_t lang_count = languages.size();
    const std::size_t nsarray_class_idx = 6 + lang_count;
    const std::size_t nsdict_class_idx = 7 + lang_count;

    std::vector<BplistValue> lang_refs;
    lang_refs.reserve(lang_count);
    for (std::size_t i = 0; i < lang_count; ++i) {
        lang_refs.push_back(make_uid(6 + i));
    }

    std::vector<BplistValue> objects;
    objects.reserve(8 + lang_count);

    // [0] "$null"
    objects.push_back(BplistValue::make_string("$null"));

    // [1] Preferences dictionary
    objects.push_back(BplistValue::make_dictionary({
        {"NS.keys", BplistValue::make_array({make_uid(2), make_uid(3)})},
        {"NS.objects", BplistValue::make_array({make_uid(4), make_uid(5)})},
        {"$class", make_uid(nsdict_class_idx)},
    }));

    // [2] "AppleLocale"
    objects.push_back(BplistValue::make_string(std::string(kLocaleAppleLocale)));

    // [3] "AppleLanguages"
    objects.push_back(BplistValue::make_string(std::string(kLocaleAppleLanguages)));

    // [4] <locale>
    objects.push_back(BplistValue::make_string(locale));

    // [5] Languages array object
    objects.push_back(BplistValue::make_dictionary({
        {"NS.objects", BplistValue::make_array(std::move(lang_refs))},
        {"$class", make_uid(nsarray_class_idx)},
    }));

    // [6 .. 5 + L] Language strings
    for (const auto& lang : languages) {
        objects.push_back(BplistValue::make_string(lang));
    }

    // [6 + L] NSArray class descriptor
    objects.push_back(BplistValue::make_dictionary({
        {"$classname", BplistValue::make_string("NSArray")},
        {"$classes",
         BplistValue::make_array({BplistValue::make_string("NSArray"), BplistValue::make_string("NSObject")})},
    }));

    // [7 + L] NSDictionary class descriptor
    objects.push_back(BplistValue::make_dictionary({
        {"$classname", BplistValue::make_string("NSDictionary")},
        {"$classes",
         BplistValue::make_array(
             {BplistValue::make_string("NSDictionary"), BplistValue::make_string("NSObject")})},
    }));

    BplistValue root = BplistValue::make_dictionary({
        {"$version", BplistValue::make_integer(kNsKeyedArchiverVersion)},
        {"$archiver", BplistValue::make_string("NSKeyedArchiver")},
        {"$top", BplistValue::make_dictionary({{std::string(kLocalePreferencesTopKey), make_uid(1)}})},
        {"$objects", BplistValue::make_array(std::move(objects))},
    });

    std::vector<std::uint8_t> encoded = encode_bplist(root);
    if (encoded.size() > kMaxArchiveBytes) {
        throw std::invalid_argument("locale_archive: encoded archive exceeds 1 MiB limit");
    }
    return encoded;
}

LocalePreferences decode_locale_preferences(std::span<const std::uint8_t> encoded) {
    if (encoded.empty() || encoded.size() > kMaxArchiveBytes) {
        throw std::invalid_argument("locale_archive: invalid encoded archive size");
    }

    const BplistValue root = decode_bplist(encoded);
    if (root.type != BplistValue::Type::dictionary || root.dictionary.size() != 4U) {
        throw std::invalid_argument("locale_archive: root must be a 4-entry dictionary");
    }

    const BplistValue& version = require_dict_entry(root, "$version");
    if (version.type != BplistValue::Type::integer || version.integer != kNsKeyedArchiverVersion) {
        throw std::invalid_argument("locale_archive: invalid $version");
    }

    const BplistValue& archiver = require_dict_entry(root, "$archiver");
    if (archiver.type != BplistValue::Type::string || archiver.string != "NSKeyedArchiver") {
        throw std::invalid_argument("locale_archive: invalid $archiver");
    }

    const BplistValue& top = require_dict_entry(root, "$top");
    if (top.type != BplistValue::Type::dictionary || top.dictionary.size() != 1U) {
        throw std::invalid_argument("locale_archive: $top must be a 1-entry dictionary");
    }
    const BplistValue& top_ref = require_dict_entry(top, kLocalePreferencesTopKey);

    const BplistValue& objects_val = require_dict_entry(root, "$objects");
    if (objects_val.type != BplistValue::Type::array || objects_val.array.size() < 2U) {
        throw std::invalid_argument("locale_archive: invalid $objects array");
    }
    if (objects_val.array[0].type != BplistValue::Type::string || objects_val.array[0].string != "$null") {
        throw std::invalid_argument("locale_archive: $objects[0] must be \"$null\"");
    }

    const auto& objects = objects_val.array;
    const BplistValue& prefs_obj = resolve_uid(objects, top_ref);
    if (prefs_obj.type != BplistValue::Type::dictionary || prefs_obj.dictionary.size() != 3U) {
        throw std::invalid_argument("locale_archive: preferences object must be a 3-entry dictionary");
    }

    const BplistValue& prefs_class_ref = require_dict_entry(prefs_obj, "$class");
    static constexpr std::array<std::string_view, 1> kDictClassNames = {"NSDictionary"};
    validate_class_descriptor(resolve_uid(objects, prefs_class_ref), kDictClassNames, "NSDictionary");

    const BplistValue& ns_keys = require_dict_entry(prefs_obj, "NS.keys");
    const BplistValue& ns_objects = require_dict_entry(prefs_obj, "NS.objects");
    if (ns_keys.type != BplistValue::Type::array || ns_objects.type != BplistValue::Type::array) {
        throw std::invalid_argument("locale_archive: NS.keys and NS.objects must be arrays");
    }
    const std::size_t entry_count = ns_keys.array.size();
    if (entry_count != ns_objects.array.size() || entry_count < 2U || entry_count > 6U) {
        throw std::invalid_argument("locale_archive: invalid NS.keys/NS.objects count");
    }

    LocalePreferences result;
    bool has_languages = false;
    bool has_locale = false;
    std::unordered_set<std::string> seen_keys;
    seen_keys.reserve(entry_count);

    for (std::size_t i = 0; i < entry_count; ++i) {
        const BplistValue& key_obj = resolve_uid(objects, ns_keys.array[i]);
        const std::string& key = require_valid_string(key_obj, "NS.keys element");
        if (!seen_keys.insert(key).second) {
            throw std::invalid_argument("locale_archive: duplicate key in preferences dictionary");
        }

        const BplistValue& val_obj = resolve_uid(objects, ns_objects.array[i]);
        if (key == kLocaleAppleLanguages) {
            result.languages = decode_languages_array(objects, val_obj);
            has_languages = true;
        } else if (key == kLocaleAppleLocale) {
            result.locale = require_valid_string(val_obj, kLocaleAppleLocale);
            has_locale = true;
        } else if (key == "AppleTemperatureUnit") {
            result.temperature_unit = require_valid_string(val_obj, "AppleTemperatureUnit");
        } else if (key == "AppleICUForce12HourTime") {
            if (val_obj.type != BplistValue::Type::boolean) {
                throw std::invalid_argument("locale_archive: AppleICUForce12HourTime must be boolean");
            }
            result.force_12_hour = val_obj.boolean;
        } else if (key == "AppleICUForce24HourTime") {
            if (val_obj.type != BplistValue::Type::boolean) {
                throw std::invalid_argument("locale_archive: AppleICUForce24HourTime must be boolean");
            }
            result.force_24_hour = val_obj.boolean;
        } else if (key == "ArchivedInflection") {
            if (val_obj.type != BplistValue::Type::data || val_obj.data.empty() ||
                val_obj.data.size() > kMaxArchiveBytes) {
                throw std::invalid_argument("locale_archive: ArchivedInflection must be non-empty data <= 1 MiB");
            }
            result.archived_inflection = val_obj.data;
        } else {
            throw std::invalid_argument("locale_archive: unknown key in preferences dictionary");
        }
    }

    if (!has_languages || !has_locale) {
        throw std::invalid_argument("locale_archive: missing required AppleLanguages or AppleLocale");
    }

    return result;
}

}  // namespace aw
