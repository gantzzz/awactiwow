#include "aw/nano_setup.hpp"

#include "aw/nano_registry_data.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kMaxValueNodes = 4096;
constexpr std::size_t kMaxPreferredLanguages = 64;
constexpr double kAppleEpochOffsetSeconds = 978307200.0;

bool is_ascii_space(unsigned char ch) {
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '\v' || ch == '\f';
}

std::string trim_ascii(std::string_view sv) {
    std::size_t start = 0;
    while (start < sv.size() && is_ascii_space(static_cast<unsigned char>(sv[start]))) {
        ++start;
    }
    std::size_t end = sv.size();
    while (end > start && is_ascii_space(static_cast<unsigned char>(sv[end - 1]))) {
        --end;
    }
    return std::string(sv.substr(start, end - start));
}

bool has_non_whitespace(std::string_view sv) {
    for (const unsigned char ch : sv) {
        if (ch == '\0') {
            return false;
        }
    }
    return !trim_ascii(sv).empty();
}

int hex_nibble(char ch) {
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return 10 + (ch - 'a');
    }
    if (ch >= 'A' && ch <= 'F') {
        return 10 + (ch - 'A');
    }
    return -1;
}

std::array<std::uint8_t, 16> parse_canonical_uuid_bytes(const std::string& uuid) {
    if (!is_canonical_uuid(uuid)) {
        throw std::invalid_argument("non-canonical UUID string");
    }
    std::array<std::uint8_t, 16> out{};
    std::size_t byte_idx = 0;
    for (std::size_t i = 0; i < uuid.size();) {
        if (uuid[i] == '-') {
            ++i;
            continue;
        }
        const int hi = hex_nibble(uuid[i]);
        const int lo = hex_nibble(uuid[i + 1]);
        if (hi < 0 || lo < 0) {
            throw std::invalid_argument("invalid hex character in UUID");
        }
        out[byte_idx++] = static_cast<std::uint8_t>((hi << 4) | lo);
        i += 2;
    }
    return out;
}

std::string format_uuid_lower(const std::array<std::uint8_t, 16>& bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(36);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            out.push_back('-');
        }
        out.push_back(kHex[(bytes[i] >> 4U) & 0x0fU]);
        out.push_back(kHex[bytes[i] & 0x0fU]);
    }
    return out;
}

std::vector<RegistryProperty> build_phone_properties(std::span<const std::uint8_t> bluetooth_address) {
    if (bluetooth_address.size() != 6) {
        throw std::invalid_argument("bluetooth_address must be 6 bytes");
    }

    std::vector<RegistryProperty> props;
    props.reserve(kPhonePropertyNameCount);
    for (std::size_t i = 0; i < kPhonePropertyNameCount; ++i) {
        props.push_back(RegistryProperty{.name = kPhonePropertyNameStrings[i], .value = std::nullopt});
    }

    auto set_data = [&](std::size_t slot, std::span<const std::uint8_t> bytes) {
        RegistryPropertyValue v;
        v.data_value = std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        props[slot].value = std::move(v);
    };
    auto set_string = [&](std::size_t slot, std::string s) {
        RegistryPropertyValue v;
        v.string_value = std::move(s);
        props[slot].value = std::move(v);
    };
    auto set_int32 = [&](std::size_t slot, std::int32_t n) {
        RegistryPropertyValue v;
        RegistryNumberValue num;
        num.int32_value = n;
        v.number_value = num;
        props[slot].value = std::move(v);
    };
    auto set_bool = [&](std::size_t slot, bool b) {
        RegistryPropertyValue v;
        RegistryNumberValue num;
        num.bool_value = b;
        v.number_value = num;
        props[slot].value = std::move(v);
    };

    set_data(16, bluetooth_address);
    set_string(20, "iPhone18,1");
    set_string(22, "iPhone");
    set_string(26, "V53AP");
    set_string(31, "iPhone");
    set_int32(32, 3);
    set_int32(33, 0);
    set_int32(36, 1);
    set_bool(37, false);
    set_bool(38, true);
    set_int32(39, 4);
    set_string(40, "iPhone");
    set_bool(42, false);
    set_string(44, "26.6");

    std::vector<std::string> cap_uuids;
    cap_uuids.reserve(kPhoneCapabilityUuidCount);
    for (std::size_t i = 0; i < kPhoneCapabilityUuidCount; ++i) {
        cap_uuids.emplace_back(kPhoneCapabilityUuidStrings[i]);
    }
    props[48].value = make_uuid_set(cap_uuids);

    set_bool(49, false);
    set_bool(51, true);
    set_bool(52, true);
    set_string(53, "iPhone 17 Pro");
    set_int32(54, 0x0100000c);
    set_int32(55, 2);

    RegistryPropertyValue chip_id;
    RegistryNumberValue chip_num;
    chip_num.int64_value = 0x8150;
    chip_num.has_is_unsigned = true;
    chip_num.is_unsigned = true;
    chip_id.number_value = chip_num;
    props[57].value = std::move(chip_id);

    set_bool(58, false);
    return props;
}

bool is_relevant_property(std::string_view name) {
    return name == "productType" || name == "modelNumber" || name == "chipID" ||
           name == "capabilities" || name == "preferredLanguages" || name == "currentUserLocale";
}

bool property_triggers_is_setup(const RegistryProperty& prop) {
    if (prop.name != "isSetup" || !prop.value.has_value()) {
        return false;
    }
    const auto& v = *prop.value;
    if ((v.has_is_error && v.is_error) || (v.has_is_set && !v.is_set) || !v.number_value.has_value()) {
        return false;
    }
    const auto& n = *v.number_value;
    return (n.bool_value.has_value() && *n.bool_value) ||
           (n.int32_value.has_value() && *n.int32_value == 1) ||
           (n.int64_value.has_value() && *n.int64_value == 1);
}

std::optional<std::string> extract_scalar_string(const RegistryPropertyValue& val) {
    if (val.has_is_error && val.is_error) {
        return std::nullopt;
    }
    if (val.string_value.has_value()) {
        std::string trimmed = trim_ascii(*val.string_value);
        if (!trimmed.empty() && trimmed.find('\0') == std::string::npos) {
            return trimmed;
        }
        return std::nullopt;
    }
    if (val.data_value.has_value()) {
        std::string raw(reinterpret_cast<const char*>(val.data_value->data()), val.data_value->size());
        std::string trimmed = trim_ascii(raw);
        if (!trimmed.empty() && trimmed.find('\0') == std::string::npos) {
            return trimmed;
        }
        return std::nullopt;
    }
    if (val.number_value.has_value()) {
        const auto& n = *val.number_value;
        if (n.int32_value.has_value()) {
            if (n.has_is_unsigned && n.is_unsigned) {
                return std::to_string(static_cast<std::uint32_t>(*n.int32_value));
            }
            return std::to_string(*n.int32_value);
        }
        if (n.int64_value.has_value()) {
            if (n.has_is_unsigned && n.is_unsigned) {
                return std::to_string(static_cast<std::uint64_t>(*n.int64_value));
            }
            return std::to_string(*n.int64_value);
        }
    }
    if (val.uuid_value.has_value()) {
        return format_uuid_lower(*val.uuid_value);
    }
    return std::nullopt;
}

std::optional<std::int64_t> parse_integer_string(std::string_view raw) {
    const std::string trimmed = trim_ascii(raw);
    if (trimmed.empty()) {
        return std::nullopt;
    }
    int base = 10;
    std::string_view digits = trimmed;
    if (digits.size() >= 2 && digits[0] == '0' && (digits[1] == 'x' || digits[1] == 'X')) {
        base = 16;
        digits.remove_prefix(2);
        if (digits.empty()) {
            return std::nullopt;
        }
    }
    std::int64_t value = 0;
    const char* begin = digits.data();
    const char* end = digits.data() + digits.size();
    const auto [ptr, ec] = std::from_chars(begin, end, value, base);
    if (ec == std::errc() && ptr == end) {
        return value;
    }
    return std::nullopt;
}

std::optional<std::int64_t> extract_chip_id(const RegistryPropertyValue& val) {
    if (val.has_is_error && val.is_error) {
        return std::nullopt;
    }
    if (val.number_value.has_value()) {
        const auto& n = *val.number_value;
        if (n.int32_value.has_value()) {
            if (n.has_is_unsigned && n.is_unsigned) {
                if (n.has_is_short_or_char && n.is_short_or_char) {
                    return static_cast<std::int64_t>(static_cast<std::uint16_t>(*n.int32_value));
                }
                return static_cast<std::int64_t>(static_cast<std::uint32_t>(*n.int32_value));
            }
            if (n.has_is_short_or_char && n.is_short_or_char) {
                return static_cast<std::int64_t>(static_cast<std::int16_t>(*n.int32_value));
            }
            return static_cast<std::int64_t>(*n.int32_value);
        }
        if (n.int64_value.has_value()) {
            if (n.has_is_unsigned && n.is_unsigned && *n.int64_value < 0) {
                return std::nullopt;
            }
            return *n.int64_value;
        }
        if (n.double_value.has_value()) {
            const double d = *n.double_value;
            if (!std::isfinite(d) || std::trunc(d) != d ||
                d < -9223372036854775808.0 || d >= 9223372036854775808.0) {
                return std::nullopt;
            }
            return static_cast<std::int64_t>(d);
        }
        if (n.float_value.has_value()) {
            const float f = *n.float_value;
            if (!std::isfinite(f) || std::trunc(f) != f ||
                f < -9223372036854775808.0F || f >= 9223372036854775808.0F) {
                return std::nullopt;
            }
            return static_cast<std::int64_t>(f);
        }
    }
    if (val.string_value.has_value()) {
        return parse_integer_string(*val.string_value);
    }
    if (val.data_value.has_value()) {
        const auto& bytes = *val.data_value;
        if (bytes.empty()) {
            return std::nullopt;
        }
        std::uint64_t accum = 0;
        for (const std::uint8_t b : bytes) {
            accum = (accum << 8U) | b;
        }
        return static_cast<std::int64_t>(accum);
    }
    return std::nullopt;
}

}  // namespace

bool nano_topic_is_registry(const std::string& topic) {
    return topic == kNanoClassDTopic || topic == kNanoClassCTopic ||
           topic == "nano-class-d" || topic == "nano-class-c";
}

bool nano_lane_is_class_d(const std::string& service_name) {
    return service_name.find("Urgent-D") != std::string::npos;
}

bool nano_lane_is_class_c(const std::string& service_name) {
    return service_name.find("Urgent-C") != std::string::npos;
}

RegistryPropertyValue make_uuid_set(const std::vector<std::string>& uuids) {
    if (uuids.size() > kMaxValueNodes) {
        throw std::invalid_argument("UUID set exceeds maximum value node count");
    }

    RegistryPropertyValue set_val;
    set_val.has_is_set = true;
    set_val.is_set = true;
    set_val.array_values.reserve(uuids.size());

    std::set<std::array<std::uint8_t, 16>> seen;
    for (const auto& uuid_str : uuids) {
        const auto bytes = parse_canonical_uuid_bytes(uuid_str);
        if (!seen.insert(bytes).second) {
            throw std::invalid_argument("duplicate UUID in make_uuid_set");
        }
        RegistryPropertyValue child;
        child.uuid_value = bytes;
        set_val.array_values.push_back(std::move(child));
    }
    return set_val;
}

std::optional<std::set<std::string>> decode_uuid_set(const RegistryPropertyValue& value) {
    if ((value.has_is_error && value.is_error) || !value.has_is_set || !value.is_set ||
        value.array_values.empty()) {
        return std::nullopt;
    }

    std::set<std::string> out;
    for (const auto& child : value.array_values) {
        if ((child.has_is_error && child.is_error) || !child.uuid_value.has_value()) {
            return std::nullopt;
        }
        if (!out.insert(format_uuid_lower(*child.uuid_value)).second) {
            return std::nullopt;
        }
    }
    return out;
}

std::vector<std::uint8_t> encode_phone_full_snapshot(
    std::span<const std::uint8_t> bluetooth_address, std::uint64_t unix_milliseconds) {
    RegistrySnapshot snapshot;
    snapshot.complete = true;
    snapshot.properties = build_phone_properties(bluetooth_address);
    snapshot.born_on = static_cast<double>(unix_milliseconds) / 1000.0 - kAppleEpochOffsetSeconds;
    return encode_registry_snapshot(snapshot);
}

std::vector<std::uint8_t> encode_phone_property_response(
    std::span<const std::uint8_t> bluetooth_address) {
    const std::vector<RegistryProperty> props = build_phone_properties(bluetooth_address);
    return encode_registry_property_response(props);
}

std::vector<NanoSetupAction> NanoInitialSetup::start(int watch_pairing_version) {
    if (started_) {
        return {};
    }
    if (watch_pairing_version < 0 || watch_pairing_version > 0xffff) {
        throw std::invalid_argument("watch_pairing_version must be in 0..0xffff");
    }
    started_ = true;
    watch_version_ = watch_pairing_version;
    return {
        NanoSetupAction{
            .type = NanoSetupAction::Type::send_compat_check,
            .compat_state = kNanoCompatCheck,
            .watch_pairing_version = watch_version_,
            .response_identifier = {},
        },
    };
}

void NanoInitialSetup::note_sent(NanoSetupAction::Type type, std::uint32_t sequence) {
    if (!started_) {
        return;
    }
    if (type == NanoSetupAction::Type::send_compat_check && !snapshot_sent_ && !transport_complete_) {
        check_sequence_ = sequence;
    } else if (type == NanoSetupAction::Type::send_phone_snapshot) {
        snapshot_sequence_ = sequence;
    }
}

std::vector<NanoSetupAction> NanoInitialSetup::on_ack(const std::string& lane_service,
                                                     std::uint32_t sequence) {
    if (!started_) {
        return {};
    }
    if (check_sequence_.has_value() && *check_sequence_ == sequence &&
        nano_lane_is_class_d(lane_service)) {
        check_sequence_.reset();
        if (!snapshot_sent_ && !transport_complete_) {
            snapshot_sent_ = true;
            return {
                NanoSetupAction{
                    .type = NanoSetupAction::Type::send_phone_snapshot,
                    .compat_state = kNanoCompatCheck,
                    .watch_pairing_version = watch_version_,
                    .response_identifier = {},
                },
            };
        }
        return {};
    }
    if (snapshot_sequence_.has_value() && *snapshot_sequence_ == sequence &&
        nano_lane_is_class_c(lane_service)) {
        snapshot_sequence_.reset();
        snapshot_acked_ = true;
        if (!request_sent_) {
            request_sent_ = true;
            return {
                NanoSetupAction{
                    .type = NanoSetupAction::Type::send_property_request,
                    .compat_state = kNanoCompatCheck,
                    .watch_pairing_version = watch_version_,
                    .response_identifier = {},
                },
            };
        }
        return {};
    }
    return {};
}

std::vector<NanoSetupAction> NanoInitialSetup::on_snapshot_ack_timeout() {
    if (started_ && snapshot_sent_ && !snapshot_acked_ && !request_sent_) {
        request_sent_ = true;
        return {
            NanoSetupAction{
                .type = NanoSetupAction::Type::send_property_request,
                .compat_state = kNanoCompatCheck,
                .watch_pairing_version = watch_version_,
                .response_identifier = {},
            },
        };
    }
    return {};
}

void NanoInitialSetup::remember(const std::vector<RegistryProperty>& properties, bool full) {
    if (full) {
        accumulated_.clear();
    }
    for (const auto& prop : properties) {
        if (!is_relevant_property(prop.name)) {
            continue;
        }
        if (!prop.value.has_value() || (prop.value->has_is_error && prop.value->is_error)) {
            accumulated_.erase(prop.name);
        } else {
            accumulated_[prop.name] = prop;
        }
    }
}

void NanoInitialSetup::reject(std::string reason) {
    rejected_ = true;
    rejection_reason_ = std::move(reason);
}

void NanoInitialSetup::append_validation_actions(std::vector<NanoSetupAction>& actions) {
    if (identity_validated_ || rejected_) {
        return;
    }

    const auto it_product = accumulated_.find("productType");
    const auto it_model = accumulated_.find("modelNumber");
    const auto it_chip = accumulated_.find("chipID");
    const auto it_caps = accumulated_.find("capabilities");
    if (it_product == accumulated_.end() || it_model == accumulated_.end() ||
        it_chip == accumulated_.end() || it_caps == accumulated_.end()) {
        return;
    }

    const auto product = it_product->second.value.has_value()
                             ? extract_scalar_string(*it_product->second.value)
                             : std::nullopt;
    if (!product.has_value()) {
        reject("invalid Watch productType");
        return;
    }

    const auto model = it_model->second.value.has_value()
                           ? extract_scalar_string(*it_model->second.value)
                           : std::nullopt;
    if (!model.has_value()) {
        reject("invalid Watch modelNumber");
        return;
    }

    const auto chip = it_chip->second.value.has_value()
                          ? extract_chip_id(*it_chip->second.value)
                          : std::nullopt;
    if (!chip.has_value()) {
        reject("invalid Watch chipID");
        return;
    }

    const auto caps = it_caps->second.value.has_value()
                          ? decode_uuid_set(*it_caps->second.value)
                          : std::nullopt;
    if (!caps.has_value()) {
        reject("invalid Watch capabilities UUID set");
        return;
    }
    if (!caps->contains(std::string(kNanoPairingSessionCapability))) {
        reject("Watch capabilities missing pairing-session capability");
        return;
    }

    identity_.product_type = *product;
    identity_.model_number = *model;
    identity_.chip_id = *chip;
    identity_.has_chip_id = true;
    identity_.capability_count = caps->size();
    identity_.pairing_session_capability = true;
    identity_.has_preferred_languages = accumulated_.contains("preferredLanguages");
    identity_.has_current_user_locale = accumulated_.contains("currentUserLocale");

    identity_validated_ = true;
    transport_complete_ = true;

    actions.push_back(NanoSetupAction{
        .type = NanoSetupAction::Type::send_compat_check,
        .compat_state = kNanoCompatConfigure,
        .watch_pairing_version = watch_version_,
        .response_identifier = {},
    });
    actions.push_back(NanoSetupAction{
        .type = NanoSetupAction::Type::transport_complete,
        .compat_state = kNanoCompatConfigure,
        .watch_pairing_version = watch_version_,
        .response_identifier = {},
    });
}

std::vector<NanoSetupAction> NanoInitialSetup::on_message(const std::string& lane_service,
                                                          const IdsAppMessage& message) {
    if (!started_) {
        return {};
    }
    if (message.kind != IdsAppMessageKind::Data && message.kind != IdsAppMessageKind::Protobuf) {
        return {};
    }

    const bool candidate =
        nano_topic_is_registry(message.topic) ||
        (message.topic.empty() &&
         (nano_lane_is_class_c(lane_service) || nano_lane_is_class_d(lane_service)));
    if (!candidate) {
        return {};
    }

    if (message.kind == IdsAppMessageKind::Protobuf &&
        message.protobuf_type == kRegistryPropertyRequest && !message.protobuf_response) {
        if (is_canonical_uuid(message.message_uuid)) {
            return {
                NanoSetupAction{
                    .type = NanoSetupAction::Type::send_phone_response,
                    .compat_state = kNanoCompatCheck,
                    .watch_pairing_version = watch_version_,
                    .response_identifier = message.message_uuid,
                },
            };
        }
        return {};
    }

    const bool is_snapshot_msg =
        message.kind == IdsAppMessageKind::Data ||
        (message.kind == IdsAppMessageKind::Protobuf &&
         message.protobuf_type == kRegistryPropertiesChanged);
    const bool is_response_msg =
        message.kind == IdsAppMessageKind::Protobuf &&
        message.protobuf_type == kRegistryPropertyRequest && message.protobuf_response;
    if (!is_snapshot_msg && !is_response_msg) {
        return {};
    }

    std::vector<RegistryProperty> properties;
    bool full = false;
    bool decoded = false;
    const std::span<const std::uint8_t> raw_payload(message.payload);
    for (const std::size_t offset : {std::size_t{0}, std::size_t{2}, std::size_t{3}}) {
        if (offset > raw_payload.size()) {
            continue;
        }
        try {
            const auto slice = raw_payload.subspan(offset);
            if (is_snapshot_msg) {
                RegistrySnapshot snap = decode_registry_snapshot(slice);
                properties = std::move(snap.properties);
                full = snap.complete;
            } else {
                properties = decode_registry_property_response(slice);
                full = true;
            }
            decoded = true;
            break;
        } catch (...) {
        }
    }

    if (!decoded) {
        return {};
    }

    watch_property_count_ = properties.size();
    watch_payload_bytes_ = message.payload.size();

    for (const auto& prop : properties) {
        if (property_triggers_is_setup(prop)) {
            is_setup_observed_ = true;
            break;
        }
    }

    remember(properties, full);

    std::vector<NanoSetupAction> actions;
    append_validation_actions(actions);
    return actions;
}

std::vector<std::string> NanoInitialSetup::watch_preferred_languages() const {
    const auto it = accumulated_.find("preferredLanguages");
    if (it == accumulated_.end() || !it->second.value.has_value()) {
        return {};
    }
    const auto& val = *it->second.value;
    if ((val.has_is_error && val.is_error) || (val.has_is_set && val.is_set) ||
        val.dictionary_key != nullptr || val.array_values.empty() ||
        val.array_values.size() > kMaxPreferredLanguages) {
        return {};
    }

    std::vector<std::string> langs;
    langs.reserve(val.array_values.size());
    for (const auto& item : val.array_values) {
        if ((item.has_is_error && item.is_error) || item.dictionary_key != nullptr ||
            !item.string_value.has_value() || !has_non_whitespace(*item.string_value)) {
            return {};
        }
        langs.push_back(*item.string_value);
    }
    return langs;
}

std::string NanoInitialSetup::watch_current_user_locale() const {
    const auto it = accumulated_.find("currentUserLocale");
    if (it == accumulated_.end() || !it->second.value.has_value()) {
        return {};
    }
    const auto& val = *it->second.value;
    if ((val.has_is_error && val.is_error) || val.dictionary_key != nullptr ||
        !val.string_value.has_value() || !has_non_whitespace(*val.string_value)) {
        return {};
    }
    return *val.string_value;
}

}  // namespace aw
