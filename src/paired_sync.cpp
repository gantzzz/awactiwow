#include "aw/paired_sync.hpp"

#include "aw/bplist.hpp"

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kMaxPayload = 1048576;
constexpr std::size_t kMaxKeys = 128;

void append_varint(std::vector<std::uint8_t>& out, std::uint64_t value) {
    while (value >= 0x80U) {
        out.push_back(static_cast<std::uint8_t>((value & 0x7fU) | 0x80U));
        value >>= 7U;
    }
    out.push_back(static_cast<std::uint8_t>(value));
}

void append_tag(std::vector<std::uint8_t>& out, std::uint32_t field_number, std::uint8_t wire_type) {
    append_varint(out, (static_cast<std::uint64_t>(field_number) << 3U) | wire_type);
}

void append_double_le(std::vector<std::uint8_t>& out, double value) {
    std::uint64_t bits = 0;
    std::memcpy(&bits, &value, sizeof(bits));
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<std::uint8_t>((bits >> (8 * i)) & 0xffU));
    }
}

void append_bytes(std::vector<std::uint8_t>& out, std::uint32_t field_number,
                  std::span<const std::uint8_t> bytes) {
    append_tag(out, field_number, 2);
    append_varint(out, bytes.size());
    out.insert(out.end(), bytes.begin(), bytes.end());
}

void append_string(std::vector<std::uint8_t>& out, std::uint32_t field_number, std::string_view sv) {
    append_tag(out, field_number, 2);
    append_varint(out, sv.size());
    for (const char ch : sv) {
        out.push_back(static_cast<std::uint8_t>(ch));
    }
}

class PbReader {
public:
    explicit PbReader(std::span<const std::uint8_t> data) : data_(data) {}

    [[nodiscard]] bool eof() const noexcept { return pos_ == data_.size(); }

    [[nodiscard]] std::uint64_t read_varint() {
        std::uint64_t result = 0;
        for (unsigned i = 0; i < 10; ++i) {
            if (pos_ >= data_.size()) {
                throw std::invalid_argument("truncated protobuf varint");
            }
            const std::uint8_t byte = data_[pos_++];
            if (i == 9 && (byte & 0xfeU) != 0) {
                throw std::invalid_argument("overflow in protobuf varint");
            }
            result |= static_cast<std::uint64_t>(byte & 0x7fU) << (7U * i);
            if ((byte & 0x80U) == 0) {
                return result;
            }
        }
        throw std::invalid_argument("overlong protobuf varint");
    }

    struct Tag {
        std::uint32_t field = 0;
        std::uint8_t wire = 0;
    };

    [[nodiscard]] Tag read_tag() {
        const std::uint64_t raw = read_varint();
        if (raw > std::numeric_limits<std::uint32_t>::max()) {
            throw std::invalid_argument("protobuf tag exceeds uint32");
        }
        const auto tag32 = static_cast<std::uint32_t>(raw);
        const std::uint32_t field = tag32 >> 3U;
        const auto wire = static_cast<std::uint8_t>(tag32 & 0x07U);
        if (field == 0 || (wire != 0 && wire != 1 && wire != 2 && wire != 5)) {
            throw std::invalid_argument("invalid protobuf tag or wire type");
        }
        return Tag{field, wire};
    }

    [[nodiscard]] double read_fixed64_double() {
        if (data_.size() - pos_ < 8) {
            throw std::invalid_argument("truncated protobuf fixed64");
        }
        std::uint64_t bits = 0;
        for (int i = 0; i < 8; ++i) {
            bits |= static_cast<std::uint64_t>(data_[pos_++]) << (8 * i);
        }
        double value = 0.0;
        std::memcpy(&value, &bits, sizeof(value));
        return value;
    }

    [[nodiscard]] std::span<const std::uint8_t> read_length_delimited() {
        const std::uint64_t len = read_varint();
        if (len > data_.size() - pos_) {
            throw std::invalid_argument("truncated protobuf length-delimited field");
        }
        const auto slice = data_.subspan(pos_, static_cast<std::size_t>(len));
        pos_ += static_cast<std::size_t>(len);
        return slice;
    }

    void skip_field(std::uint8_t wire) {
        switch (wire) {
        case 0:
            (void)read_varint();
            break;
        case 1:
            if (data_.size() - pos_ < 8) {
                throw std::invalid_argument("truncated protobuf fixed64");
            }
            pos_ += 8;
            break;
        case 2:
            (void)read_length_delimited();
            break;
        case 5:
            if (data_.size() - pos_ < 4) {
                throw std::invalid_argument("truncated protobuf fixed32");
            }
            pos_ += 4;
            break;
        default:
            throw std::invalid_argument("unsupported protobuf wire type");
        }
    }

private:
    std::span<const std::uint8_t> data_;
    std::size_t pos_ = 0;
};

PairedSyncKey decode_key(std::span<const std::uint8_t> bytes) {
    PairedSyncKey key;
    bool has_key = false;
    bool has_value = false;
    PbReader reader(bytes);

    while (!reader.eof()) {
        const auto tag = reader.read_tag();
        if (tag.field == 1) {
            if (has_key || tag.wire != 2) {
                throw std::invalid_argument("invalid or duplicate key field in PairedSyncKey");
            }
            const auto slice = reader.read_length_delimited();
            if (slice.empty()) {
                throw std::invalid_argument("PairedSyncKey name must be non-empty");
            }
            key.key.assign(reinterpret_cast<const char*>(slice.data()), slice.size());
            has_key = true;
        } else if (tag.field == 2) {
            if (has_value || tag.wire != 2) {
                throw std::invalid_argument("invalid or duplicate value field in PairedSyncKey");
            }
            const auto slice = reader.read_length_delimited();
            key.value.assign(slice.begin(), slice.end());
            has_value = true;
        } else if (tag.field == 3) {
            if (key.has_two_way_sync || tag.wire != 0) {
                throw std::invalid_argument("invalid or duplicate two_way_sync in PairedSyncKey");
            }
            const std::uint64_t val = reader.read_varint();
            if (val > 1) {
                throw std::invalid_argument("two_way_sync boolean out of range");
            }
            key.two_way_sync = (val == 1);
            key.has_two_way_sync = true;
        } else if (tag.field == 4) {
            if (key.has_timestamp || tag.wire != 1) {
                throw std::invalid_argument("invalid or duplicate timestamp in PairedSyncKey");
            }
            const double ts = reader.read_fixed64_double();
            if (!std::isfinite(ts)) {
                throw std::invalid_argument("PairedSyncKey timestamp must be finite");
            }
            key.timestamp = ts;
            key.has_timestamp = true;
        } else {
            reader.skip_field(tag.wire);
        }
    }
    if (!has_key) {
        throw std::invalid_argument("missing required key field in PairedSyncKey");
    }
    return key;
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

std::optional<std::int64_t> extract_exact_int64(const BplistValue& dict, std::string_view key) {
    const BplistValue* val = find_dict_entry(dict, key);
    if (!val) {
        return std::nullopt;
    }
    if (val->type == BplistValue::Type::integer) {
        return val->integer;
    }
    if (val->type == BplistValue::Type::real) {
        const double d = val->real;
        if (!std::isfinite(d) || std::trunc(d) != d) {
            return std::nullopt;
        }
        constexpr double kMinInt64 = -9223372036854775808.0;
        constexpr double kMaxPlus1Int64 = 9223372036854775808.0;
        if (d < kMinInt64 || d >= kMaxPlus1Int64) {
            return std::nullopt;
        }
        return static_cast<std::int64_t>(d);
    }
    return std::nullopt;
}

std::optional<bool> extract_bool(const BplistValue& dict, std::string_view key) {
    const BplistValue* val = find_dict_entry(dict, key);
    if (!val || val->type != BplistValue::Type::boolean) {
        return std::nullopt;
    }
    return val->boolean;
}

}  // namespace

bool paired_sync_is_service(std::string_view topic) {
    return topic == kPairedSyncService || topic == kPreferenceSyncService;
}

bool paired_sync_is_inbound_user_defaults(int protobuf_type) {
    return protobuf_type == kPairedSyncUserDefaultsType || protobuf_type == kPairedSyncBackupType;
}

std::vector<std::uint8_t> encode_paired_sync(const PairedSyncMessage& message) {
    if (!std::isfinite(message.timestamp)) {
        throw std::invalid_argument("PairedSyncMessage timestamp must be finite");
    }
    if (message.domain.empty()) {
        throw std::invalid_argument("PairedSyncMessage domain must be non-empty");
    }
    if (message.keys.empty()) {
        throw std::invalid_argument("PairedSyncMessage requires at least one key");
    }

    std::vector<std::uint8_t> out;
    append_tag(out, 1, 1);
    append_double_le(out, message.timestamp);
    append_string(out, 2, message.domain);

    for (const auto& key : message.keys) {
        if (key.key.empty()) {
            throw std::invalid_argument("PairedSyncKey name must be non-empty");
        }
        if (key.has_timestamp && !std::isfinite(key.timestamp)) {
            throw std::invalid_argument("PairedSyncKey timestamp must be finite");
        }
        std::vector<std::uint8_t> encoded_key;
        append_string(encoded_key, 1, key.key);
        if (!key.value.empty()) {
            append_bytes(encoded_key, 2, key.value);
        }
        if (key.has_two_way_sync) {
            append_tag(encoded_key, 3, 0);
            append_varint(encoded_key, key.two_way_sync ? 1U : 0U);
        }
        if (key.has_timestamp) {
            append_tag(encoded_key, 4, 1);
            append_double_le(encoded_key, key.timestamp);
        }
        append_bytes(out, 3, encoded_key);
    }

    if (out.size() > kMaxPayload) {
        throw std::invalid_argument("encoded PairedSyncMessage exceeds 1 MiB limit");
    }
    return out;
}

PairedSyncMessage decode_paired_sync(std::span<const std::uint8_t> payload) {
    if (payload.size() > kMaxPayload) {
        throw std::invalid_argument("PairedSyncMessage payload exceeds 1 MiB limit");
    }

    PairedSyncMessage msg;
    bool has_timestamp = false;
    bool has_domain = false;
    PbReader reader(payload);

    while (!reader.eof()) {
        const auto tag = reader.read_tag();
        if (tag.field == 1) {
            if (has_timestamp || tag.wire != 1) {
                throw std::invalid_argument("invalid or duplicate timestamp in PairedSyncMessage");
            }
            const double ts = reader.read_fixed64_double();
            if (!std::isfinite(ts)) {
                throw std::invalid_argument("PairedSyncMessage timestamp must be finite");
            }
            msg.timestamp = ts;
            has_timestamp = true;
        } else if (tag.field == 2) {
            if (has_domain || tag.wire != 2) {
                throw std::invalid_argument("invalid or duplicate domain in PairedSyncMessage");
            }
            const auto slice = reader.read_length_delimited();
            if (slice.empty()) {
                throw std::invalid_argument("PairedSyncMessage domain must be non-empty");
            }
            msg.domain.assign(reinterpret_cast<const char*>(slice.data()), slice.size());
            has_domain = true;
        } else if (tag.field == 3) {
            if (tag.wire != 2) {
                throw std::invalid_argument("invalid wire type for keys in PairedSyncMessage");
            }
            if (msg.keys.size() >= kMaxKeys) {
                throw std::invalid_argument("PairedSyncMessage exceeds 128 keys");
            }
            const auto slice = reader.read_length_delimited();
            msg.keys.push_back(decode_key(slice));
        } else {
            reader.skip_field(tag.wire);
        }
    }

    if (!has_timestamp || !has_domain || msg.keys.empty()) {
        throw std::invalid_argument("missing required fields in PairedSyncMessage");
    }
    return msg;
}

PairedSyncMessage paired_sync_initial_sync_started(double apple_reference_timestamp) {
    if (!std::isfinite(apple_reference_timestamp)) {
        throw std::invalid_argument("apple_reference_timestamp must be finite");
    }

    const BplistValue watch_state = BplistValue::make_dictionary({
        {"version", BplistValue::make_integer(1)},
        {"syncProgressState", BplistValue::make_integer(2)},
        {"globalProgress", BplistValue::make_integer(0)},
    });

    const BplistValue client_state = BplistValue::make_dictionary({
        {"version", BplistValue::make_integer(1)},
        {"syncProgressState", BplistValue::make_integer(2)},
        {"syncSessionType", BplistValue::make_integer(0)},
        {"migrationSync", BplistValue::make_boolean(false)},
        {"activeActivityLabels", BplistValue::make_array({BplistValue::make_string("InitialSync")})},
        {"completedActivityLabels", BplistValue::make_array({})},
    });

    PairedSyncMessage msg;
    msg.timestamp = apple_reference_timestamp;
    msg.domain = std::string(kPairedSyncDomain);
    msg.keys.push_back(PairedSyncKey{
        .key = std::string(kWatchSyncStateKey),
        .value = encode_bplist(watch_state),
    });
    msg.keys.push_back(PairedSyncKey{
        .key = std::string(kWatchSyncClientStateKey),
        .value = encode_bplist(client_state),
    });
    return msg;
}

PairedSyncMessage paired_sync_initial_sync_completion(double apple_reference_timestamp) {
    if (!std::isfinite(apple_reference_timestamp)) {
        throw std::invalid_argument("apple_reference_timestamp must be finite");
    }

    const BplistValue watch_state = BplistValue::make_dictionary({
        {"version", BplistValue::make_integer(1)},
        {"syncProgressState", BplistValue::make_integer(kPairedSyncProgressComplete)},
        {"globalProgress", BplistValue::make_integer(kPairedSyncGlobalProgressComplete)},
    });

    const BplistValue client_state = BplistValue::make_dictionary({
        {"version", BplistValue::make_integer(1)},
        {"syncProgressState", BplistValue::make_integer(kPairedSyncProgressComplete)},
        {"syncSessionType", BplistValue::make_integer(0)},
        {"migrationSync", BplistValue::make_boolean(false)},
    });

    PairedSyncMessage msg;
    msg.timestamp = apple_reference_timestamp;
    msg.domain = std::string(kPairedSyncDomain);
    msg.keys.push_back(PairedSyncKey{
        .key = std::string(kWatchSyncStateKey),
        .value = encode_bplist(watch_state),
    });
    msg.keys.push_back(PairedSyncKey{
        .key = std::string(kWatchSyncClientStateKey),
        .value = encode_bplist(client_state),
    });
    return msg;
}

PairedSyncMessage paired_sync_nanoprefsyncd_completion(double apple_reference_timestamp) {
    if (!std::isfinite(apple_reference_timestamp)) {
        throw std::invalid_argument("apple_reference_timestamp must be finite");
    }

    PairedSyncMessage msg;
    msg.timestamp = apple_reference_timestamp;
    msg.domain = std::string(kNanoPrefSyncDomain);
    msg.keys.push_back(PairedSyncKey{
        .key = std::string(kPastInitialSyncKey),
        .value = encode_bplist(BplistValue::make_boolean(true)),
    });
    return msg;
}

bool paired_sync_is_initial_sync_completion(const PairedSyncMessage& message) {
    if (message.domain != kPairedSyncDomain || message.keys.size() != 2) {
        return false;
    }

    const PairedSyncKey* watch_key = nullptr;
    const PairedSyncKey* client_key = nullptr;
    for (const auto& k : message.keys) {
        if (k.has_two_way_sync || k.has_timestamp || k.value.empty()) {
            return false;
        }
        if (k.key == kWatchSyncStateKey && watch_key == nullptr) {
            watch_key = &k;
        } else if (k.key == kWatchSyncClientStateKey && client_key == nullptr) {
            client_key = &k;
        } else {
            return false;
        }
    }
    if (!watch_key || !client_key) {
        return false;
    }

    try {
        const BplistValue watch_dict = decode_bplist(watch_key->value);
        const BplistValue client_dict = decode_bplist(client_key->value);
        if (watch_dict.type != BplistValue::Type::dictionary ||
            client_dict.type != BplistValue::Type::dictionary) {
            return false;
        }

        const auto w_ver = extract_exact_int64(watch_dict, "version");
        const auto w_prog = extract_exact_int64(watch_dict, "syncProgressState");
        const auto w_glob = extract_exact_int64(watch_dict, "globalProgress");
        if (w_ver != 1 || w_prog != kPairedSyncProgressComplete ||
            w_glob != kPairedSyncGlobalProgressComplete) {
            return false;
        }

        const auto c_ver = extract_exact_int64(client_dict, "version");
        const auto c_prog = extract_exact_int64(client_dict, "syncProgressState");
        const auto c_type = extract_exact_int64(client_dict, "syncSessionType");
        const auto c_mig = extract_bool(client_dict, "migrationSync");
        if (c_ver != 1 || c_prog != kPairedSyncProgressComplete || c_type != 0 || c_mig != false) {
            return false;
        }
        return true;
    } catch (...) {
        return false;
    }
}

void PairedSyncPeerProgress::accept(const PairedSyncMessage& message) {
    if (message.domain != kPairedSyncDomain) {
        return;
    }

    for (const auto& key : message.keys) {
        if (key.key != kWatchSyncStateKey && key.key != kWatchSyncClientStateKey) {
            continue;
        }
        const double ts = key.has_timestamp ? key.timestamp : message.timestamp;
        if (!std::isfinite(ts) || key.value.empty()) {
            continue;
        }
        const double last_ts = (key.key == kWatchSyncStateKey) ? watch_timestamp_ : client_timestamp_;
        if (ts < last_ts) {
            continue;
        }

        BplistValue dict;
        try {
            dict = decode_bplist(key.value);
        } catch (...) {
            continue;
        }
        if (dict.type != BplistValue::Type::dictionary) {
            continue;
        }
        if (extract_exact_int64(dict, "version") != 1) {
            continue;
        }

        if (key.key == kWatchSyncStateKey) {
            watch_timestamp_ = ts;
            if (const auto prog = extract_exact_int64(dict, "syncProgressState");
                prog.has_value() && *prog >= std::numeric_limits<int>::min() &&
                *prog <= std::numeric_limits<int>::max()) {
                watch_progress_ = static_cast<int>(*prog);
                has_watch_progress_ = true;
            }
            if (const auto glob = extract_exact_int64(dict, "globalProgress");
                glob.has_value() && *glob >= std::numeric_limits<int>::min() &&
                *glob <= std::numeric_limits<int>::max()) {
                global_progress_ = static_cast<int>(*glob);
                has_global_progress_ = true;
            }
        } else {
            client_timestamp_ = ts;
            if (const auto prog = extract_exact_int64(dict, "syncProgressState");
                prog.has_value() && *prog >= std::numeric_limits<int>::min() &&
                *prog <= std::numeric_limits<int>::max()) {
                client_progress_ = static_cast<int>(*prog);
                has_client_progress_ = true;
            }
        }
    }
}

bool PairedSyncPeerProgress::complete() const {
    return has_watch_progress_ && has_global_progress_ && has_client_progress_ &&
           watch_progress_ == kPairedSyncProgressComplete &&
           global_progress_ == kPairedSyncGlobalProgressComplete &&
           client_progress_ == kPairedSyncProgressComplete;
}

}  // namespace aw
