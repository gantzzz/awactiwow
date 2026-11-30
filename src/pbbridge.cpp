#include "aw/pbbridge.hpp"

#include "aw/locale_archive.hpp"

#include <zlib.h>

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace aw {
namespace {

constexpr std::size_t kMaxPayload = 1048576;
constexpr std::size_t kMaxString = 65536;
constexpr std::size_t kMaxLanguages = 64;

bool is_valid_utf8_no_nul(std::string_view sv) {
    std::size_t i = 0;
    const std::size_t n = sv.size();
    while (i < n) {
        const auto b0 = static_cast<std::uint8_t>(sv[i]);
        if (b0 == 0x00) {
            return false;
        }
        if (b0 <= 0x7f) {
            ++i;
            continue;
        }
        if (b0 >= 0xc2 && b0 <= 0xdf) {
            if (i + 1 >= n) {
                return false;
            }
            const auto b1 = static_cast<std::uint8_t>(sv[i + 1]);
            if (b1 < 0x80 || b1 > 0xbf) {
                return false;
            }
            i += 2;
            continue;
        }
        if (b0 >= 0xe0 && b0 <= 0xef) {
            if (i + 2 >= n) {
                return false;
            }
            const auto b1 = static_cast<std::uint8_t>(sv[i + 1]);
            const auto b2 = static_cast<std::uint8_t>(sv[i + 2]);
            if (b2 < 0x80 || b2 > 0xbf) {
                return false;
            }
            if (b0 == 0xe0) {
                if (b1 < 0xa0 || b1 > 0xbf) {
                    return false;
                }
            } else if (b0 == 0xed) {
                if (b1 < 0x80 || b1 > 0x9f) {
                    return false;
                }
            } else {
                if (b1 < 0x80 || b1 > 0xbf) {
                    return false;
                }
            }
            i += 3;
            continue;
        }
        if (b0 >= 0xf0 && b0 <= 0xf4) {
            if (i + 3 >= n) {
                return false;
            }
            const auto b1 = static_cast<std::uint8_t>(sv[i + 1]);
            const auto b2 = static_cast<std::uint8_t>(sv[i + 2]);
            const auto b3 = static_cast<std::uint8_t>(sv[i + 3]);
            if (b2 < 0x80 || b2 > 0xbf || b3 < 0x80 || b3 > 0xbf) {
                return false;
            }
            if (b0 == 0xf0) {
                if (b1 < 0x90 || b1 > 0xbf) {
                    return false;
                }
            } else if (b0 == 0xf4) {
                if (b1 < 0x80 || b1 > 0x8f) {
                    return false;
                }
            } else {
                if (b1 < 0x80 || b1 > 0xbf) {
                    return false;
                }
            }
            i += 4;
            continue;
        }
        return false;
    }
    return true;
}

void validate_text_field(std::string_view text, bool allow_empty) {
    if (!allow_empty && text.empty()) {
        throw std::invalid_argument("PBBridge string field must not be empty");
    }
    if (text.size() > kMaxString) {
        throw std::invalid_argument("PBBridge string field exceeds 64 KiB limit");
    }
    if (!is_valid_utf8_no_nul(text)) {
        throw std::invalid_argument("PBBridge string field is not valid NUL-free UTF-8");
    }
}

void append_varint(std::vector<std::uint8_t>& out, std::uint64_t value) {
    while (value >= 0x80) {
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

void append_bytes_field(std::vector<std::uint8_t>& out, std::uint32_t field_number,
                        std::span<const std::uint8_t> bytes) {
    append_tag(out, field_number, 2);
    append_varint(out, bytes.size());
    out.insert(out.end(), bytes.begin(), bytes.end());
}

void append_string_field(std::vector<std::uint8_t>& out, std::uint32_t field_number, std::string_view sv) {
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
        if (field == 0) {
            throw std::invalid_argument("protobuf field number 0 is invalid");
        }
        if (wire != 0 && wire != 1 && wire != 2 && wire != 5) {
            throw std::invalid_argument("unsupported protobuf wire type");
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

struct ZStreamGuard {
    z_stream zs{};
    bool active = false;
    ~ZStreamGuard() {
        if (active) {
            inflateEnd(&zs);
        }
    }
};

std::vector<std::uint8_t> gunzip_bounded(std::span<const std::uint8_t> input) {
    ZStreamGuard guard;
    if (inflateInit2(&guard.zs, 16 + MAX_WBITS) != Z_OK) {
        throw std::invalid_argument("failed to initialize gzip inflater");
    }
    guard.active = true;

    guard.zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(input.data()));
    guard.zs.avail_in = static_cast<uInt>(input.size());

    std::vector<std::uint8_t> out;
    std::vector<std::uint8_t> chunk(16384);
    for (;;) {
        guard.zs.next_out = reinterpret_cast<Bytef*>(chunk.data());
        guard.zs.avail_out = static_cast<uInt>(chunk.size());
        const int rc = inflate(&guard.zs, Z_NO_FLUSH);
        const std::size_t produced = chunk.size() - guard.zs.avail_out;
        if (out.size() + produced > kMaxPayload) {
            throw std::invalid_argument("decompressed PBBridge payload exceeds 1 MiB limit");
        }
        out.insert(out.end(), chunk.data(), chunk.data() + produced);
        if (rc == Z_STREAM_END) {
            if (guard.zs.avail_in != 0) {
                throw std::invalid_argument("trailing bytes after gzip stream in PBBridge payload");
            }
            return out;
        }
        if (rc != Z_OK) {
            throw std::invalid_argument("invalid gzip stream in PBBridge payload");
        }
        if (guard.zs.avail_in == 0 && produced == 0) {
            throw std::invalid_argument("truncated gzip stream in PBBridge payload");
        }
    }
}

std::string span_to_string(std::span<const std::uint8_t> bytes) {
    return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

void ensure_wire(std::uint8_t actual, std::uint8_t expected) {
    if (actual != expected) {
        throw std::invalid_argument("unexpected protobuf wire type in PBBridge message");
    }
}

}  // namespace

bool pbbridge_is_response(PbBridgeKind kind) {
    return kind == PbBridgeKind::prepare_initial_sync_response;
}

bool pbbridge_expects_response(PbBridgeKind kind) {
    return kind == PbBridgeKind::prepare_initial_sync;
}

std::vector<std::uint8_t> encode_pbbridge(const PbBridgeMessage& message) {
    std::vector<std::uint8_t> out;

    switch (message.kind) {
    case PbBridgeKind::proxy_activation: {
        if (message.primary.empty() || message.primary.size() > kMaxPayload) {
            throw std::invalid_argument("proxy_activation primary must be 1..1048576 bytes");
        }
        append_bytes_field(out, 1, message.primary);
        if (message.has_secondary) {
            if (message.secondary.size() > kMaxPayload) {
                throw std::invalid_argument("proxy_activation secondary exceeds 1 MiB limit");
            }
            append_bytes_field(out, 2, message.secondary);
        }
        break;
    }
    case PbBridgeKind::began_activating: {
        if (message.integer == kPbBridgeBuddyFinished) {
            append_tag(out, 1, 0);
            append_varint(out, message.integer);
        } else if (message.integer != 0) {
            throw std::invalid_argument("began_activating integer must be 0 or 10");
        }
        break;
    }
    case PbBridgeKind::activation_failed: {
        validate_text_field(message.text, true);
        append_string_field(out, 1, message.text);
        break;
    }
    case PbBridgeKind::computed_time_zone: {
        validate_text_field(message.text, false);
        append_string_field(out, 1, message.text);
        break;
    }
    case PbBridgeKind::language_status: {
        if (message.integer > 65535U) {
            throw std::invalid_argument("language_status integer exceeds 65535");
        }
        append_tag(out, 1, 1);
        append_double_le(out, static_cast<double>(message.integer));
        break;
    }
    case PbBridgeKind::update_sync_progress: {
        if (!std::isfinite(message.number) || message.number < 0.0 || message.number > 1.0) {
            throw std::invalid_argument("update_sync_progress number must be finite in [0.0, 1.0]");
        }
        append_tag(out, 1, 1);
        append_double_le(out, message.number);
        append_tag(out, 2, 0);
        append_varint(out, message.integer);
        break;
    }
    case PbBridgeKind::language_and_locale: {
        if (message.languages.empty() || message.languages.size() > kMaxLanguages) {
            throw std::invalid_argument("language_and_locale requires 1..64 languages");
        }
        std::set<std::string_view> seen;
        for (const auto& lang : message.languages) {
            validate_text_field(lang, false);
            if (!seen.insert(lang).second) {
                throw std::invalid_argument("language_and_locale contains duplicate language");
            }
            append_string_field(out, 1, lang);
        }
        validate_text_field(message.text, false);
        append_string_field(out, 2, message.text);
        if (message.primary.empty() || message.primary.size() > kMaxPayload) {
            throw std::invalid_argument("language_and_locale primary archive must be 1..1048576 bytes");
        }
        const LocalePreferences decoded = decode_locale_preferences(message.primary);
        if (decoded.languages != message.languages || decoded.locale != message.text) {
            throw std::invalid_argument("language_and_locale archive does not match languages/locale");
        }
        append_bytes_field(out, 3, message.primary);
        break;
    }
    case PbBridgeKind::activation_succeeded:
    case PbBridgeKind::can_begin_activation:
    case PbBridgeKind::retry_activation:
    case PbBridgeKind::prepare_initial_sync_response:
    case PbBridgeKind::prepare_initial_sync:
    case PbBridgeKind::nano_registry_normal:
        break;
    default:
        throw std::invalid_argument("unsupported PbBridgeKind for encode");
    }

    if (out.size() > kMaxPayload) {
        throw std::invalid_argument("encoded PBBridge payload exceeds 1 MiB limit");
    }
    return out;
}

PbBridgeMessage decode_pbbridge(PbBridgeKind kind, std::span<const std::uint8_t> payload) {
    if (payload.size() > kMaxPayload) {
        throw std::invalid_argument("PBBridge payload exceeds 1 MiB limit");
    }

    std::vector<std::uint8_t> decompressed;
    std::span<const std::uint8_t> wire = payload;
    if (payload.size() >= 2 && payload[0] == 0x1f && payload[1] == 0x8b) {
        decompressed = gunzip_bounded(payload);
        wire = decompressed;
    }

    PbBridgeMessage msg;
    msg.kind = kind;
    PbReader reader(wire);

    switch (kind) {
    case PbBridgeKind::proxy_activation: {
        bool has_primary = false;
        while (!reader.eof()) {
            const auto tag = reader.read_tag();
            if (tag.field == 1) {
                if (has_primary) {
                    throw std::invalid_argument("duplicate field 1 in proxy_activation");
                }
                ensure_wire(tag.wire, 2);
                const auto bytes = reader.read_length_delimited();
                if (bytes.empty() || bytes.size() > kMaxPayload) {
                    throw std::invalid_argument("invalid primary length in proxy_activation");
                }
                msg.primary.assign(bytes.begin(), bytes.end());
                has_primary = true;
            } else if (tag.field == 2) {
                if (msg.has_secondary) {
                    throw std::invalid_argument("duplicate field 2 in proxy_activation");
                }
                ensure_wire(tag.wire, 2);
                const auto bytes = reader.read_length_delimited();
                if (bytes.size() > kMaxPayload) {
                    throw std::invalid_argument("invalid secondary length in proxy_activation");
                }
                msg.secondary.assign(bytes.begin(), bytes.end());
                msg.has_secondary = true;
            } else {
                reader.skip_field(tag.wire);
            }
        }
        if (!has_primary) {
            throw std::invalid_argument("missing required field 1 in proxy_activation");
        }
        break;
    }
    case PbBridgeKind::began_activating: {
        bool has_field1 = false;
        while (!reader.eof()) {
            const auto tag = reader.read_tag();
            if (tag.field == 1) {
                if (has_field1) {
                    throw std::invalid_argument("duplicate field 1 in began_activating");
                }
                ensure_wire(tag.wire, 0);
                const std::uint64_t val = reader.read_varint();
                if (val != kPbBridgeBuddyFinished) {
                    throw std::invalid_argument("invalid controller type in began_activating");
                }
                msg.integer = kPbBridgeBuddyFinished;
                has_field1 = true;
            } else {
                reader.skip_field(tag.wire);
            }
        }
        break;
    }
    case PbBridgeKind::activation_failed:
    case PbBridgeKind::computed_time_zone: {
        const bool allow_empty = (kind == PbBridgeKind::activation_failed);
        bool has_text = false;
        while (!reader.eof()) {
            const auto tag = reader.read_tag();
            if (tag.field == 1) {
                if (has_text) {
                    throw std::invalid_argument("duplicate text field in PBBridge message");
                }
                ensure_wire(tag.wire, 2);
                const auto bytes = reader.read_length_delimited();
                std::string s = span_to_string(bytes);
                validate_text_field(s, allow_empty);
                msg.text = std::move(s);
                has_text = true;
            } else {
                reader.skip_field(tag.wire);
            }
        }
        if (!has_text) {
            throw std::invalid_argument("missing required text field in PBBridge message");
        }
        break;
    }
    case PbBridgeKind::language_status: {
        bool has_status = false;
        while (!reader.eof()) {
            const auto tag = reader.read_tag();
            if (tag.field == 1) {
                if (has_status) {
                    throw std::invalid_argument("duplicate field 1 in language_status");
                }
                ensure_wire(tag.wire, 1);
                const double val = reader.read_fixed64_double();
                if (!std::isfinite(val) || val < 0.0 || val > 65535.0) {
                    throw std::invalid_argument("language_status out of range");
                }
                const auto as_u32 = static_cast<std::uint32_t>(val);
                if (val != static_cast<double>(as_u32)) {
                    throw std::invalid_argument("language_status is not an exact integer");
                }
                msg.integer = as_u32;
                has_status = true;
            } else {
                reader.skip_field(tag.wire);
            }
        }
        if (!has_status) {
            throw std::invalid_argument("missing field 1 in language_status");
        }
        break;
    }
    case PbBridgeKind::update_sync_progress: {
        bool has_progress = false;
        bool has_state = false;
        while (!reader.eof()) {
            const auto tag = reader.read_tag();
            if (tag.field == 1) {
                if (has_progress) {
                    throw std::invalid_argument("duplicate field 1 in update_sync_progress");
                }
                ensure_wire(tag.wire, 1);
                const double val = reader.read_fixed64_double();
                if (!std::isfinite(val) || val < 0.0 || val > 1.0) {
                    throw std::invalid_argument("update_sync_progress number out of [0.0, 1.0]");
                }
                msg.number = val;
                has_progress = true;
            } else if (tag.field == 2) {
                if (has_state) {
                    throw std::invalid_argument("duplicate field 2 in update_sync_progress");
                }
                ensure_wire(tag.wire, 0);
                const std::uint64_t val = reader.read_varint();
                if (val > std::numeric_limits<std::uint32_t>::max()) {
                    throw std::invalid_argument("update_sync_progress integer exceeds uint32");
                }
                msg.integer = static_cast<std::uint32_t>(val);
                has_state = true;
            } else {
                reader.skip_field(tag.wire);
            }
        }
        if (!has_progress || !has_state) {
            throw std::invalid_argument("missing required fields in update_sync_progress");
        }
        break;
    }
    case PbBridgeKind::language_and_locale: {
        bool has_locale = false;
        bool has_archive = false;
        while (!reader.eof()) {
            const auto tag = reader.read_tag();
            if (tag.field == 1) {
                ensure_wire(tag.wire, 2);
                if (msg.languages.size() >= kMaxLanguages) {
                    throw std::invalid_argument("too many languages in language_and_locale");
                }
                const auto bytes = reader.read_length_delimited();
                std::string lang = span_to_string(bytes);
                validate_text_field(lang, false);
                msg.languages.push_back(std::move(lang));
            } else if (tag.field == 2) {
                if (has_locale) {
                    throw std::invalid_argument("duplicate field 2 in language_and_locale");
                }
                ensure_wire(tag.wire, 2);
                const auto bytes = reader.read_length_delimited();
                std::string loc = span_to_string(bytes);
                validate_text_field(loc, false);
                msg.text = std::move(loc);
                has_locale = true;
            } else if (tag.field == 3) {
                if (has_archive) {
                    throw std::invalid_argument("duplicate field 3 in language_and_locale");
                }
                ensure_wire(tag.wire, 2);
                const auto bytes = reader.read_length_delimited();
                if (bytes.empty() || bytes.size() > kMaxPayload) {
                    throw std::invalid_argument("invalid archive length in language_and_locale");
                }
                msg.primary.assign(bytes.begin(), bytes.end());
                has_archive = true;
            } else {
                reader.skip_field(tag.wire);
            }
        }
        if (msg.languages.empty() || !has_locale || !has_archive) {
            throw std::invalid_argument("missing required fields in language_and_locale");
        }
        break;
    }
    case PbBridgeKind::activation_succeeded:
    case PbBridgeKind::can_begin_activation:
    case PbBridgeKind::retry_activation:
    case PbBridgeKind::prepare_initial_sync_response:
    case PbBridgeKind::prepare_initial_sync:
    case PbBridgeKind::nano_registry_normal: {
        while (!reader.eof()) {
            const auto tag = reader.read_tag();
            reader.skip_field(tag.wire);
        }
        break;
    }
    default:
        throw std::invalid_argument("unsupported PbBridgeKind for decode");
    }

    return msg;
}

}  // namespace aw
