#include "aw/bplist.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_set>
#include <utility>
#include <vector>

namespace aw {
namespace {

template <typename To, typename From>
[[nodiscard]] To bit_copy(const From& src) noexcept {
    static_assert(sizeof(To) == sizeof(From));
    static_assert(std::is_trivially_copyable_v<To> && std::is_trivially_copyable_v<From>);
    To dst{};
    std::memcpy(&dst, &src, sizeof(To));
    return dst;
}

constexpr std::array<std::uint8_t, 8> kBplistMagic = {'b', 'p', 'l', 'i', 's', 't', '0', '0'};
constexpr std::size_t kHeaderSize = 8;
constexpr std::size_t kTrailerSize = 32;
constexpr std::size_t kMinArchiveSize = kHeaderSize + kTrailerSize;
constexpr std::size_t kMaxArchiveSize = 1'048'576;
constexpr std::size_t kMaxObjectCount = 8'192;
constexpr std::size_t kMaxDictionaryEntries = 4'096;
constexpr std::size_t kMaxNestingDepth = 64;
constexpr std::uint64_t kMaxUidValue = 0x7FFFFFFFULL;

[[nodiscard]] std::uint64_t read_be_uint(std::span<const std::uint8_t> bytes) {
    std::uint64_t value = 0;
    for (std::uint8_t byte : bytes) {
        value = (value << 8U) | static_cast<std::uint64_t>(byte);
    }
    return value;
}

void append_be_uint(std::vector<std::uint8_t>& out, std::uint64_t value, std::size_t width) {
    for (std::size_t i = width; i > 0; --i) {
        const auto shift = static_cast<unsigned>((i - 1) * 8);
        out.push_back(static_cast<std::uint8_t>((value >> shift) & 0xFFU));
    }
}

[[nodiscard]] std::size_t min_uint_bytes(std::uint64_t value) {
    if (value <= 0xFFULL) {
        return 1;
    }
    if (value <= 0xFFFFULL) {
        return 2;
    }
    if (value <= 0xFFFFFFULL) {
        return 3;
    }
    if (value <= 0xFFFFFFFFULL) {
        return 4;
    }
    if (value <= 0xFFFFFFFFFFULL) {
        return 5;
    }
    if (value <= 0xFFFFFFFFFFFFULL) {
        return 6;
    }
    if (value <= 0xFFFFFFFFFFFFFFULL) {
        return 7;
    }
    return 8;
}

void append_utf8_code_point(std::string& out, std::uint32_t cp) {
    if (cp <= 0x7FU) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFU) {
        out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0xFFFFU) {
        out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0x10FFFFU) {
        out.push_back(static_cast<char>(0xF0U | (cp >> 18U)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else {
        throw std::invalid_argument("bplist: invalid Unicode code point");
    }
}

[[nodiscard]] bool is_pure_ascii(std::string_view text) {
    for (unsigned char ch : text) {
        if (ch > 0x7FU) {
            return false;
        }
    }
    return true;
}

// Validates strict UTF-8 and optionally emits UTF-16BE code units.
void validate_and_convert_utf8(std::string_view text, std::vector<std::uint16_t>* utf16_out) {
    std::size_t i = 0;
    const std::size_t len = text.size();
    while (i < len) {
        const auto b0 = static_cast<std::uint8_t>(text[i]);
        std::uint32_t cp = 0;
        std::size_t seq_len = 0;

        if (b0 <= 0x7FU) {
            cp = b0;
            seq_len = 1;
        } else if (b0 >= 0xC2U && b0 <= 0xDFU) {
            if (i + 1 >= len) {
                throw std::invalid_argument("bplist: truncated UTF-8 sequence");
            }
            const auto b1 = static_cast<std::uint8_t>(text[i + 1]);
            if (b1 < 0x80U || b1 > 0xBFU) {
                throw std::invalid_argument("bplist: invalid UTF-8 continuation byte");
            }
            cp = ((static_cast<std::uint32_t>(b0) & 0x1FU) << 6U) | (static_cast<std::uint32_t>(b1) & 0x3FU);
            seq_len = 2;
        } else if (b0 >= 0xE0U && b0 <= 0xEFU) {
            if (i + 2 >= len) {
                throw std::invalid_argument("bplist: truncated UTF-8 sequence");
            }
            const auto b1 = static_cast<std::uint8_t>(text[i + 1]);
            const auto b2 = static_cast<std::uint8_t>(text[i + 2]);
            if (b0 == 0xE0U) {
                if (b1 < 0xA0U || b1 > 0xBFU) {
                    throw std::invalid_argument("bplist: overlong UTF-8 3-byte sequence");
                }
            } else if (b0 == 0xEDU) {
                if (b1 < 0x80U || b1 > 0x9FU) {
                    throw std::invalid_argument("bplist: UTF-8 surrogate code point");
                }
            } else {
                if (b1 < 0x80U || b1 > 0xBFU) {
                    throw std::invalid_argument("bplist: invalid UTF-8 continuation byte");
                }
            }
            if (b2 < 0x80U || b2 > 0xBFU) {
                throw std::invalid_argument("bplist: invalid UTF-8 continuation byte");
            }
            cp = ((static_cast<std::uint32_t>(b0) & 0x0FU) << 12U) |
                 ((static_cast<std::uint32_t>(b1) & 0x3FU) << 6U) |
                 (static_cast<std::uint32_t>(b2) & 0x3FU);
            seq_len = 3;
        } else if (b0 >= 0xF0U && b0 <= 0xF4U) {
            if (i + 3 >= len) {
                throw std::invalid_argument("bplist: truncated UTF-8 sequence");
            }
            const auto b1 = static_cast<std::uint8_t>(text[i + 1]);
            const auto b2 = static_cast<std::uint8_t>(text[i + 2]);
            const auto b3 = static_cast<std::uint8_t>(text[i + 3]);
            if (b0 == 0xF0U) {
                if (b1 < 0x90U || b1 > 0xBFU) {
                    throw std::invalid_argument("bplist: overlong UTF-8 4-byte sequence");
                }
            } else if (b0 == 0xF4U) {
                if (b1 < 0x80U || b1 > 0x8FU) {
                    throw std::invalid_argument("bplist: UTF-8 code point exceeds U+10FFFF");
                }
            } else {
                if (b1 < 0x80U || b1 > 0xBFU) {
                    throw std::invalid_argument("bplist: invalid UTF-8 continuation byte");
                }
            }
            if (b2 < 0x80U || b2 > 0xBFU || b3 < 0x80U || b3 > 0xBFU) {
                throw std::invalid_argument("bplist: invalid UTF-8 continuation byte");
            }
            cp = ((static_cast<std::uint32_t>(b0) & 0x07U) << 18U) |
                 ((static_cast<std::uint32_t>(b1) & 0x3FU) << 12U) |
                 ((static_cast<std::uint32_t>(b2) & 0x3FU) << 6U) |
                 (static_cast<std::uint32_t>(b3) & 0x3FU);
            seq_len = 4;
        } else {
            throw std::invalid_argument("bplist: invalid UTF-8 leading byte");
        }

        if (utf16_out != nullptr) {
            if (cp <= 0xFFFFU) {
                utf16_out->push_back(static_cast<std::uint16_t>(cp));
            } else {
                const std::uint32_t adjusted = cp - 0x10000U;
                utf16_out->push_back(static_cast<std::uint16_t>(0xD800U + (adjusted >> 10U)));
                utf16_out->push_back(static_cast<std::uint16_t>(0xDC00U + (adjusted & 0x3FFU)));
            }
        }
        i += seq_len;
    }
}

[[nodiscard]] std::string decode_utf16be(std::span<const std::uint8_t> bytes) {
    if ((bytes.size() % 2U) != 0U) {
        throw std::invalid_argument("bplist: odd byte length for UTF-16BE string");
    }
    std::string out;
    out.reserve(bytes.size());
    const std::size_t unit_count = bytes.size() / 2U;
    for (std::size_t i = 0; i < unit_count; ++i) {
        const auto u1 = static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(bytes[i * 2U]) << 8U) |
            static_cast<std::uint16_t>(bytes[i * 2U + 1U]));
        if (u1 >= 0xD800U && u1 <= 0xDBFFU) {
            if (i + 1 >= unit_count) {
                throw std::invalid_argument("bplist: unpaired high surrogate in UTF-16BE string");
            }
            const auto u2 = static_cast<std::uint16_t>(
                (static_cast<std::uint16_t>(bytes[(i + 1) * 2U]) << 8U) |
                static_cast<std::uint16_t>(bytes[(i + 1) * 2U + 1U]));
            if (u2 < 0xDC00U || u2 > 0xDFFFU) {
                throw std::invalid_argument("bplist: invalid low surrogate in UTF-16BE string");
            }
            const std::uint32_t cp =
                0x10000U + ((static_cast<std::uint32_t>(u1) - 0xD800U) << 10U) +
                (static_cast<std::uint32_t>(u2) - 0xDC00U);
            append_utf8_code_point(out, cp);
            ++i;
        } else if (u1 >= 0xDC00U && u1 <= 0xDFFFU) {
            throw std::invalid_argument("bplist: unpaired low surrogate in UTF-16BE string");
        } else {
            append_utf8_code_point(out, u1);
        }
    }
    return out;
}

class BplistDecoder {
public:
    explicit BplistDecoder(std::span<const std::uint8_t> encoded) : data_(encoded) {
        parse_container();
    }

    [[nodiscard]] BplistValue decode() {
        return decode_object(top_object_, 0).first;
    }

private:
    enum class VisitState { unvisited, visiting, visited };

    struct DecodedEntry {
        BplistValue value;
        std::size_t subtree_height = 0;
    };

    std::span<const std::uint8_t> data_;
    std::size_t offset_size_ = 0;
    std::size_t reference_size_ = 0;
    std::size_t object_count_ = 0;
    std::size_t top_object_ = 0;
    std::size_t offset_table_start_ = 0;
    std::vector<std::size_t> offsets_;
    std::vector<VisitState> states_;
    std::vector<std::optional<DecodedEntry>> cache_;

    void parse_container() {
        if (data_.size() < kMinArchiveSize || data_.size() > kMaxArchiveSize) {
            throw std::invalid_argument("bplist: invalid archive size");
        }
        if (!std::equal(kBplistMagic.begin(), kBplistMagic.end(), data_.begin())) {
            throw std::invalid_argument("bplist: invalid header magic");
        }

        const std::size_t trailer_offset = data_.size() - kTrailerSize;
        const auto trailer = data_.subspan(trailer_offset, kTrailerSize);

        offset_size_ = trailer[6];
        reference_size_ = trailer[7];
        if (offset_size_ < 1 || offset_size_ > 8 || reference_size_ < 1 || reference_size_ > 8) {
            throw std::invalid_argument("bplist: invalid trailer field size");
        }

        const std::uint64_t raw_object_count = read_be_uint(trailer.subspan(8, 8));
        if (raw_object_count < 1 || raw_object_count > kMaxObjectCount) {
            throw std::invalid_argument("bplist: invalid object count");
        }
        object_count_ = static_cast<std::size_t>(raw_object_count);

        const std::uint64_t raw_top = read_be_uint(trailer.subspan(16, 8));
        if (raw_top >= raw_object_count) {
            throw std::invalid_argument("bplist: top object out of range");
        }
        top_object_ = static_cast<std::size_t>(raw_top);

        const std::uint64_t raw_offset_table_start = read_be_uint(trailer.subspan(24, 8));
        if (raw_offset_table_start < kHeaderSize || raw_offset_table_start > trailer_offset) {
            throw std::invalid_argument("bplist: invalid offset table start");
        }
        offset_table_start_ = static_cast<std::size_t>(raw_offset_table_start);

        if (trailer_offset - offset_table_start_ != object_count_ * offset_size_) {
            throw std::invalid_argument("bplist: offset table size mismatch");
        }

        offsets_.resize(object_count_);
        for (std::size_t i = 0; i < object_count_; ++i) {
            const std::uint64_t obj_offset =
                read_be_uint(data_.subspan(offset_table_start_ + i * offset_size_, offset_size_));
            if (obj_offset < kHeaderSize || obj_offset >= offset_table_start_) {
                throw std::invalid_argument("bplist: object offset out of range");
            }
            offsets_[i] = static_cast<std::size_t>(obj_offset);
        }

        states_.assign(object_count_, VisitState::unvisited);
        cache_.resize(object_count_);
    }

    [[nodiscard]] std::pair<std::size_t, std::size_t> read_length(std::size_t offset, std::uint8_t low_nibble) const {
        if (low_nibble < 0x0FU) {
            return {static_cast<std::size_t>(low_nibble), offset + 1};
        }
        if (offset + 1 >= offset_table_start_) {
            throw std::invalid_argument("bplist: truncated extended length marker");
        }
        const std::uint8_t len_marker = data_[offset + 1];
        if ((len_marker & 0xF0U) != 0x10U) {
            throw std::invalid_argument("bplist: extended length is not an integer marker");
        }
        const std::uint8_t exp = len_marker & 0x0FU;
        if (exp > 3U) {
            throw std::invalid_argument("bplist: extended length integer width out of range");
        }
        const std::size_t width = static_cast<std::size_t>(1U) << exp;
        if (offset + 2 + width > offset_table_start_) {
            throw std::invalid_argument("bplist: truncated extended length integer");
        }
        const std::uint64_t count = read_be_uint(data_.subspan(offset + 2, width));
        if (count > kMaxArchiveSize) {
            throw std::invalid_argument("bplist: extended length exceeds maximum container size");
        }
        return {static_cast<std::size_t>(count), offset + 2 + width};
    }

    [[nodiscard]] std::size_t read_ref(std::size_t pos) const {
        const std::uint64_t ref = read_be_uint(data_.subspan(pos, reference_size_));
        if (ref >= object_count_) {
            throw std::invalid_argument("bplist: object reference out of range");
        }
        return static_cast<std::size_t>(ref);
    }

    [[nodiscard]] std::pair<BplistValue, std::size_t> decode_object(std::size_t index, std::size_t depth) {
        if (depth > kMaxNestingDepth) {
            throw std::invalid_argument("bplist: maximum nesting depth exceeded");
        }
        if (states_[index] == VisitState::visiting) {
            throw std::invalid_argument("bplist: cyclic reference detected");
        }
        if (states_[index] == VisitState::visited) {
            const auto& cached = *cache_[index];
            if (depth + cached.subtree_height > kMaxNestingDepth) {
                throw std::invalid_argument("bplist: maximum nesting depth exceeded");
            }
            return {cached.value, cached.subtree_height};
        }

        states_[index] = VisitState::visiting;
        const std::size_t offset = offsets_[index];
        const std::uint8_t marker = data_[offset];
        const std::uint8_t high = marker & 0xF0U;
        const std::uint8_t low = marker & 0x0FU;

        BplistValue value;
        std::size_t height = 0;

        if (marker == 0x00U) {
            value.type = BplistValue::Type::null_value;
        } else if (marker == 0x08U) {
            value = BplistValue::make_boolean(false);
        } else if (marker == 0x09U) {
            value = BplistValue::make_boolean(true);
        } else if (high == 0x10U) {
            if (low > 3U) {
                throw std::invalid_argument("bplist: unsupported integer width");
            }
            const std::size_t width = static_cast<std::size_t>(1U) << low;
            if (offset + 1 + width > offset_table_start_) {
                throw std::invalid_argument("bplist: truncated integer");
            }
            const std::uint64_t raw = read_be_uint(data_.subspan(offset + 1, width));
            value = BplistValue::make_integer(bit_copy<std::int64_t>(raw));
        } else if (high == 0x20U) {
            if (low != 2U && low != 3U) {
                throw std::invalid_argument("bplist: unsupported real width");
            }
            const std::size_t width = static_cast<std::size_t>(1U) << low;
            if (offset + 1 + width > offset_table_start_) {
                throw std::invalid_argument("bplist: truncated real");
            }
            double real_val = 0.0;
            if (low == 2U) {
                const auto bits = static_cast<std::uint32_t>(read_be_uint(data_.subspan(offset + 1, 4)));
                real_val = static_cast<double>(bit_copy<float>(bits));
            } else {
                const std::uint64_t bits = read_be_uint(data_.subspan(offset + 1, 8));
                real_val = bit_copy<double>(bits);
            }
            if (!std::isfinite(real_val)) {
                throw std::invalid_argument("bplist: non-finite real value");
            }
            value = BplistValue::make_real(real_val);
        } else if (high == 0x40U) {
            const auto [count, payload_off] = read_length(offset, low);
            if (count > offset_table_start_ - payload_off) {
                throw std::invalid_argument("bplist: truncated data object");
            }
            value.type = BplistValue::Type::data;
            const auto span = data_.subspan(payload_off, count);
            value.data.assign(span.begin(), span.end());
        } else if (high == 0x50U) {
            const auto [count, payload_off] = read_length(offset, low);
            if (count > offset_table_start_ - payload_off) {
                throw std::invalid_argument("bplist: truncated ASCII string");
            }
            const auto span = data_.subspan(payload_off, count);
            value = BplistValue::make_string(
                std::string(reinterpret_cast<const char*>(span.data()), span.size()));
        } else if (high == 0x60U) {
            const auto [count, payload_off] = read_length(offset, low);
            if (count > (offset_table_start_ - payload_off) / 2U) {
                throw std::invalid_argument("bplist: truncated UTF-16BE string");
            }
            value = BplistValue::make_string(decode_utf16be(data_.subspan(payload_off, count * 2U)));
        } else if (high == 0x70U) {
            const auto [count, payload_off] = read_length(offset, low);
            if (count > offset_table_start_ - payload_off) {
                throw std::invalid_argument("bplist: truncated UTF-8 string");
            }
            const auto span = data_.subspan(payload_off, count);
            std::string str(reinterpret_cast<const char*>(span.data()), span.size());
            validate_and_convert_utf8(str, nullptr);
            value = BplistValue::make_string(std::move(str));
        } else if (high == 0x80U) {
            const std::size_t width = static_cast<std::size_t>(low) + 1U;
            if (width > 8U || offset + 1 + width > offset_table_start_) {
                throw std::invalid_argument("bplist: invalid UID width or bounds");
            }
            const std::uint64_t uid = read_be_uint(data_.subspan(offset + 1, width));
            if (uid > kMaxUidValue) {
                throw std::invalid_argument("bplist: UID exceeds 31-bit maximum");
            }
            value.type = BplistValue::Type::uid;
            value.integer = static_cast<std::int64_t>(uid);
        } else if (high == 0xA0U) {
            const auto [count, payload_off] = read_length(offset, low);
            if (count > kMaxObjectCount || count > (offset_table_start_ - payload_off) / reference_size_) {
                throw std::invalid_argument("bplist: invalid or truncated array");
            }
            std::vector<BplistValue> elements;
            elements.reserve(count);
            for (std::size_t i = 0; i < count; ++i) {
                const std::size_t child_idx = read_ref(payload_off + i * reference_size_);
                auto [child_val, child_height] = decode_object(child_idx, depth + 1);
                height = std::max(height, child_height + 1);
                elements.push_back(std::move(child_val));
            }
            value = BplistValue::make_array(std::move(elements));
        } else if (high == 0xD0U) {
            const auto [count, payload_off] = read_length(offset, low);
            if (count > kMaxDictionaryEntries ||
                count > (offset_table_start_ - payload_off) / (2U * reference_size_)) {
                throw std::invalid_argument("bplist: invalid or truncated dictionary");
            }
            std::vector<BplistValue::Entry> entries;
            entries.reserve(count);
            std::unordered_set<std::string> seen_keys;
            seen_keys.reserve(count);

            const std::size_t values_off = payload_off + count * reference_size_;
            for (std::size_t i = 0; i < count; ++i) {
                const std::size_t key_idx = read_ref(payload_off + i * reference_size_);
                auto [key_val, key_height] = decode_object(key_idx, depth + 1);
                if (key_val.type != BplistValue::Type::string) {
                    throw std::invalid_argument("bplist: dictionary key is not a string");
                }
                if (!seen_keys.insert(key_val.string).second) {
                    throw std::invalid_argument("bplist: duplicate dictionary key");
                }
                height = std::max(height, key_height + 1);

                const std::size_t val_idx = read_ref(values_off + i * reference_size_);
                auto [entry_val, val_height] = decode_object(val_idx, depth + 1);
                height = std::max(height, val_height + 1);

                entries.push_back(BplistValue::Entry{std::move(key_val.string), std::move(entry_val)});
            }
            value = BplistValue::make_dictionary(std::move(entries));
        } else {
            throw std::invalid_argument("bplist: unsupported object marker");
        }

        states_[index] = VisitState::visited;
        cache_[index] = DecodedEntry{value, height};
        return {std::move(value), height};
    }
};

struct FlatNode {
    const BplistValue* value = nullptr;
    std::string synthetic_key;
    bool is_synthetic_key = false;
    bool is_ascii = true;
    std::vector<std::uint16_t> utf16_units;
    std::vector<std::size_t> child_indices;
    std::vector<std::size_t> key_indices;
};

void append_length_header(std::vector<std::uint8_t>& out, std::uint8_t base_marker, std::size_t count) {
    if (count < 15U) {
        out.push_back(static_cast<std::uint8_t>(base_marker | static_cast<std::uint8_t>(count)));
        return;
    }
    const auto count64 = static_cast<std::uint64_t>(count);
    out.push_back(static_cast<std::uint8_t>(base_marker | 0x0FU));
    if (count64 <= 0xFFULL) {
        out.push_back(0x10U);
        append_be_uint(out, count64, 1);
    } else if (count64 <= 0xFFFFULL) {
        out.push_back(0x11U);
        append_be_uint(out, count64, 2);
    } else if (count64 <= 0xFFFFFFFFULL) {
        out.push_back(0x12U);
        append_be_uint(out, count64, 4);
    } else {
        out.push_back(0x13U);
        append_be_uint(out, count64, 8);
    }
}

void encode_integer_payload(std::vector<std::uint8_t>& out, std::int64_t val) {
    if (val < 0) {
        out.push_back(0x13U);
        append_be_uint(out, bit_copy<std::uint64_t>(val), 8);
    } else {
        const auto uval = static_cast<std::uint64_t>(val);
        if (uval <= 0xFFULL) {
            out.push_back(0x10U);
            append_be_uint(out, uval, 1);
        } else if (uval <= 0xFFFFULL) {
            out.push_back(0x11U);
            append_be_uint(out, uval, 2);
        } else if (uval <= 0xFFFFFFFFULL) {
            out.push_back(0x12U);
            append_be_uint(out, uval, 4);
        } else {
            out.push_back(0x13U);
            append_be_uint(out, uval, 8);
        }
    }
}

std::size_t linearize_node(const BplistValue& value, std::size_t depth, std::vector<FlatNode>& nodes) {
    if (depth > kMaxNestingDepth) {
        throw std::invalid_argument("bplist: maximum nesting depth exceeded on encode");
    }
    if (nodes.size() >= kMaxObjectCount) {
        throw std::invalid_argument("bplist: maximum object count exceeded on encode");
    }

    const std::size_t my_idx = nodes.size();
    nodes.emplace_back();
    nodes[my_idx].value = &value;

    switch (value.type) {
        case BplistValue::Type::null_value:
        case BplistValue::Type::boolean:
        case BplistValue::Type::integer:
        case BplistValue::Type::data:
            break;
        case BplistValue::Type::real:
            if (!std::isfinite(value.real)) {
                throw std::invalid_argument("bplist: non-finite real value on encode");
            }
            break;
        case BplistValue::Type::uid:
            if (value.integer < 0 || static_cast<std::uint64_t>(value.integer) > kMaxUidValue) {
                throw std::invalid_argument("bplist: UID out of range on encode");
            }
            break;
        case BplistValue::Type::string:
            if (!is_pure_ascii(value.string)) {
                nodes[my_idx].is_ascii = false;
                validate_and_convert_utf8(value.string, &nodes[my_idx].utf16_units);
            }
            break;
        case BplistValue::Type::array: {
            std::vector<std::size_t> children;
            children.reserve(value.array.size());
            for (const auto& elem : value.array) {
                children.push_back(linearize_node(elem, depth + 1, nodes));
            }
            nodes[my_idx].child_indices = std::move(children);
            break;
        }
        case BplistValue::Type::dictionary: {
            if (value.dictionary.size() > kMaxDictionaryEntries) {
                throw std::invalid_argument("bplist: dictionary entry count exceeded on encode");
            }
            if (depth + 1 > kMaxNestingDepth) {
                throw std::invalid_argument("bplist: maximum nesting depth exceeded on encode");
            }
            std::unordered_set<std::string_view> seen_keys;
            seen_keys.reserve(value.dictionary.size());
            std::vector<std::size_t> keys;
            keys.reserve(value.dictionary.size());
            for (const auto& entry : value.dictionary) {
                if (!seen_keys.insert(entry.key).second) {
                    throw std::invalid_argument("bplist: duplicate dictionary key on encode");
                }
                if (nodes.size() >= kMaxObjectCount) {
                    throw std::invalid_argument("bplist: maximum object count exceeded on encode");
                }
                const std::size_t key_idx = nodes.size();
                nodes.emplace_back();
                nodes[key_idx].is_synthetic_key = true;
                nodes[key_idx].synthetic_key = entry.key;
                if (!is_pure_ascii(entry.key)) {
                    nodes[key_idx].is_ascii = false;
                    validate_and_convert_utf8(entry.key, &nodes[key_idx].utf16_units);
                }
                keys.push_back(key_idx);
            }
            std::vector<std::size_t> vals;
            vals.reserve(value.dictionary.size());
            for (const auto& entry : value.dictionary) {
                vals.push_back(linearize_node(entry.value, depth + 1, nodes));
            }
            nodes[my_idx].key_indices = std::move(keys);
            nodes[my_idx].child_indices = std::move(vals);
            break;
        }
    }

    return my_idx;
}

}  // namespace

BplistValue BplistValue::make_boolean(bool value) {
    BplistValue v;
    v.type = Type::boolean;
    v.boolean = value;
    return v;
}

BplistValue BplistValue::make_integer(std::int64_t value) {
    BplistValue v;
    v.type = Type::integer;
    v.integer = value;
    return v;
}

BplistValue BplistValue::make_real(double value) {
    BplistValue v;
    v.type = Type::real;
    v.real = value;
    return v;
}

BplistValue BplistValue::make_string(std::string value) {
    BplistValue v;
    v.type = Type::string;
    v.string = std::move(value);
    return v;
}

BplistValue BplistValue::make_array(std::vector<BplistValue> value) {
    BplistValue v;
    v.type = Type::array;
    v.array = std::move(value);
    return v;
}

BplistValue BplistValue::make_dictionary(std::vector<Entry> value) {
    BplistValue v;
    v.type = Type::dictionary;
    v.dictionary = std::move(value);
    return v;
}

bool operator==(const BplistValue& lhs, const BplistValue& rhs) {
    if (lhs.type != rhs.type) {
        return false;
    }
    switch (lhs.type) {
        case BplistValue::Type::null_value:
            return true;
        case BplistValue::Type::boolean:
            return lhs.boolean == rhs.boolean;
        case BplistValue::Type::integer:
        case BplistValue::Type::uid:
            return lhs.integer == rhs.integer;
        case BplistValue::Type::real:
            return lhs.real == rhs.real;
        case BplistValue::Type::string:
            return lhs.string == rhs.string;
        case BplistValue::Type::data:
            return lhs.data == rhs.data;
        case BplistValue::Type::array:
            return lhs.array == rhs.array;
        case BplistValue::Type::dictionary:
            return lhs.dictionary == rhs.dictionary;
    }
    return false;
}

BplistValue decode_bplist(std::span<const std::uint8_t> encoded) {
    BplistDecoder decoder(encoded);
    return decoder.decode();
}

std::vector<std::uint8_t> encode_bplist(const BplistValue& root) {
    std::vector<FlatNode> nodes;
    (void)linearize_node(root, 0, nodes);

    const std::size_t object_count = nodes.size();
    const std::size_t reference_size = min_uint_bytes(static_cast<std::uint64_t>(object_count - 1));

    std::vector<std::uint8_t> out;
    out.insert(out.end(), kBplistMagic.begin(), kBplistMagic.end());

    std::vector<std::uint64_t> offsets;
    offsets.reserve(object_count);

    for (const auto& node : nodes) {
        offsets.push_back(static_cast<std::uint64_t>(out.size()));
        if (node.is_synthetic_key) {
            if (node.is_ascii) {
                append_length_header(out, 0x50U, node.synthetic_key.size());
                out.insert(out.end(), node.synthetic_key.begin(), node.synthetic_key.end());
            } else {
                append_length_header(out, 0x60U, node.utf16_units.size());
                for (std::uint16_t unit : node.utf16_units) {
                    append_be_uint(out, unit, 2);
                }
            }
            continue;
        }

        const BplistValue& val = *node.value;
        switch (val.type) {
            case BplistValue::Type::null_value:
                out.push_back(0x00U);
                break;
            case BplistValue::Type::boolean:
                out.push_back(val.boolean ? 0x09U : 0x08U);
                break;
            case BplistValue::Type::integer:
                encode_integer_payload(out, val.integer);
                break;
            case BplistValue::Type::real:
                out.push_back(0x23U);
                append_be_uint(out, bit_copy<std::uint64_t>(val.real), 8);
                break;
            case BplistValue::Type::string:
                if (node.is_ascii) {
                    append_length_header(out, 0x50U, val.string.size());
                    out.insert(out.end(), val.string.begin(), val.string.end());
                } else {
                    append_length_header(out, 0x60U, node.utf16_units.size());
                    for (std::uint16_t unit : node.utf16_units) {
                        append_be_uint(out, unit, 2);
                    }
                }
                break;
            case BplistValue::Type::data:
                append_length_header(out, 0x40U, val.data.size());
                out.insert(out.end(), val.data.begin(), val.data.end());
                break;
            case BplistValue::Type::uid: {
                const auto uid = static_cast<std::uint64_t>(val.integer);
                const std::size_t width = min_uint_bytes(uid);
                out.push_back(static_cast<std::uint8_t>(0x80U | static_cast<std::uint8_t>(width - 1)));
                append_be_uint(out, uid, width);
                break;
            }
            case BplistValue::Type::array:
                append_length_header(out, 0xA0U, node.child_indices.size());
                for (std::size_t child_idx : node.child_indices) {
                    append_be_uint(out, static_cast<std::uint64_t>(child_idx), reference_size);
                }
                break;
            case BplistValue::Type::dictionary:
                append_length_header(out, 0xD0U, node.key_indices.size());
                for (std::size_t key_idx : node.key_indices) {
                    append_be_uint(out, static_cast<std::uint64_t>(key_idx), reference_size);
                }
                for (std::size_t child_idx : node.child_indices) {
                    append_be_uint(out, static_cast<std::uint64_t>(child_idx), reference_size);
                }
                break;
        }
        if (out.size() > kMaxArchiveSize) {
            throw std::invalid_argument("bplist: encoded archive exceeds 1 MiB limit");
        }
    }

    const std::uint64_t offset_table_start = static_cast<std::uint64_t>(out.size());
    const std::size_t offset_size = min_uint_bytes(offset_table_start);

    for (std::uint64_t off : offsets) {
        append_be_uint(out, off, offset_size);
    }

    out.insert(out.end(), 6, 0x00U);
    out.push_back(static_cast<std::uint8_t>(offset_size));
    out.push_back(static_cast<std::uint8_t>(reference_size));
    append_be_uint(out, static_cast<std::uint64_t>(object_count), 8);
    append_be_uint(out, 0ULL, 8);
    append_be_uint(out, offset_table_start, 8);

    if (out.size() > kMaxArchiveSize) {
        throw std::invalid_argument("bplist: encoded archive exceeds 1 MiB limit");
    }

    return out;
}

}  // namespace aw
